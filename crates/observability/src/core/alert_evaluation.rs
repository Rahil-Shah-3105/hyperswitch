mod alert_action;
pub mod grafana_cloudwatch;
pub mod grafana_loki;

use std::collections::BTreeMap;

use common_types::alert_rules::{AlertQuery, AlertThresholds, MetricSource};
use common_utils::{
    date_time::{self, convert_to_pdt},
    generate_time_ordered_id,
};
use error_stack::{AttachmentKind, FrameKind, Report, ResultExt};
use external_services::metrics_provider::{
    grafana::{cloudwatch::GrafanaCloudwatch, loki::GrafanaLoki},
    MetricRange, MetricSeries, MetricsProvider,
};
use futures::future::join_all;
use hyperswitch_masking::Secret;
use time::{Duration, OffsetDateTime, PrimitiveDateTime, UtcOffset};

use crate::{
    core::notifier,
    domain::notifier::{
        chat::{AlertState, ChatAlert},
        Outcome,
    },
    domain_models::{
        alert_action::AlertActionConfig,
        alert_occurrence::{AlertOccurrence, AlertOccurrenceData, AlertOccurrenceDataV1},
        alert_rules::next_run_after,
        evaluator::{
            AlertEvaluationLevel, Breach, Delivery, Evaluation, EvaluatorError, EvaluatorResult,
            Notification, RuleDefinition, RuleRun,
        },
    },
    errors::{ObservabilityApiResult, ObservabilityError},
    logger,
    services::chat,
    settings::evaluator::RuleSource,
    state::AppState,
    types::{AlertEvaluationResponse, AlertRuleEvaluationResponse, ChatNotifyRequest},
};

const LOOKBACK_SECONDS: u32 = 300;
const MAX_LABELS: usize = 40;
const MAX_LABEL_KEY_CHARS: usize = 64;
const MAX_LABEL_VALUE_CHARS: usize = 255;
const RESERVED_LABELS: [&str; 5] = ["rule", "severity", "date", "week", "datasource"];

#[async_trait::async_trait]
pub trait AlertEvaluator<Q>: Send + Sync
where
    Q: Send + Sync,
{
    async fn evaluate(
        &self,
        rule: &RuleDefinition,
        query: &Q,
        datasource_uid: &str,
        now: PrimitiveDateTime,
    ) -> EvaluatorResult<Vec<Evaluation>>;
}

pub async fn evaluate(
    state: AppState,
    source: MetricSource,
) -> ObservabilityApiResult<AlertEvaluationResponse> {
    let settings = state.conf.alert.get_inner();
    let now = date_time::now();
    let definitions = match settings.rule_source {
        RuleSource::Config => settings.rules.clone(),
        RuleSource::Database => state
            .store
            .list_active_alert_rules()
            .await
            .change_context(ObservabilityError::InternalServerError)
            .attach_printable("Failed to list active alert rules")?
            .into_iter()
            .map(RuleDefinition::from)
            .collect(),
    };
    let rules = join_all(
        definitions
            .iter()
            .filter(|rule| rule.config.query.metric_source() == source)
            .map(|rule| {
                let state = &state;
                async move {
                    evaluate_rule(state, rule, now)
                        .await
                        .into_iter()
                        .map(|run| AlertRuleEvaluationResponse::from((rule, run, None)))
                        .collect::<Vec<_>>()
                }
            }),
    )
    .await
    .into_iter()
    .flatten()
    .collect();
    Ok(AlertEvaluationResponse {
        evaluated_at: now,
        rules,
    })
}

pub async fn notify(
    state: AppState,
    source: MetricSource,
) -> ObservabilityApiResult<AlertEvaluationResponse> {
    let settings = state.conf.alert.get_inner();
    let now = date_time::now();
    let definitions = match settings.rule_source {
        RuleSource::Config => settings.rules.clone(),
        RuleSource::Database => claim_due_rules(&state, now, source).await?,
    };
    let rules = join_all(
        definitions
            .iter()
            .filter(|rule| rule.config.query.metric_source() == source)
            .map(|rule| {
                let state = state.clone();
                async move {
                    let runs = evaluate_rule(&state, rule, now).await;
                    let fires = build_alert_occurrences(rule, &runs, now);
                    let has_failed_run = runs.iter().any(|run| matches!(run, RuleRun::Failed { .. }));
                    let actions = match fires.is_empty() && !has_failed_run {
                        true => Vec::new(),
                        false => super::alert_action::list_rule_actions(&state, &rule.id)
                            .await
                            .unwrap_or_else(|error| {
                                logger::error!(tag = "alert_action_failed", rule_id = %rule.id, error = ?error, "Failed to load alert actions");
                                Vec::new()
                            }),
                    };
                    let mut destinations: Vec<&str> = actions
                        .iter()
                        .filter_map(|action| match &action.config {
                            AlertActionConfig::Notification(config) => Some(config.destination.as_str()),
                            AlertActionConfig::Silence(_) | AlertActionConfig::Grouping(_) => None,
                        })
                        .collect();
                    destinations.sort_unstable();
                    destinations.dedup();
                    let destinations = &destinations;
                    let responses = join_all(runs.into_iter().map(|run| {
                        let state = state.clone();
                        async move {
                            let delivery = match &run {
                                RuleRun::Failed { notification, .. } if !destinations.is_empty() => {
                                    let deliveries = join_all(destinations.iter().map(|destination| {
                                        deliver_notification(state.clone(), destination, notification)
                                    }))
                                    .await;
                                    Some(Delivery {
                                        delivered: deliveries.iter().all(|delivery| delivery.delivered),
                                        error: deliveries
                                            .into_iter()
                                            .filter_map(|delivery| delivery.error)
                                            .reduce(|left, right| format!("{left}; {right}")),
                                    })
                                }
                                RuleRun::Evaluated { .. } | RuleRun::Failed { .. } => None,
                            };
                            AlertRuleEvaluationResponse::from((rule, run, delivery))
                        }
                    }))
                    .await;
                    let fires = record_occurrences(&state, rule, fires).await;
                    alert_action::apply_alert_actions(&state, &actions, fires, now).await;
                    responses
                }
            }),
    )
    .await
    .into_iter()
    .flatten()
    .collect();
    Ok(AlertEvaluationResponse {
        evaluated_at: now,
        rules,
    })
}

/// The due rules of one datasource from the table that this call claimed. Claiming moves a rule's
/// `next_run_at` first, so another replica or an overlapping tick that read the same rule skips it.
async fn claim_due_rules(
    state: &AppState,
    now: PrimitiveDateTime,
    source: MetricSource,
) -> ObservabilityApiResult<Vec<RuleDefinition>> {
    let due = state
        .store
        .list_due_alert_rules(now)
        .await
        .change_context(ObservabilityError::InternalServerError)
        .attach_printable("Failed to list due alert rules")?;

    let mut claimed = Vec::with_capacity(due.len());
    for rule in due {
        let seen = rule.next_run_at;
        let definition = RuleDefinition::from(rule);
        if definition.config.query.metric_source() != source {
            continue;
        }
        let next = next_run_after(now, definition.config.interval_seconds);
        if state
            .store
            .claim_alert_rule(&definition.id, seen, next)
            .await
            .change_context(ObservabilityError::InternalServerError)
            .attach_printable("Failed to claim alert rule")?
        {
            claimed.push(definition);
        }
    }
    Ok(claimed)
}

pub async fn evaluate_metrics<P: MetricsProvider>(
    provider: &P,
    metrics_query: P::MetricsQuery,
    period: u32,
    end_offset_seconds: u32,
    thresholds: &AlertThresholds,
    now: PrimitiveDateTime,
) -> EvaluatorResult<Evaluation> {
    let (series, window, last) = fetch_window(
        provider,
        metrics_query,
        period,
        end_offset_seconds,
        LOOKBACK_SECONDS,
        now,
    )
    .await?;
    evaluate_series(series, thresholds, window, last)
}

async fn fetch_window<P: MetricsProvider>(
    provider: &P,
    metrics_query: P::MetricsQuery,
    period: u32,
    end_offset_seconds: u32,
    lookback_seconds: u32,
    now: PrimitiveDateTime,
) -> EvaluatorResult<(Vec<MetricSeries>, MetricRange, PrimitiveDateTime)> {
    if period == 0 || end_offset_seconds > 3600 {
        return Err(Report::new(EvaluatorError::InvalidTimeRange)
            .attach_printable("query period or end offset is outside supported bounds"));
    }
    let seconds =
        now.assume_utc().unix_timestamp() - i64::from(end_offset_seconds.saturating_sub(period));
    let period = i64::from(period);
    let end_seconds = seconds
        .checked_div_euclid(period)
        .map(|bucket| bucket * period)
        .ok_or(EvaluatorError::InvalidTimeRange)
        .attach_printable("evaluation period must be greater than zero")?;
    let to = OffsetDateTime::from_unix_timestamp(end_seconds)
        .map(convert_to_pdt)
        .change_context(EvaluatorError::InvalidTimeRange)?;
    let (from, last) = to
        .checked_sub(Duration::seconds(i64::from(lookback_seconds).max(period)))
        .zip(to.checked_sub(Duration::seconds(period)))
        .ok_or(EvaluatorError::InvalidTimeRange)
        .attach_printable("query evaluation time range is outside supported bounds")?;
    let window = MetricRange { from, to };
    let request = P::build_request(metrics_query, window)
        .change_context(EvaluatorError::DatasourceRequestFailed)?;
    let series = provider
        .fetch_metrics(request)
        .await
        .change_context(EvaluatorError::DatasourceRequestFailed)?;
    Ok((series, window, last))
}

fn rule_run(
    rule: &RuleDefinition,
    evaluation: Evaluation,
    now: PrimitiveDateTime,
) -> EvaluatorResult<RuleRun> {
    let notification = match (&evaluation.breach, evaluation.latest_point.as_ref()) {
        (Some(threshold), Some(point)) => Some(chat::create_notification(
            rule,
            now,
            chat::ChatBody::Alarm {
                evaluation: &evaluation,
                threshold,
                point,
            },
        )),
        (Some(_), None) => {
            return Err(Report::new(EvaluatorError::UnexpectedResponse)
                .attach_printable("a measured breach is missing its current datapoint"))
        }
        (None, _) => None,
    };
    let breach = match (&evaluation.breach, evaluation.latest_point.as_ref()) {
        (Some(threshold), Some(point)) => Some(Breach {
            current: point.value,
            threshold: threshold.threshold,
            description: threshold.description.clone(),
            labels: alert_labels(
                &rule.id,
                match &rule.config.query {
                    AlertQuery::GrafanaCloudwatch(query) => &query.dimensions,
                    AlertQuery::GrafanaLoki(query) => &query.context,
                },
                &evaluation.labels,
                evaluation.level,
                now,
            )?,
        }),
        _ => None,
    };
    Ok(RuleRun::Evaluated {
        level: evaluation.level,
        labels: evaluation.labels,
        breach,
        notification,
    })
}

fn alert_labels(
    rule_id: &str,
    rule_labels: &BTreeMap<String, String>,
    data_labels: &BTreeMap<String, String>,
    level: AlertEvaluationLevel,
    created_at: PrimitiveDateTime,
) -> EvaluatorResult<BTreeMap<String, String>> {
    let mut labels = normalise_labels(rule_labels)?;
    labels.extend(normalise_labels(data_labels)?);
    if labels.len() > MAX_LABELS {
        return Err(Report::new(EvaluatorError::InvalidLabel(format!(
            "rule {rule_id} produced {} labels; max {MAX_LABELS}",
            labels.len()
        ))));
    }
    let ist = created_at
        .assume_utc()
        .to_offset(UtcOffset::from_hms(5, 30, 0).change_context(EvaluatorError::InvalidTimeRange)?);
    let (year, week, _) = ist.to_iso_week_date();
    labels.insert("severity".to_owned(), level.to_string().to_lowercase());
    labels.insert("date".to_owned(), ist.date().to_string());
    labels.insert("week".to_owned(), format!("{year}-W{week:02}"));
    Ok(labels)
}

fn normalise_labels(
    labels: &BTreeMap<String, String>,
) -> EvaluatorResult<BTreeMap<String, String>> {
    let mut normalised = BTreeMap::new();
    for (key, value) in labels {
        let key = key.to_lowercase();
        let invalid = |message: String| Report::new(EvaluatorError::InvalidLabel(message));
        if RESERVED_LABELS.contains(&key.as_str()) {
            return Err(invalid(format!("label {key} is reserved")));
        }
        if key.is_empty() {
            return Err(invalid("label key is empty".to_owned()));
        }
        let key_chars = key.chars().count();
        if key_chars > MAX_LABEL_KEY_CHARS {
            return Err(invalid(format!(
                "label key {key} is {key_chars} chars; max {MAX_LABEL_KEY_CHARS}"
            )));
        }
        if !key
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '.')
        {
            return Err(invalid(format!(
                "label key {key} has characters outside [a-z0-9_.]"
            )));
        }
        let value = value.trim();
        if value.contains('\0') {
            return Err(invalid(format!("label {key} value contains a NUL byte")));
        }
        let value_chars = value.chars().count();
        if value_chars > MAX_LABEL_VALUE_CHARS {
            return Err(invalid(format!(
                "label {key} value is {value_chars} chars; max {MAX_LABEL_VALUE_CHARS}"
            )));
        }
        if normalised.insert(key.clone(), value.to_owned()).is_some() {
            return Err(invalid(format!(
                "label {key} is set more than once with different case"
            )));
        }
    }
    normalised.retain(|_, value| !value.is_empty());
    Ok(normalised)
}

async fn evaluate_rule(
    state: &AppState,
    rule: &RuleDefinition,
    now: PrimitiveDateTime,
) -> Vec<RuleRun> {
    let settings = state.conf.alert.get_inner();
    let result = async {
        let uid = &settings
            .datasources
            .get(&rule.config.query.metric_source())
            .ok_or(EvaluatorError::UnexpectedResponse)
            .attach_printable("rule metric source is not configured")?
            .uid;
        match &rule.config.query {
            AlertQuery::GrafanaCloudwatch(query) => {
                let provider =
                    GrafanaCloudwatch::new(settings.grafana.clone(), state.conf.proxy.clone());
                AlertEvaluator::evaluate(&provider, rule, query, uid, now).await
            }
            AlertQuery::GrafanaLoki(query) => {
                let provider = GrafanaLoki::new(settings.grafana.clone(), state.conf.proxy.clone());
                AlertEvaluator::evaluate(&provider, rule, query, uid, now).await
            }
        }
    }
    .await
    .and_then(|evaluations| {
        evaluations
            .into_iter()
            .map(|evaluation| rule_run(rule, evaluation, now))
            .collect::<EvaluatorResult<Vec<_>>>()
    });
    match result {
        Ok(runs) => runs,
        Err(error) => {
            let error = format_error_report(&error);
            logger::error!(tag = "evaluator_rule_error", rule_id = %rule.id, error = %error, "Rule evaluation failed");
            let notification =
                chat::create_notification(rule, now, chat::ChatBody::RuleError { error: &error });
            vec![RuleRun::Failed {
                error,
                notification,
            }]
        }
    }
}

fn build_alert_occurrences(
    rule: &RuleDefinition,
    runs: &[RuleRun],
    now: PrimitiveDateTime,
) -> Vec<alert_action::AlertFire> {
    runs.iter()
        .filter_map(|run| match run {
            RuleRun::Evaluated {
                level,
                labels: _,
                breach: Some(breach),
                notification: Some(notification),
            } => Some(alert_action::AlertFire {
                level: *level,
                occurrence: AlertOccurrence {
                    id: generate_time_ordered_id("occ"),
                    rule_id: rule.id.clone(),
                    occurrence_data: AlertOccurrenceData::V1(AlertOccurrenceDataV1 {
                        current: breach.current,
                        threshold: breach.threshold,
                        expected: None,
                        volume: None,
                        annotations: BTreeMap::from([(
                            "description".to_owned(),
                            breach.description.clone(),
                        )]),
                    }),
                    created_at: now,
                    last_modified_at: now,
                },
                labels: breach.labels.clone(),
                notification: notification.clone(),
            }),
            _ => None,
        })
        .collect()
}

async fn record_occurrences(
    state: &AppState,
    rule: &RuleDefinition,
    fires: Vec<alert_action::AlertFire>,
) -> Vec<alert_action::AlertFire> {
    let mut recorded = Vec::with_capacity(fires.len());
    for fire in fires {
        match state
            .store
            .insert_alert_occurrence(fire.occurrence, fire.labels.clone())
            .await
        {
            Ok(occurrence) => recorded.push(alert_action::AlertFire { occurrence, ..fire }),
            Err(error) => {
                logger::error!(tag = "evaluator_record_failed", rule_id = %rule.id, error = ?error, "Failed to record alert occurrence")
            }
        }
    }
    recorded
}

fn evaluate_series(
    series: Vec<MetricSeries>,
    thresholds: &AlertThresholds,
    window: MetricRange,
    last: PrimitiveDateTime,
) -> EvaluatorResult<Evaluation> {
    if series.len() > 1 {
        return Err(
            Report::new(EvaluatorError::UnexpectedResponse).attach_printable(format!(
                "query returned {} series; expected at most 1",
                series.len()
            )),
        );
    }
    let (points, labels) = series
        .into_iter()
        .next()
        .map(|series| (series.points, series.labels))
        .unwrap_or_default();
    let latest = points
        .iter()
        .filter(|point| (window.from..=last).contains(&point.timestamp))
        .max_by_key(|point| point.timestamp)
        .cloned();
    let Some(latest) = latest else {
        return Ok(Evaluation {
            level: AlertEvaluationLevel::NoData,
            latest_point: None,
            datapoints: points,
            breach: None,
            window,
            labels,
        });
    };
    if points
        .iter()
        .any(|point| point.timestamp == latest.timestamp && point.value != latest.value)
    {
        return Err(Report::new(EvaluatorError::UnexpectedResponse)
            .attach_printable("query returned conflicting values for the current timestamp"));
    }
    for (&severity, threshold) in &thresholds.severities {
        if threshold
            .comparison_operator
            .breaches(latest.value, threshold.threshold)
        {
            return Ok(Evaluation {
                level: severity.into(),
                latest_point: Some(latest),
                datapoints: points,
                breach: Some(threshold.clone()),
                window,
                labels,
            });
        }
    }
    Ok(Evaluation {
        level: AlertEvaluationLevel::Normal,
        latest_point: Some(latest),
        datapoints: points,
        breach: None,
        window,
        labels,
    })
}

async fn deliver_notification(
    state: AppState,
    destination: &str,
    notification: &Notification,
) -> Delivery {
    match notifier::notify_chat(
        state,
        destination,
        ChatNotifyRequest {
            text: Secret::new(notification.message.clone()),
            reply_to: None,
            alert: Some(ChatAlert {
                state: AlertState::Firing,
                severity: notification.severity,
                title: Secret::new(notification.title.clone()),
                region: Some(notification.region.clone()),
            }),
        },
    )
    .await
    {
        Ok(Outcome::Delivered(receipt)) => {
            logger::info!(tag = "evaluator_notification", heading = %notification.heading, destination = %destination, message_id = ?receipt.message_id, "Evaluator notification delivered");
            Delivery {
                delivered: true,
                error: None,
            }
        }
        Ok(Outcome::Refused(refusal)) => {
            let error = format!("chat destination refused notification: {}", refusal.code);
            logger::error!(tag = "evaluator_notification", heading = %notification.heading, destination = %destination, error = %error, "Evaluator notification refused");
            Delivery {
                delivered: false,
                error: Some(error),
            }
        }
        Err(error) => {
            let error = format_error_report(&error);
            logger::error!(tag = "evaluator_notification", heading = %notification.heading, destination = %destination, error = %error, "Evaluator notification failed");
            Delivery {
                delivered: false,
                error: Some(error),
            }
        }
    }
}

fn format_error_report<C: error_stack::Context>(error: &Report<C>) -> String {
    let mut parts = Vec::new();
    for frame in error.frames() {
        let part = match frame.kind() {
            FrameKind::Context(context) => Some(context.to_string()),
            FrameKind::Attachment(AttachmentKind::Printable(attachment)) => {
                Some(attachment.to_string())
            }
            FrameKind::Attachment(_) => None,
        };
        if let Some(part) = part {
            if !part.is_empty() && parts.last() != Some(&part) {
                parts.push(part);
            }
        }
    }
    parts.join(": ")
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use common_types::alert_rules::{ComparisonOperator, Severity, SeverityThreshold};
    use external_services::metrics_provider::MetricPoint;
    use time::macros::datetime;

    use super::*;

    fn thresholds(entries: &[(Severity, f64, ComparisonOperator)]) -> AlertThresholds {
        AlertThresholds {
            severities: entries
                .iter()
                .map(|(severity, threshold, operator)| {
                    (
                        *severity,
                        SeverityThreshold {
                            threshold: *threshold,
                            comparison_operator: *operator,
                            description: String::new(),
                            destination: severity.to_string(),
                        },
                    )
                })
                .collect(),
        }
    }

    #[test]
    fn newest_complete_unsorted_sample_drives_priority_and_boundaries() {
        let window = MetricRange {
            from: datetime!(2026-03-18 10:00:00),
            to: datetime!(2026-03-18 10:06:00),
        };
        let result = evaluate_series(
            vec![MetricSeries {
                labels: Default::default(),
                points: vec![
                    MetricPoint {
                        timestamp: datetime!(2026-03-18 10:05:00),
                        value: 90.0,
                    },
                    MetricPoint {
                        timestamp: datetime!(2026-03-18 10:04:00),
                        value: 100.0,
                    },
                    MetricPoint {
                        timestamp: datetime!(2026-03-18 10:06:00),
                        value: 200.0,
                    },
                ],
            }],
            &thresholds(&[
                (
                    Severity::Info,
                    80.0,
                    ComparisonOperator::GreaterThanThreshold,
                ),
                (
                    Severity::Critical,
                    90.0,
                    ComparisonOperator::GreaterThanOrEqualToThreshold,
                ),
            ]),
            window,
            datetime!(2026-03-18 10:05:00),
        )
        .unwrap();
        assert_eq!(result.level, AlertEvaluationLevel::Critical);
        assert_eq!(
            result.latest_point,
            Some(MetricPoint {
                timestamp: datetime!(2026-03-18 10:05:00),
                value: 90.0,
            })
        );
        // Preserve older and too-new returned points as context, not evaluation inputs.
        assert_eq!(result.datapoints.len(), 3);
        assert_eq!(result.datapoints[1].value, 100.0);
        assert_eq!(result.datapoints[2].timestamp, window.to);
    }

    #[test]
    fn empty_is_no_data_and_normal_is_not_a_severity() {
        let window = MetricRange {
            from: datetime!(2026-03-18 10:00:00),
            to: datetime!(2026-03-18 10:06:00),
        };
        let configured = thresholds(&[(
            Severity::Warning,
            10.0,
            ComparisonOperator::GreaterThanThreshold,
        )]);
        assert_eq!(
            evaluate_series(vec![], &configured, window, datetime!(2026-03-18 10:05:00))
                .unwrap()
                .level,
            AlertEvaluationLevel::NoData
        );
        assert_eq!(
            evaluate_series(
                vec![MetricSeries {
                    labels: Default::default(),
                    points: vec![MetricPoint {
                        timestamp: datetime!(2026-03-18 10:05:00),
                        value: 10.0
                    }]
                }],
                &configured,
                window,
                datetime!(2026-03-18 10:05:00)
            )
            .unwrap()
            .level,
            AlertEvaluationLevel::Normal
        );
    }

    #[test]
    fn context_points_do_not_turn_no_data_or_normal_into_an_alarm() {
        let window = MetricRange {
            from: datetime!(2026-03-18 10:00:00),
            to: datetime!(2026-03-18 10:06:00),
        };
        let configured = thresholds(&[(
            Severity::Critical,
            10.0,
            ComparisonOperator::GreaterThanThreshold,
        )]);
        let points = vec![
            MetricPoint {
                timestamp: datetime!(2026-03-18 09:59:00),
                value: 100.0,
            },
            MetricPoint {
                timestamp: datetime!(2026-03-18 10:06:00),
                value: 200.0,
            },
        ];
        let no_data = evaluate_series(
            vec![MetricSeries {
                labels: Default::default(),
                points: points.clone(),
            }],
            &configured,
            window,
            datetime!(2026-03-18 10:05:00),
        )
        .unwrap();
        assert_eq!(no_data.level, AlertEvaluationLevel::NoData);
        assert_eq!(no_data.latest_point, None);
        assert_eq!(no_data.datapoints, points);
        assert_eq!(no_data.breach, None);

        let selected = MetricPoint {
            timestamp: datetime!(2026-03-18 10:05:00),
            value: 1.0,
        };
        let mut points = points;
        points.push(MetricPoint {
            timestamp: datetime!(2026-03-18 10:04:00),
            value: 100.0,
        });
        points.push(selected.clone());
        let normal = evaluate_series(
            vec![MetricSeries {
                labels: Default::default(),
                points: points.clone(),
            }],
            &configured,
            window,
            datetime!(2026-03-18 10:05:00),
        )
        .unwrap();
        assert_eq!(normal.level, AlertEvaluationLevel::Normal);
        assert_eq!(normal.latest_point, Some(selected));
        assert_eq!(normal.datapoints, points);
        assert_eq!(normal.breach, None);
    }

    #[test]
    fn multiple_series_and_conflicting_newest_duplicates_are_rejected() {
        let window = MetricRange {
            from: datetime!(2026-03-18 10:00:00),
            to: datetime!(2026-03-18 10:06:00),
        };
        let configured = AlertThresholds {
            severities: BTreeMap::new(),
        };
        assert!(evaluate_series(
            vec![
                MetricSeries {
                    points: vec![],
                    labels: Default::default()
                },
                MetricSeries {
                    points: vec![],
                    labels: Default::default()
                }
            ],
            &configured,
            window,
            datetime!(2026-03-18 10:05:00)
        )
        .is_err());
        assert!(evaluate_series(
            vec![MetricSeries {
                labels: Default::default(),
                points: vec![
                    MetricPoint {
                        timestamp: datetime!(2026-03-18 10:05:00),
                        value: 1.0
                    },
                    MetricPoint {
                        timestamp: datetime!(2026-03-18 10:05:00),
                        value: 2.0
                    },
                ]
            }],
            &configured,
            window,
            datetime!(2026-03-18 10:05:00)
        )
        .is_err());
    }

    fn map(entries: &[(&str, &str)]) -> BTreeMap<String, String> {
        entries
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect()
    }

    fn label_error(rule_labels: &[(&str, &str)], data_labels: &[(&str, &str)]) -> String {
        format_error_report(
            &alert_labels(
                "r1",
                &map(rule_labels),
                &map(data_labels),
                AlertEvaluationLevel::Warning,
                datetime!(2026-03-18 10:00:00),
            )
            .unwrap_err(),
        )
    }

    #[test]
    fn labels_merge_rule_and_data_with_data_winning_and_engine_labels_added() {
        let labels = alert_labels(
            "r1",
            &map(&[
                ("Service", " router "),
                ("flow", "rule"),
                ("team", "payments"),
            ]),
            &map(&[("flow", "A"), ("Team", "  "), ("pod", "")]),
            AlertEvaluationLevel::Critical,
            datetime!(2026-03-18 10:00:00),
        )
        .unwrap();
        assert_eq!(
            labels,
            map(&[
                ("service", "router"),
                ("flow", "A"),
                ("team", "payments"),
                ("severity", "critical"),
                ("date", "2026-03-18"),
                ("week", "2026-W12"),
            ])
        );
    }

    #[test]
    fn date_and_week_are_in_ist_including_year_edges() {
        let labels = |at| {
            alert_labels(
                "r1",
                &BTreeMap::new(),
                &BTreeMap::new(),
                AlertEvaluationLevel::Info,
                at,
            )
            .unwrap()
        };
        let new_year = labels(datetime!(2026-12-31 20:00:00));
        assert_eq!(new_year.get("date").map(String::as_str), Some("2027-01-01"));
        assert_eq!(new_year.get("week").map(String::as_str), Some("2026-W53"));
        let before_midnight = labels(datetime!(2026-12-31 18:29:59));
        assert_eq!(
            before_midnight.get("date").map(String::as_str),
            Some("2026-12-31")
        );
        let iso_next_year = labels(datetime!(2024-12-30 00:00:00));
        assert_eq!(
            iso_next_year.get("date").map(String::as_str),
            Some("2024-12-30")
        );
        assert_eq!(
            iso_next_year.get("week").map(String::as_str),
            Some("2025-W01")
        );
        assert_eq!(
            labels(datetime!(2026-03-18 10:00:00))
                .get("severity")
                .map(String::as_str),
            Some("info")
        );
    }

    #[test]
    fn label_count_is_limited_to_forty_before_engine_labels() {
        let forty: Vec<(String, String)> =
            (0..40).map(|i| (format!("k{i}"), "v".to_owned())).collect();
        let data: BTreeMap<String, String> = forty.into_iter().collect();
        let labels = alert_labels(
            "r1",
            &BTreeMap::new(),
            &data,
            AlertEvaluationLevel::Warning,
            datetime!(2026-03-18 10:00:00),
        )
        .unwrap();
        assert_eq!(labels.len(), 43);
        let mut data = data;
        data.insert("k40".to_owned(), "v".to_owned());
        let error = format_error_report(
            &alert_labels(
                "r1",
                &map(&[("service", "router")]),
                &data,
                AlertEvaluationLevel::Warning,
                datetime!(2026-03-18 10:00:00),
            )
            .unwrap_err(),
        );
        assert_eq!(error, "rule r1 produced 42 labels; max 40");
    }

    #[test]
    fn label_keys_and_values_are_validated() {
        let long_value = "x".repeat(312);
        assert_eq!(
            label_error(&[], &[("msg", long_value.as_str())]),
            "label msg value is 312 chars; max 255"
        );
        let unicode = "é".repeat(255);
        let labels = alert_labels(
            "r1",
            &BTreeMap::new(),
            &map(&[("msg", unicode.as_str())]),
            AlertEvaluationLevel::Warning,
            datetime!(2026-03-18 10:00:00),
        )
        .unwrap();
        assert_eq!(
            labels.get("msg").map(String::as_str),
            Some(unicode.as_str())
        );
        let unicode = "é".repeat(256);
        assert_eq!(
            label_error(&[], &[("msg", unicode.as_str())]),
            "label msg value is 256 chars; max 255"
        );
        let long_key = "k".repeat(65);
        assert_eq!(
            label_error(&[], &[(long_key.as_str(), "v")]),
            format!("label key {long_key} is 65 chars; max 64")
        );
        assert!(alert_labels(
            "r1",
            &BTreeMap::new(),
            &map(&[("k".repeat(64).as_str(), "v")]),
            AlertEvaluationLevel::Warning,
            datetime!(2026-03-18 10:00:00),
        )
        .is_ok());
        assert_eq!(
            label_error(&[], &[("bad-key", "v")]),
            "label key bad-key has characters outside [a-z0-9_.]"
        );
        assert_eq!(
            label_error(&[], &[("bad\0key", "v")]),
            "label key bad\0key has characters outside [a-z0-9_.]"
        );
        assert_eq!(label_error(&[], &[("", "v")]), "label key is empty");
        assert_eq!(
            label_error(&[], &[("msg", "a\0b")]),
            "label msg value contains a NUL byte"
        );
    }

    #[test]
    fn case_clashes_and_reserved_keys_are_rejected() {
        assert_eq!(
            label_error(&[], &[("Node", "a"), ("node", "b")]),
            "label node is set more than once with different case"
        );
        assert_eq!(
            label_error(&[], &[("Node", "a"), ("node", "")]),
            "label node is set more than once with different case"
        );
        for key in ["rule", "severity", "date", "week", "datasource", "Severity"] {
            assert_eq!(
                label_error(&[], &[(key, "x")]),
                format!("label {} is reserved", key.to_lowercase())
            );
        }
        assert_eq!(
            label_error(&[("severity", "x")], &[]),
            "label severity is reserved"
        );
    }
}
