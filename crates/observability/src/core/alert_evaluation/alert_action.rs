use std::collections::BTreeMap;

use hyperswitch_masking::Secret;
use time::PrimitiveDateTime;

use super::format_error_report;
use crate::{
    core::notifier,
    domain::notifier::{
        chat::{AlertState, ChatAlert},
        Outcome,
    },
    domain_models::{
        alert_action::{
            AlertAction, AlertActionConfig, AlertActionData, AlertActionDataStatus,
            AlertActionMetadata, AlertActionMetadataV1, GroupingConfig, NotificationConfig,
            SilenceConfig,
        },
        alert_occurrence::AlertOccurrence,
        evaluator::{AlertEvaluationLevel, AlertOccurrenceDetails},
    },
    logger,
    state::AppState,
    types::ChatNotifyRequest,
};

struct ActionFlow<'a> {
    occurrence: &'a AlertOccurrence,
    labels: &'a BTreeMap<String, String>,
    context: ActionContext,
}

struct ActionContext {
    notification: NotificationContext,
}

struct NotificationContext {
    is_silenced: bool,
    previous_occurrence_id: Option<String>,
}

pub async fn apply_alert_actions(
    state: &AppState,
    actions: &[AlertAction],
    occurrences: Vec<AlertOccurrenceDetails>,
    now: PrimitiveDateTime,
) {
    for details in &occurrences {
        let mut flow = ActionFlow {
            occurrence: &details.occurrence,
            labels: &details.labels,
            context: ActionContext {
                notification: NotificationContext {
                    is_silenced: false,
                    previous_occurrence_id: None,
                },
            },
        };
        for action in actions {
            match &action.config {
                AlertActionConfig::Silence(config) => apply_silence(&mut flow, config, now),
                AlertActionConfig::Grouping(config) => {
                    apply_grouping(state, &mut flow, config).await
                }
                AlertActionConfig::Notification(config) => {
                    apply_notification(state, &flow, action, config, details, now).await
                }
            }
        }
    }
}

fn apply_silence<'a>(flow: &mut ActionFlow<'a>, config: &SilenceConfig, now: PrimitiveDateTime) {
    if config
        .matchers
        .iter()
        .all(|matcher| matcher.matches(flow.labels))
        && config.starts_at <= now
        && now < config.ends_at
    {
        flow.context.notification.is_silenced = true;
    }
}

async fn apply_grouping<'a>(state: &AppState, flow: &mut ActionFlow<'a>, config: &GroupingConfig) {
    if !config
        .matchers
        .iter()
        .all(|matcher| matcher.matches(flow.labels))
    {
        return;
    }
    let Some(group) = config
        .group_by
        .iter()
        .map(|key| {
            flow.labels
                .get(key)
                .map(|value| (key.clone(), value.clone()))
        })
        .collect::<Option<Vec<_>>>()
    else {
        return;
    };
    match state
        .store
        .find_previous_alert_occurrence_id_by_rule_id_labels_optional(
            flow.occurrence.rule_id.clone(),
            flow.occurrence.id.clone(),
            group,
        )
        .await
    {
        Ok(previous) => flow.context.notification.previous_occurrence_id = previous,
        Err(error) => {
            logger::error!(tag = "alert_action_failed", occurrence_id = %flow.occurrence.id, error = ?error, "Failed to find the previous occurrence in the group")
        }
    }
}

async fn apply_notification<'a>(
    state: &AppState,
    flow: &ActionFlow<'a>,
    action: &AlertAction,
    config: &NotificationConfig,
    details: &AlertOccurrenceDetails,
    now: PrimitiveDateTime,
) {
    let thread_id = match &flow.context.notification.previous_occurrence_id {
        Some(previous) => state
            .store
            .find_alert_action_data_by_occurrence_id_action_id_optional(
                previous.clone(),
                action.id.clone(),
            )
            .await
            .unwrap_or_else(|error| {
                logger::error!(tag = "alert_action_failed", occurrence_id = %flow.occurrence.id, action_id = %action.id, error = ?error, "Failed to find the previous occurrence's thread");
                None
            })
            .filter(|data| data.action_version == action.version)
            .and_then(|data| {
                let AlertActionMetadata::V1(metadata) = data.metadata;
                metadata.thread_id
            }),
        None => None,
    };
    let wanted = config
        .severities
        .iter()
        .any(|severity| AlertEvaluationLevel::from(*severity) == details.level);
    let (status, message_id, error) = if flow.context.notification.is_silenced {
        (AlertActionDataStatus::Muted, None, None)
    } else if !wanted {
        (AlertActionDataStatus::Skipped, None, None)
    } else {
        match notifier::notify_chat(
            state.clone(),
            &config.destination,
            ChatNotifyRequest {
                text: Secret::new(details.notification.message.clone()),
                reply_to: thread_id.clone(),
                alert: Some(ChatAlert {
                    state: AlertState::Firing,
                    severity: details.notification.severity,
                    title: Secret::new(details.notification.title.clone()),
                    region: Some(details.notification.region.clone()),
                }),
            },
        )
        .await
        {
            Ok(Outcome::Delivered(receipt)) => {
                (AlertActionDataStatus::Sent, receipt.message_id, None)
            }
            Ok(Outcome::Refused(refusal)) => (
                AlertActionDataStatus::Failed,
                None,
                Some(format!(
                    "chat destination refused notification: {}",
                    refusal.code
                )),
            ),
            Err(error) => (
                AlertActionDataStatus::Failed,
                None,
                Some(format_error_report(&error)),
            ),
        }
    };
    let metadata = AlertActionMetadata::V1(AlertActionMetadataV1 {
        status,
        thread_id: thread_id.or_else(|| message_id.clone()),
        message_id,
        error,
    });
    if let Err(error) = state
        .store
        .insert_alert_action_data(AlertActionData {
            occurrence_id: flow.occurrence.id.clone(),
            action_id: action.id.clone(),
            action_version: action.version,
            metadata,
            created_at: now,
            last_modified_at: now,
        })
        .await
    {
        logger::error!(tag = "alert_action_failed", occurrence_id = %flow.occurrence.id, action_id = %action.id, error = ?error, "Failed to record the notification action result");
    }
}

#[cfg(test)]
mod tests {
    use time::macros::datetime;

    use super::*;
    use crate::domain_models::{
        alert_action::{MatchOperator, Matcher},
        alert_occurrence::{AlertOccurrenceData, AlertOccurrenceDataV1},
    };

    fn matcher(key: &str, op: MatchOperator, value: &str) -> Matcher {
        Matcher {
            key: key.to_owned(),
            op,
            value: value.to_owned(),
        }
    }

    #[test]
    fn silence_window_includes_start_and_excludes_end() {
        let occurrence = AlertOccurrence {
            id: "occ_1".to_owned(),
            rule_id: "rule".to_owned(),
            occurrence_data: AlertOccurrenceData::V1(AlertOccurrenceDataV1 {
                current: 1.0,
                threshold: 0.0,
                expected: None,
                volume: None,
                annotations: BTreeMap::new(),
            }),
            created_at: datetime!(2026-12-07 10:00:00),
            last_modified_at: datetime!(2026-12-07 10:00:00),
        };
        let labels = BTreeMap::from([("cluster".to_owned(), "c1".to_owned())]);
        let config = SilenceConfig {
            matchers: vec![matcher("cluster", MatchOperator::Eq, "c1")],
            starts_at: datetime!(2026-12-07 10:00:00),
            ends_at: datetime!(2026-12-07 11:00:00),
            description: "window".to_owned(),
        };
        let silenced_at = |now| {
            let mut flow = ActionFlow {
                occurrence: &occurrence,
                labels: &labels,
                context: ActionContext {
                    notification: NotificationContext {
                        is_silenced: false,
                        previous_occurrence_id: None,
                    },
                },
            };
            apply_silence(&mut flow, &config, now);
            flow.context.notification.is_silenced
        };
        assert!(!silenced_at(datetime!(2026-12-07 09:59:59.999999)));
        assert!(silenced_at(datetime!(2026-12-07 10:00:00)));
        assert!(silenced_at(datetime!(2026-12-07 10:59:59.999999)));
        assert!(!silenced_at(datetime!(2026-12-07 11:00:00)));
    }
}
