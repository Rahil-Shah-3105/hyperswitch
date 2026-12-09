use std::{collections::BTreeMap, fmt};

use common_types::alert_rules::{AlertRuleConfig, Severity, SeverityThreshold};
use common_utils::errors::CustomResult;
use error_stack::{Report, ResultExt};
use external_services::metrics_provider::{MetricPoint, MetricRange};
use serde::Deserialize;
use time::{PrimitiveDateTime, UtcOffset};

use crate::{
    domain::notifier::chat::AlertSeverity, domain_models::alert_occurrence::AlertOccurrence,
};

const MAX_LABELS: usize = 40;
const MAX_LABEL_KEY_CHARS: usize = 64;
const MAX_LABEL_VALUE_CHARS: usize = 255;
const RESERVED_LABELS: [&str; 5] = ["rule", "severity", "date", "week", "datasource"];

#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleDefinition {
    pub id: String,
    pub name: String,
    pub config: AlertRuleConfig,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum AlertEvaluationLevel {
    Normal,
    NoData,
    Info,
    Warning,
    Critical,
}

impl fmt::Display for AlertEvaluationLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Normal => "NORMAL",
            Self::NoData => "NO_DATA",
            Self::Info => "INFO",
            Self::Warning => "WARNING",
            Self::Critical => "CRITICAL",
        })
    }
}

impl From<Severity> for AlertEvaluationLevel {
    fn from(severity: Severity) -> Self {
        match severity {
            Severity::Critical => Self::Critical,
            Severity::Warning => Self::Warning,
            Severity::Info => Self::Info,
        }
    }
}

#[derive(Clone)]
pub struct Notification {
    pub heading: String,
    pub title: String,
    pub severity: AlertSeverity,
    pub region: String,
    pub message: String,
}

pub struct AlertOccurrenceDetails {
    pub level: AlertEvaluationLevel,
    pub occurrence: AlertOccurrence,
    pub labels: BTreeMap<String, String>,
    pub notification: Notification,
}

pub struct Breach {
    pub current: f64,
    pub threshold: f64,
    pub description: String,
    pub labels: BTreeMap<String, String>,
}

pub enum RuleRun {
    Evaluated {
        level: AlertEvaluationLevel,
        labels: BTreeMap<String, String>,
        breach: Option<Breach>,
        notification: Option<Notification>,
    },
    Failed {
        error: String,
        notification: Notification,
    },
}

pub struct Delivery {
    pub delivered: bool,
    pub error: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Evaluation {
    pub level: AlertEvaluationLevel,
    pub latest_point: Option<MetricPoint>,
    pub datapoints: Vec<MetricPoint>,
    pub breach: Option<SeverityThreshold>,
    pub window: MetricRange,
    pub labels: BTreeMap<String, String>,
}

#[derive(Debug, thiserror::Error)]
pub enum EvaluatorError {
    #[error("data source request failed")]
    DatasourceRequestFailed,
    #[error("data source returned an unexpected response")]
    UnexpectedResponse,
    #[error("evaluation time range is invalid")]
    InvalidTimeRange,
    #[error("{0}")]
    InvalidLabel(String),
}

pub type EvaluatorResult<T> = CustomResult<T, EvaluatorError>;

#[cfg(test)]
mod display_tests {
    use super::AlertEvaluationLevel;

    #[test]
    fn alert_level_display_keeps_message_format() {
        for (level, expected) in [
            (AlertEvaluationLevel::Normal, "NORMAL"),
            (AlertEvaluationLevel::NoData, "NO_DATA"),
            (AlertEvaluationLevel::Info, "INFO"),
            (AlertEvaluationLevel::Warning, "WARNING"),
            (AlertEvaluationLevel::Critical, "CRITICAL"),
        ] {
            assert_eq!(level.to_string(), expected);
        }
    }
}

pub fn alert_labels(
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

pub fn normalise_labels(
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
