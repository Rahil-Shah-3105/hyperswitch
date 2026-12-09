use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::alert_rules::Severity;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AlertActionConfig {
    Notification(NotificationConfig),
    Silence(SilenceConfig),
    Grouping(GroupingConfig),
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotificationConfig {
    pub destination: String,
    pub severities: Vec<Severity>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SilenceConfig {
    pub matchers: Vec<Matcher>,
    #[serde(with = "common_utils::custom_serde::iso8601")]
    pub starts_at: time::PrimitiveDateTime,
    #[serde(with = "common_utils::custom_serde::iso8601")]
    pub ends_at: time::PrimitiveDateTime,
    pub description: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupingConfig {
    pub matchers: Vec<Matcher>,
    pub group_by: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Matcher {
    pub key: String,
    pub op: MatchOperator,
    pub value: String,
}

impl Matcher {
    pub fn matches(&self, labels: &BTreeMap<String, String>) -> bool {
        (labels.get(&self.key) == Some(&self.value)) == (self.op == MatchOperator::Eq)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchOperator {
    Eq,
    Ne,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn matcher(key: &str, op: MatchOperator, value: &str) -> Matcher {
        Matcher {
            key: key.to_owned(),
            op,
            value: value.to_owned(),
        }
    }

    #[test]
    fn matchers_compare_labels_by_operator() {
        let labels = BTreeMap::from([("cluster".to_owned(), "c1".to_owned())]);
        let all_match =
            |matchers: &[Matcher]| matchers.iter().all(|matcher| matcher.matches(&labels));
        assert!(all_match(&[matcher("cluster", MatchOperator::Eq, "c1")]));
        assert!(!all_match(&[matcher("cluster", MatchOperator::Eq, "c2")]));
        assert!(all_match(&[matcher("cluster", MatchOperator::Ne, "c2")]));
        assert!(!all_match(&[matcher("cluster", MatchOperator::Ne, "c1")]));
        assert!(all_match(&[matcher("topic", MatchOperator::Ne, "t1")]));
        assert!(!all_match(&[matcher("topic", MatchOperator::Eq, "t1")]));
        assert!(all_match(&[]));
        assert!(!all_match(&[
            matcher("cluster", MatchOperator::Eq, "c1"),
            matcher("cluster", MatchOperator::Ne, "c1")
        ]));
    }
}
