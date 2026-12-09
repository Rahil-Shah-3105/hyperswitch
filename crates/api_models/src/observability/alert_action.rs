use common_types::alert_actions::AlertActionConfig;
use serde::{Deserialize, Serialize};
use time::PrimitiveDateTime;

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertActionStatus {
    Active,
    Inactive,
}

#[derive(Clone, Debug, Deserialize)]
pub struct AlertActionCreateRequest {
    pub rule_id: String,
    #[serde(flatten)]
    pub config: AlertActionConfig,
    pub priority: Option<i32>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct AlertActionUpdateRequest {
    pub version: i32,
    #[serde(flatten)]
    pub config: AlertActionConfig,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlertActionDeactivateRequest {
    pub version: i32,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlertActionReorderRequest {
    pub rule_id: String,
    pub action_ids: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct AlertActionResponse {
    pub id: String,
    pub version: i32,
    pub rule_id: String,
    #[serde(flatten)]
    pub config: AlertActionConfig,
    pub status: AlertActionStatus,
    pub priority: i32,
    pub created_by: String,
    #[serde(with = "common_utils::custom_serde::iso8601")]
    pub created_at: PrimitiveDateTime,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlertActionListConstraints {
    pub rule_id: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct AlertActionListResponse {
    pub items: Vec<AlertActionResponse>,
}
