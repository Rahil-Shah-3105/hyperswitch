pub use common_types::alert_actions::{
    AlertActionConfig, GroupingConfig, MatchOperator, Matcher, NotificationConfig, SilenceConfig,
};
pub use data_storage::{AlertActionDataStatus, AlertActionMetadata, AlertActionMetadataV1};
use diesel_models::observability::{alert_action as storage, alert_action_data as data_storage};
use storage::AlertActionConfigData;
pub use storage::AlertActionStatus;
use time::PrimitiveDateTime;

#[derive(Clone, Debug, Default)]
pub struct AlertActionListParams {
    pub rule_id: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct AlertAction {
    pub id: String,
    pub version: i32,
    pub rule_id: String,
    pub config: AlertActionConfig,
    pub status: AlertActionStatus,
    pub priority: i32,
    pub created_by: String,
    pub created_at: PrimitiveDateTime,
}

impl From<AlertAction> for storage::AlertActionNew {
    fn from(action: AlertAction) -> Self {
        Self {
            id: action.id,
            version: action.version,
            rule_id: action.rule_id,
            config: AlertActionConfigData::V1(action.config),
            status: action.status,
            priority: action.priority,
            created_by: action.created_by,
            created_at: action.created_at,
        }
    }
}

impl From<storage::AlertAction> for AlertAction {
    fn from(row: storage::AlertAction) -> Self {
        let AlertActionConfigData::V1(config) = row.config;
        Self {
            id: row.id,
            version: row.version,
            rule_id: row.rule_id,
            config,
            status: row.status,
            priority: row.priority,
            created_by: row.created_by,
            created_at: row.created_at,
        }
    }
}

impl From<api_models::observability::alert_action::AlertActionListConstraints>
    for AlertActionListParams
{
    fn from(
        constraints: api_models::observability::alert_action::AlertActionListConstraints,
    ) -> Self {
        Self {
            rule_id: constraints.rule_id,
        }
    }
}

impl From<AlertAction> for api_models::observability::alert_action::AlertActionResponse {
    fn from(action: AlertAction) -> Self {
        Self {
            id: action.id,
            version: action.version,
            rule_id: action.rule_id,
            config: action.config,
            status: match action.status {
                AlertActionStatus::Active => {
                    api_models::observability::alert_action::AlertActionStatus::Active
                }
                AlertActionStatus::Inactive => {
                    api_models::observability::alert_action::AlertActionStatus::Inactive
                }
            },
            priority: action.priority,
            created_by: action.created_by,
            created_at: action.created_at,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct AlertActionData {
    pub occurrence_id: String,
    pub action_id: String,
    pub action_version: i32,
    pub metadata: AlertActionMetadata,
    pub created_at: PrimitiveDateTime,
    pub last_modified_at: PrimitiveDateTime,
}

impl From<AlertActionData> for data_storage::AlertActionDataNew {
    fn from(data: AlertActionData) -> Self {
        Self {
            occurrence_id: data.occurrence_id,
            action_id: data.action_id,
            action_version: data.action_version,
            metadata: data.metadata,
            created_at: data.created_at,
            last_modified_at: data.last_modified_at,
        }
    }
}

impl From<data_storage::AlertActionData> for AlertActionData {
    fn from(row: data_storage::AlertActionData) -> Self {
        Self {
            occurrence_id: row.occurrence_id,
            action_id: row.action_id,
            action_version: row.action_version,
            metadata: row.metadata,
            created_at: row.created_at,
            last_modified_at: row.last_modified_at,
        }
    }
}
