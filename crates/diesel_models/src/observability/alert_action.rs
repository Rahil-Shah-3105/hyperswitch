pub use common_enums::AlertActionStatus;
use common_types::alert_actions::AlertActionConfig;
use diesel::{Identifiable, Insertable, Queryable, Selectable};
use time::PrimitiveDateTime;

use crate::observability::schema::alert_action;

#[derive(Clone, Debug, Insertable, serde::Serialize, serde::Deserialize)]
#[diesel(table_name = alert_action)]
pub struct AlertActionNew {
    pub id: String,
    pub version: i32,
    pub rule_id: String,
    pub config: AlertActionConfigData,
    pub status: AlertActionStatus,
    pub priority: i32,
    pub created_by: String,
    pub created_at: PrimitiveDateTime,
}

#[derive(
    Clone, Debug, Identifiable, Queryable, Selectable, serde::Serialize, serde::Deserialize,
)]
#[diesel(table_name = alert_action, primary_key(id, version), check_for_backend(diesel::pg::Pg))]
pub struct AlertAction {
    pub id: String,
    pub version: i32,
    pub rule_id: String,
    pub config: AlertActionConfigData,
    pub status: AlertActionStatus,
    pub priority: i32,
    pub created_by: String,
    pub created_at: PrimitiveDateTime,
}

#[derive(
    Clone,
    Debug,
    PartialEq,
    serde::Deserialize,
    serde::Serialize,
    diesel::AsExpression,
    diesel::FromSqlRow,
)]
#[diesel(sql_type = diesel::sql_types::Jsonb)]
#[serde(tag = "version", rename_all = "snake_case")]
pub enum AlertActionConfigData {
    V1(AlertActionConfig),
}

common_utils::impl_to_sql_from_sql_json!(AlertActionConfigData);
