use diesel::{Identifiable, Insertable, Queryable, Selectable};
use time::PrimitiveDateTime;

use crate::observability::schema::alert_action_data;

#[derive(Clone, Debug, Insertable, serde::Serialize, serde::Deserialize)]
#[diesel(table_name = alert_action_data)]
pub struct AlertActionDataNew {
    pub occurrence_id: String,
    pub action_id: String,
    pub action_version: i32,
    pub metadata: AlertActionMetadata,
    pub created_at: PrimitiveDateTime,
    pub last_modified_at: PrimitiveDateTime,
}

#[derive(
    Clone, Debug, Identifiable, Queryable, Selectable, serde::Serialize, serde::Deserialize,
)]
#[diesel(table_name = alert_action_data, primary_key(occurrence_id, action_id), check_for_backend(diesel::pg::Pg))]
pub struct AlertActionData {
    pub occurrence_id: String,
    pub action_id: String,
    pub action_version: i32,
    pub metadata: AlertActionMetadata,
    pub created_at: PrimitiveDateTime,
    pub last_modified_at: PrimitiveDateTime,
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
pub enum AlertActionMetadata {
    V1(AlertActionMetadataV1),
}

#[derive(Clone, Debug, PartialEq, serde::Deserialize, serde::Serialize)]
pub struct AlertActionMetadataV1 {
    pub status: AlertActionDataStatus,
    pub thread_id: Option<String>,
    pub message_id: Option<String>,
    pub error: Option<String>,
}

common_utils::impl_to_sql_from_sql_json!(AlertActionMetadata);

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertActionDataStatus {
    Sent,
    Muted,
    Skipped,
    Failed,
}
