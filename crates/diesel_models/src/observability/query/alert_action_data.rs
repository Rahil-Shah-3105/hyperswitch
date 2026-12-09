use diesel::prelude::*;
use error_stack::report;

use crate::{
    errors::DatabaseError,
    observability::{
        alert_action_data::{AlertActionData, AlertActionDataNew},
        schema::alert_action_data::{self, dsl},
    },
    query::generics::{self, db_metrics::DatabaseOperation},
    DatabaseConnectionWithContext, StorageResult,
};

impl AlertActionDataNew {
    pub async fn insert(
        self,
        conn: &DatabaseConnectionWithContext<'_>,
    ) -> StorageResult<AlertActionData> {
        generics::generic_insert(conn, self).await
    }
}

impl AlertActionData {
    pub async fn find_optional_by_occurrence_id_action_id(
        conn: &DatabaseConnectionWithContext<'_>,
        occurrence_id: String,
        action_id: String,
    ) -> StorageResult<Option<Self>> {
        let query = dsl::alert_action_data
            .filter(dsl::occurrence_id.eq(occurrence_id))
            .filter(dsl::action_id.eq(action_id))
            .select(Self::as_select());
        conn.track_first::<alert_action_data::table, _, _>(DatabaseOperation::FindOne, query)
            .await
            .optional()
            .map_err(|error| report!(error).change_context(DatabaseError::Others))
    }
}
