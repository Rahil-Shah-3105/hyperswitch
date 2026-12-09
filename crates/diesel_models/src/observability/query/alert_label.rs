use diesel::prelude::*;
use error_stack::report;

use crate::{
    errors::DatabaseError,
    observability::{
        alert_label::AlertLabel,
        schema::alert_label::{self, dsl},
    },
    query::generics::db_metrics::DatabaseOperation,
    DatabaseConnectionWithContext, StorageResult,
};

impl AlertLabel {
    pub async fn find_optional_previous_occurrence_id_by_rule_id_labels(
        conn: &DatabaseConnectionWithContext<'_>,
        rule_id: String,
        occurrence_id: String,
        labels: Vec<(String, String)>,
    ) -> StorageResult<Option<String>> {
        let mut labels = labels.into_iter();
        let Some((key, value)) = labels.next() else {
            return Ok(None);
        };
        let mut query = crate::list::into_boxed_list(
            dsl::alert_label
                .select(dsl::occurrence_id)
                .filter(dsl::rule_id.eq(rule_id.clone()))
                .filter(dsl::key.eq(key))
                .filter(dsl::value.eq(value))
                .filter(dsl::occurrence_id.lt(occurrence_id)),
        );
        let grouped = diesel::alias!(alert_label as grouped);
        for (key, value) in labels {
            query = query.filter(
                dsl::occurrence_id.eq_any(
                    grouped
                        .select(grouped.field(dsl::occurrence_id))
                        .filter(grouped.field(dsl::rule_id).eq(rule_id.clone()))
                        .filter(grouped.field(dsl::key).eq(key))
                        .filter(grouped.field(dsl::value).eq(value)),
                ),
            );
        }
        conn.track_first::<alert_label::table, _, _>(
            DatabaseOperation::FindOne,
            query.order(dsl::occurrence_id.desc()),
        )
        .await
        .optional()
        .map_err(|error| report!(error).change_context(DatabaseError::Others))
    }
}
