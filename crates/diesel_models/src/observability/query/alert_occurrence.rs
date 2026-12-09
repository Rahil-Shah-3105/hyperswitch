use diesel::{associations::HasTable, prelude::*};
use error_stack::report;

use crate::{
    errors::DatabaseError,
    observability::{
        alert_label::AlertLabelNew,
        alert_occurrence::{
            AlertOccurrence, AlertOccurrenceCursor, AlertOccurrenceNew, AlertOccurrencePage,
            CursorDirection,
        },
        schema::{alert_label, alert_occurrence::dsl},
    },
    query::generics::{self, db_metrics::DatabaseOperation},
    DatabaseConnectionWithContext, StorageResult,
};

impl AlertOccurrenceNew {
    pub async fn insert(
        self,
        conn: &DatabaseConnectionWithContext<'_>,
    ) -> StorageResult<AlertOccurrence> {
        generics::generic_insert(conn, self).await
    }
}

impl AlertLabelNew {
    /// Inserts all the labels of one fire in a single statement.
    pub async fn insert_batch(
        labels: Vec<Self>,
        conn: &DatabaseConnectionWithContext<'_>,
    ) -> StorageResult<usize> {
        conn.track_execute::<alert_label::table, _>(
            DatabaseOperation::Insert,
            diesel::insert_into(alert_label::table).values(labels),
        )
        .await
        .map_err(|error| report!(error).change_context(DatabaseError::Others))
    }
}

impl AlertOccurrence {
    pub async fn find_by_id(
        conn: &DatabaseConnectionWithContext<'_>,
        id: String,
    ) -> StorageResult<Self> {
        generics::generic_find_by_id::<<Self as HasTable>::Table, _, _>(conn, id).await
    }

    pub async fn list(
        conn: &DatabaseConnectionWithContext<'_>,
        rule_id: Option<String>,
        cursor: Option<AlertOccurrenceCursor>,
        direction: CursorDirection,
        limit: u16,
    ) -> StorageResult<AlertOccurrencePage> {
        let mut query = crate::list::into_boxed_list(dsl::alert_occurrence);
        if let Some(rule_id) = rule_id {
            query = query.filter(dsl::rule_id.eq(rule_id));
        }

        query = match direction {
            CursorDirection::Next => {
                if let Some(cursor) = cursor {
                    query = query.filter(
                        dsl::created_at.lt(cursor.created_at).or(dsl::created_at
                            .eq(cursor.created_at)
                            .and(dsl::id.lt(cursor.id))),
                    );
                }
                query.order((dsl::created_at.desc(), dsl::id.desc()))
            }
            CursorDirection::Previous => {
                if let Some(cursor) = cursor {
                    query = query.filter(
                        dsl::created_at.gt(cursor.created_at).or(dsl::created_at
                            .eq(cursor.created_at)
                            .and(dsl::id.gt(cursor.id))),
                    );
                }
                query.order((dsl::created_at.asc(), dsl::id.asc()))
            }
        };

        let query = query.limit(i64::from(limit) + 1).select(Self::as_select());
        let mut occurrences = conn
            .track_load::<<Self as HasTable>::Table, _, _>(DatabaseOperation::Filter, query)
            .await
            .map_err(|error| report!(error).change_context(DatabaseError::Others))?;

        let has_more = occurrences.len() > usize::from(limit);
        occurrences.truncate(usize::from(limit));
        if direction == CursorDirection::Previous {
            occurrences.reverse();
        }

        Ok(AlertOccurrencePage {
            occurrences,
            has_more,
        })
    }
}
