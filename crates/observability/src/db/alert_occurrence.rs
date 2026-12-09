use std::collections::BTreeMap;

use diesel_models::{
    observability::{
        alert_label::{AlertLabel, AlertLabelNew},
        alert_occurrence as storage,
    },
    StorageResult,
};

use crate::{db::Store, domain_models::alert_occurrence as domain, logger};

#[async_trait::async_trait]
pub trait AlertOccurrenceInterface {
    /// Saves the fire, then its labels. If only the labels fail, the failure is logged and the
    /// saved fire is still returned, so a fire is never lost because of its labels.
    async fn insert_alert_occurrence(
        &self,
        occurrence: domain::AlertOccurrence,
        labels: BTreeMap<String, String>,
    ) -> StorageResult<domain::AlertOccurrence>;

    async fn find_alert_occurrence(&self, id: String) -> StorageResult<domain::AlertOccurrence>;

    async fn list_alert_occurrences(
        &self,
        rule_id: Option<String>,
        cursor: Option<domain::AlertOccurrenceCursor>,
        direction: domain::CursorDirection,
        limit: u16,
    ) -> StorageResult<domain::AlertOccurrencePage>;

    async fn find_previous_alert_occurrence_id_by_rule_id_labels_optional(
        &self,
        rule_id: String,
        occurrence_id: String,
        labels: Vec<(String, String)>,
    ) -> StorageResult<Option<String>>;
}

#[async_trait::async_trait]
impl AlertOccurrenceInterface for Store {
    async fn insert_alert_occurrence(
        &self,
        occurrence: domain::AlertOccurrence,
        labels: BTreeMap<String, String>,
    ) -> StorageResult<domain::AlertOccurrence> {
        let label_rows = labels
            .into_iter()
            .map(|(key, value)| AlertLabelNew {
                occurrence_id: occurrence.id.clone(),
                rule_id: occurrence.rule_id.clone(),
                key,
                value,
                created_at: occurrence.created_at,
            })
            .collect();
        let conn = self.connection().await?;
        let row = storage::AlertOccurrenceNew::from(occurrence)
            .insert(&conn)
            .await?;
        if let Err(error) = AlertLabelNew::insert_batch(label_rows, &conn).await {
            logger::error!(
                tag = "evaluator_label_record_failed",
                occurrence_id = %row.id,
                rule_id = %row.rule_id,
                error = ?error,
                "Failed to record alert labels; the occurrence is kept without them"
            );
        }
        Ok(domain::AlertOccurrence::from(row))
    }

    async fn find_alert_occurrence(&self, id: String) -> StorageResult<domain::AlertOccurrence> {
        storage::AlertOccurrence::find_by_id(&self.connection().await?, id)
            .await
            .map(domain::AlertOccurrence::from)
    }

    async fn list_alert_occurrences(
        &self,
        rule_id: Option<String>,
        cursor: Option<domain::AlertOccurrenceCursor>,
        direction: domain::CursorDirection,
        limit: u16,
    ) -> StorageResult<domain::AlertOccurrencePage> {
        storage::AlertOccurrence::list(&self.connection().await?, rule_id, cursor, direction, limit)
            .await
            .map(domain::AlertOccurrencePage::from)
    }

    async fn find_previous_alert_occurrence_id_by_rule_id_labels_optional(
        &self,
        rule_id: String,
        occurrence_id: String,
        labels: Vec<(String, String)>,
    ) -> StorageResult<Option<String>> {
        AlertLabel::find_optional_previous_occurrence_id_by_rule_id_labels(
            &self.connection().await?,
            rule_id,
            occurrence_id,
            labels,
        )
        .await
    }
}
