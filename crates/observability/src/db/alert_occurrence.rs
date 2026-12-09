//! Storage operations for recorded alert fires.

use std::collections::BTreeMap;

use diesel_models::{
    observability::{alert_label::AlertLabelNew, alert_occurrence as storage},
    StorageResult,
};

use crate::{db::Store, domain_models::alert_occurrence as domain};

#[async_trait::async_trait]
pub trait AlertOccurrenceInterface {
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
        storage::AlertOccurrenceNew::from(occurrence)
            .insert_with_labels(label_rows, &self.connection().await?)
            .await
            .map(domain::AlertOccurrence::from)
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
}
