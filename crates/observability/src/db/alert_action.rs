use diesel_models::{
    observability::{alert_action as storage, alert_action_data as data_storage},
    StorageResult,
};

use crate::{db::Store, domain_models::alert_action as domain};

#[async_trait::async_trait]
pub trait AlertActionInterface {
    async fn insert_alert_action(
        &self,
        action: domain::AlertAction,
    ) -> StorageResult<domain::AlertAction>;

    async fn find_alert_action_by_id(&self, id: String) -> StorageResult<domain::AlertAction>;

    async fn list_alert_actions(
        &self,
        params: domain::AlertActionListParams,
    ) -> StorageResult<Vec<domain::AlertAction>>;

    async fn update_alert_action_priorities(
        &self,
        priorities: Vec<(String, i32)>,
    ) -> StorageResult<()>;

    async fn insert_alert_action_data(
        &self,
        data: domain::AlertActionData,
    ) -> StorageResult<domain::AlertActionData>;

    async fn find_alert_action_data_by_occurrence_id_action_id_optional(
        &self,
        occurrence_id: String,
        action_id: String,
    ) -> StorageResult<Option<domain::AlertActionData>>;
}

#[async_trait::async_trait]
impl AlertActionInterface for Store {
    async fn insert_alert_action(
        &self,
        action: domain::AlertAction,
    ) -> StorageResult<domain::AlertAction> {
        storage::AlertActionNew::from(action)
            .insert(&self.connection().await?)
            .await
            .map(domain::AlertAction::from)
    }

    async fn find_alert_action_by_id(&self, id: String) -> StorageResult<domain::AlertAction> {
        storage::AlertAction::find_by_id(&self.connection().await?, id)
            .await
            .map(domain::AlertAction::from)
    }

    async fn list_alert_actions(
        &self,
        params: domain::AlertActionListParams,
    ) -> StorageResult<Vec<domain::AlertAction>> {
        storage::AlertAction::list(&self.connection().await?, params.rule_id)
            .await
            .map(|actions| actions.into_iter().map(domain::AlertAction::from).collect())
    }

    async fn update_alert_action_priorities(
        &self,
        priorities: Vec<(String, i32)>,
    ) -> StorageResult<()> {
        storage::AlertAction::update_priorities(&self.connection().await?, priorities).await
    }

    async fn insert_alert_action_data(
        &self,
        data: domain::AlertActionData,
    ) -> StorageResult<domain::AlertActionData> {
        data_storage::AlertActionDataNew::from(data)
            .insert(&self.connection().await?)
            .await
            .map(domain::AlertActionData::from)
    }

    async fn find_alert_action_data_by_occurrence_id_action_id_optional(
        &self,
        occurrence_id: String,
        action_id: String,
    ) -> StorageResult<Option<domain::AlertActionData>> {
        data_storage::AlertActionData::find_optional_by_occurrence_id_action_id(
            &self.connection().await?,
            occurrence_id,
            action_id,
        )
        .await
        .map(|data| data.map(domain::AlertActionData::from))
    }
}
