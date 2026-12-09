use diesel_models::{observability::alert_action as storage, StorageResult};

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
}
