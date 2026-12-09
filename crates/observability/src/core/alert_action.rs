use std::collections::BTreeSet;

use api_models::observability::alert_action as api;
use common_utils::{date_time, fp_utils::when, generate_time_ordered_id};
use error_stack::{report, ResultExt};

use crate::{
    domain_models::alert_action::{AlertAction, AlertActionListParams, AlertActionStatus},
    errors::{ObservabilityApiResult, ObservabilityError, StorageErrorExt},
    state::AppState,
};

pub async fn create_alert_action(
    state: AppState,
    user_id: String,
    request: api::AlertActionCreateRequest,
) -> ObservabilityApiResult<api::AlertActionResponse> {
    let priority = match request.priority {
        Some(priority) => priority,
        None => list_rule_actions(&state, &request.rule_id)
            .await?
            .last()
            .map_or(1, |action| action.priority.saturating_add(1)),
    };
    let action = state
        .store
        .insert_alert_action(AlertAction {
            id: generate_time_ordered_id("act"),
            version: 1,
            rule_id: request.rule_id,
            config: request.config,
            status: AlertActionStatus::Active,
            priority,
            created_by: user_id,
            created_at: date_time::now(),
        })
        .await
        .change_context(ObservabilityError::InternalServerError)?;
    Ok(action.into())
}

pub async fn list_alert_actions(
    state: AppState,
    constraints: api::AlertActionListConstraints,
) -> ObservabilityApiResult<api::AlertActionListResponse> {
    let actions = state
        .store
        .list_alert_actions(constraints.into())
        .await
        .change_context(ObservabilityError::InternalServerError)
        .attach_printable("Failed to list alert actions")?;
    Ok(api::AlertActionListResponse {
        items: actions.into_iter().map(Into::into).collect(),
    })
}

pub async fn retrieve_alert_action(
    state: AppState,
    action_id: String,
) -> ObservabilityApiResult<api::AlertActionResponse> {
    let action = state
        .store
        .find_alert_action_by_id(action_id.clone())
        .await
        .to_not_found_response(ObservabilityError::AlertActionNotFound)
        .attach_printable_lazy(|| format!("Failed to find alert action {action_id}"))?;
    Ok(action.into())
}

pub async fn update_alert_action(
    state: AppState,
    user_id: String,
    action_id: String,
    request: api::AlertActionUpdateRequest,
) -> ObservabilityApiResult<api::AlertActionResponse> {
    let current = state
        .store
        .find_alert_action_by_id(action_id.clone())
        .await
        .to_not_found_response(ObservabilityError::AlertActionNotFound)
        .attach_printable_lazy(|| format!("Failed to find alert action {action_id}"))?;
    let version = request.version.saturating_add(1);
    let action = state
        .store
        .insert_alert_action(AlertAction {
            version,
            config: request.config,
            created_by: user_id,
            created_at: date_time::now(),
            ..current
        })
        .await
        .to_duplicate_response(ObservabilityError::AlertActionVersionConflict)
        .attach_printable_lazy(|| {
            format!("Failed to insert alert action {action_id} version {version}")
        })?;
    Ok(action.into())
}

pub async fn deactivate_alert_action(
    state: AppState,
    user_id: String,
    action_id: String,
    request: api::AlertActionDeactivateRequest,
) -> ObservabilityApiResult<api::AlertActionResponse> {
    let current = state
        .store
        .find_alert_action_by_id(action_id.clone())
        .await
        .to_not_found_response(ObservabilityError::AlertActionNotFound)
        .attach_printable_lazy(|| format!("Failed to find alert action {action_id}"))?;
    let version = request.version.saturating_add(1);
    let action = state
        .store
        .insert_alert_action(AlertAction {
            version,
            status: AlertActionStatus::Inactive,
            created_by: user_id,
            created_at: date_time::now(),
            ..current
        })
        .await
        .to_duplicate_response(ObservabilityError::AlertActionVersionConflict)
        .attach_printable_lazy(|| {
            format!("Failed to insert alert action {action_id} version {version}")
        })?;
    Ok(action.into())
}

pub async fn reorder_alert_actions(
    state: AppState,
    request: api::AlertActionReorderRequest,
) -> ObservabilityApiResult<()> {
    let active = list_rule_actions(&state, &request.rule_id).await?;
    let requested: BTreeSet<&String> = request.action_ids.iter().collect();
    when(
        requested.len() != request.action_ids.len()
            || requested
                != active
                    .iter()
                    .map(|action| &action.id)
                    .collect::<BTreeSet<_>>(),
        || {
            Err(report!(ObservabilityError::InvalidDataValue {
                field_name: "action_ids"
            }))
        },
    )?;
    state
        .store
        .update_alert_action_priorities(
            (1..)
                .zip(request.action_ids)
                .map(|(priority, id)| (id, priority))
                .collect(),
        )
        .await
        .change_context(ObservabilityError::InternalServerError)
        .attach_printable("Failed to update alert action priorities")?;
    Ok(())
}

pub(crate) async fn list_rule_actions(
    state: &AppState,
    rule_id: &str,
) -> ObservabilityApiResult<Vec<AlertAction>> {
    let mut actions: Vec<AlertAction> = state
        .store
        .list_alert_actions(AlertActionListParams {
            rule_id: Some(rule_id.to_owned()),
        })
        .await
        .change_context(ObservabilityError::InternalServerError)
        .attach_printable("Failed to list alert actions")?
        .into_iter()
        .filter(|action| action.status == AlertActionStatus::Active)
        .collect();
    actions.sort_by_key(|action| action.priority);
    Ok(actions)
}
