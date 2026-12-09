use actix_web::{web, HttpRequest, HttpResponse};
use api_models::observability::alert_action::{
    AlertActionCreateRequest, AlertActionDeactivateRequest, AlertActionListConstraints,
    AlertActionReorderRequest, AlertActionUpdateRequest,
};

use crate::{auth, core, services, state::AppState};

const READ_PERMISSION: &str = "MerchantAlertRead";
const WRITE_PERMISSION: &str = "MerchantAlertWrite";

pub async fn alert_action_create(
    state: web::Data<AppState>,
    request: HttpRequest,
    payload: web::Json<AlertActionCreateRequest>,
) -> HttpResponse {
    let user_id = auth::get_user_id_from_jwt(request.headers()).unwrap_or_default();
    services::server_wrap(
        state.get_ref().clone(),
        &request,
        payload.into_inner(),
        |state, payload| core::alert_action::create_alert_action(state, user_id, payload),
        &auth::JwtAuth {
            permission: WRITE_PERMISSION,
        },
    )
    .await
}

pub async fn alert_action_list(
    state: web::Data<AppState>,
    request: HttpRequest,
    query: web::Query<AlertActionListConstraints>,
) -> HttpResponse {
    services::server_wrap(
        state.get_ref().clone(),
        &request,
        query.into_inner(),
        core::alert_action::list_alert_actions,
        &auth::JwtAuth {
            permission: READ_PERMISSION,
        },
    )
    .await
}

pub async fn alert_action_retrieve(
    state: web::Data<AppState>,
    request: HttpRequest,
    action_id: web::Path<String>,
) -> HttpResponse {
    services::server_wrap(
        state.get_ref().clone(),
        &request,
        action_id.into_inner(),
        core::alert_action::retrieve_alert_action,
        &auth::JwtAuth {
            permission: READ_PERMISSION,
        },
    )
    .await
}

pub async fn alert_action_update(
    state: web::Data<AppState>,
    request: HttpRequest,
    action_id: web::Path<String>,
    payload: web::Json<AlertActionUpdateRequest>,
) -> HttpResponse {
    let user_id = auth::get_user_id_from_jwt(request.headers()).unwrap_or_default();
    let action_id = action_id.into_inner();
    services::server_wrap(
        state.get_ref().clone(),
        &request,
        payload.into_inner(),
        |state, payload| {
            core::alert_action::update_alert_action(state, user_id, action_id, payload)
        },
        &auth::JwtAuth {
            permission: WRITE_PERMISSION,
        },
    )
    .await
}

pub async fn alert_action_deactivate(
    state: web::Data<AppState>,
    request: HttpRequest,
    action_id: web::Path<String>,
    payload: web::Json<AlertActionDeactivateRequest>,
) -> HttpResponse {
    let user_id = auth::get_user_id_from_jwt(request.headers()).unwrap_or_default();
    let action_id = action_id.into_inner();
    services::server_wrap(
        state.get_ref().clone(),
        &request,
        payload.into_inner(),
        |state, payload| {
            core::alert_action::deactivate_alert_action(state, user_id, action_id, payload)
        },
        &auth::JwtAuth {
            permission: WRITE_PERMISSION,
        },
    )
    .await
}

pub async fn alert_action_reorder(
    state: web::Data<AppState>,
    request: HttpRequest,
    payload: web::Json<AlertActionReorderRequest>,
) -> HttpResponse {
    services::server_wrap(
        state.get_ref().clone(),
        &request,
        payload.into_inner(),
        core::alert_action::reorder_alert_actions,
        &auth::JwtAuth {
            permission: WRITE_PERMISSION,
        },
    )
    .await
}
