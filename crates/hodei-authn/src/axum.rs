//! Browser HTTP handlers (feature `axum`).
//!
//! The embedded profile keeps HTTP/OIDC for the browser (AC#5): the
//! login route redirects to the provider's authorization endpoint and
//! the callback route completes Code+PKCE server-side. There is no
//! gRPC login surface anywhere in this crate.
//!
//! What happens after authentication — session issuance, cookies — is
//! the product's concern behind [`CallbackSink`] (HSP-571 territory).
//! The sink receives the verified principal and drops the tokens; this
//! module never renders proof material into a response or a log line.

use std::sync::Arc;

use async_trait::async_trait;
use axum::Router;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Redirect};
use hodei_authz::{ExternalIdentity, VerifiedPrincipal};
use serde::Deserialize;

use crate::config::ProviderId;
use crate::error::AuthnError;
use crate::flow::{CallbackParams, OidcLoginFlow, hash_state};
use crate::store::LoginTransactionStore;

/// Browser entry point that starts a login redirect.
pub const LOGIN_PATH: &str = "/auth/login";
/// Provider callback that completes the login.
pub const CALLBACK_PATH: &str = "/auth/callback";

/// Product-side continuation after a verified login.
#[async_trait]
pub trait CallbackSink: Send + Sync {
    /// Establish the product session for `principal` and return the
    /// path to redirect the browser to. The external identity is the
    /// verified `(issuer, subject)` the principal was resolved from.
    async fn on_authenticated(
        &self,
        principal: VerifiedPrincipal,
        external: ExternalIdentity,
    ) -> Result<String, AuthnError>;
}

/// Shared handler state.
#[derive(Clone)]
pub struct OidcWebState {
    flow: Arc<OidcLoginFlow>,
    store: Arc<dyn LoginTransactionStore>,
    sink: Arc<dyn CallbackSink>,
}

impl OidcWebState {
    pub fn new(
        flow: Arc<OidcLoginFlow>,
        store: Arc<dyn LoginTransactionStore>,
        sink: Arc<dyn CallbackSink>,
    ) -> Self {
        Self { flow, store, sink }
    }
}

/// The login/callback router to merge into a product router.
pub fn oidc_login_router(
    flow: Arc<OidcLoginFlow>,
    store: Arc<dyn LoginTransactionStore>,
    sink: Arc<dyn CallbackSink>,
) -> Router {
    Router::new()
        .route(LOGIN_PATH, axum::routing::get(login_handler))
        .route(CALLBACK_PATH, axum::routing::get(callback_handler))
        .with_state(OidcWebState::new(flow, store, sink))
}

#[derive(Debug, Deserialize)]
struct LoginQuery {
    provider: Option<String>,
}

async fn login_handler(
    State(state): State<OidcWebState>,
    Query(query): Query<LoginQuery>,
) -> impl IntoResponse {
    let provider_id = match query.provider {
        Some(raw) => match ProviderId::new(raw) {
            Ok(id) => id,
            Err(_) => {
                return (StatusCode::BAD_REQUEST, "invalid provider selection").into_response();
            }
        },
        None => match state.flow.registry().default_login_provider() {
            Some(provider) => provider.id.clone(),
            None => return (StatusCode::SERVICE_UNAVAILABLE, "login unavailable").into_response(),
        },
    };
    let (url, transaction) = match state.flow.begin(&provider_id) {
        Ok(pair) => pair,
        Err(error) => {
            tracing::warn!(%error, provider = %provider_id, "oidc login could not start");
            return (StatusCode::SERVICE_UNAVAILABLE, "login unavailable").into_response();
        }
    };
    if let Err(error) = state.store.save(transaction).await {
        tracing::warn!(%error, provider = %provider_id, "oidc login transaction could not be stored");
        return (StatusCode::SERVICE_UNAVAILABLE, "login unavailable").into_response();
    }
    Redirect::to(&url).into_response()
}

#[derive(Debug, Deserialize)]
struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
}

async fn callback_handler(
    State(state): State<OidcWebState>,
    Query(query): Query<CallbackQuery>,
) -> impl IntoResponse {
    let (Some(code), Some(raw_state)) = (query.code, query.state) else {
        return (StatusCode::BAD_REQUEST, "invalid callback").into_response();
    };
    let params = match CallbackParams::new(code, raw_state.clone()) {
        Ok(params) => params,
        Err(_) => return (StatusCode::BAD_REQUEST, "invalid callback").into_response(),
    };
    // Single-use: the store removes the transaction before exchange,
    // so a replayed callback finds nothing (AC#1/#4).
    let transaction = match state.store.take(&hash_state(&raw_state)).await {
        Ok(Some(txn)) => txn,
        Ok(None) => {
            return (StatusCode::UNAUTHORIZED, "authentication failed").into_response();
        }
        Err(error) => {
            tracing::warn!(%error, "oidc login transaction store unavailable");
            return (StatusCode::SERVICE_UNAVAILABLE, "login unavailable").into_response();
        }
    };
    let (principal, _tokens) = match state
        .flow
        .complete_login_verified(&params, &transaction)
        .await
    {
        Ok(pair) => pair,
        Err(error) => {
            tracing::warn!(%error, "oidc callback authentication failed");
            return (StatusCode::UNAUTHORIZED, "authentication failed").into_response();
        }
    };
    let external = match principal.external_identity().cloned() {
        Some(external) => external,
        None => return (StatusCode::UNAUTHORIZED, "authentication failed").into_response(),
    };
    match state.sink.on_authenticated(principal, external).await {
        Ok(path) => Redirect::to(&path).into_response(),
        Err(error) => {
            tracing::warn!(%error, "oidc login continuation failed");
            (StatusCode::SERVICE_UNAVAILABLE, "login unavailable").into_response()
        }
    }
}
