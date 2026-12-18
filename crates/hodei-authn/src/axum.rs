//! Browser HTTP handlers (feature `axum`).
//!
//! The embedded profile keeps HTTP/OIDC for the browser (AC#5): the
//! login route redirects to the provider's authorization endpoint and
//! the callback route completes Code+PKCE server-side. There is no
//! gRPC login surface anywhere in this crate.
//!
//! With sessions wired ([`oidc_login_router_with_sessions`]), the
//! callback also establishes the login session: an opaque httpOnly
//! cookie plus a double-submit CSRF cookie, and the same module
//! serves `GET /me` (verified identity/account of the *session*)
//! and `POST /auth/logout`. Profile separation is structural:
//! these web routes read only the session cookie and ignore any
//! `Authorization: Bearer` header, so a bearer credential — valid
//! or not — never authenticates the web profile, and a session
//! cookie never authenticates bearer-profile API routes (those go
//! through the product's `PrincipalAuthenticator`, which reads no
//! cookies).
//!
//! Logout scopes are never confused: the default is *local* (the
//! server-side record is deleted; the IdP session is untouched).
//! Federated logout happens only when explicitly requested
//! (`?federated=true`) *and* the provider advertised an
//! end-session endpoint; the response then carries the IdP URL
//! for the browser to visit and says so. Requested-but-unavailable
//! federation is reported as local with `federated: false`, never
//! dressed up as federated. This module never renders proof
//! material into a response body or a log line; the sole exception
//! is the `id_token_hint` parameter inside the federated-logout
//! URL, which is designed to be presented to the IdP by the
//! browser.

use std::sync::Arc;

use async_trait::async_trait;
use axum::Router;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use hodei_authz::{ExternalIdentity, VerifiedPrincipal};
use serde::Deserialize;

use crate::config::ProviderId;
use crate::error::{AuthnError, invalid_config};
use crate::flow::{CallbackParams, OidcLoginFlow, hash_state};
use crate::secret::SecretText;
use crate::session::{SessionError, SessionService};
use crate::store::LoginTransactionStore;

/// Browser entry point that starts a login redirect.
pub const LOGIN_PATH: &str = "/auth/login";
/// Provider callback that completes the login.
pub const CALLBACK_PATH: &str = "/auth/callback";
/// Verified identity of the browser session (web profile only).
pub const ME_PATH: &str = "/me";
/// Session termination (POST only; local unless federated logout
/// is explicitly requested and available).
pub const LOGOUT_PATH: &str = "/auth/logout";
/// Header carrying the double-submit CSRF token on session
/// mutations.
pub const SESSION_CSRF_HEADER: &str = "x-csrf-token";

/// SameSite attribute of the session cookies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SameSite {
    /// Sent on same-site requests and top-level cross-site GET
    /// navigations; withheld on cross-site POSTs. The default:
    /// the IdP redirect back into the app keeps working while
    /// cross-site POST forgery loses the cookie — and the CSRF
    /// header check still applies on top.
    #[default]
    Lax,
    /// Sent only on same-site requests.
    Strict,
}

impl SameSite {
    fn as_str(&self) -> &'static str {
        match self {
            Self::Lax => "Lax",
            Self::Strict => "Strict",
        }
    }
}

/// Cookie shape for the web profile. The session cookie is
/// httpOnly; the CSRF cookie deliberately is not (double-submit:
/// browser script reads it and echoes it in `x-csrf-token`, the
/// server compares hashes). `secure` follows the deployment
/// profile: set it from the https redirect URI in production,
/// leave it off only for loopback development.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionCookiePolicy {
    pub session_name: String,
    pub csrf_name: String,
    pub path: String,
    pub same_site: SameSite,
    pub secure: bool,
}

impl Default for SessionCookiePolicy {
    fn default() -> Self {
        Self {
            session_name: "hodei_session".to_string(),
            csrf_name: "hodei_csrf".to_string(),
            path: "/".to_string(),
            same_site: SameSite::Lax,
            secure: true,
        }
    }
}

impl SessionCookiePolicy {
    pub fn validate(&self) -> Result<(), AuthnError> {
        for name in [&self.session_name, &self.csrf_name] {
            if name.is_empty()
                || name.len() > 128
                || !name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
            {
                return Err(invalid_config("invalid session cookie name"));
            }
        }
        if self.session_name == self.csrf_name {
            return Err(invalid_config("session and CSRF cookie names must differ"));
        }
        if !self.path.starts_with('/') || self.path.chars().any(|c| c.is_control()) {
            return Err(invalid_config("invalid session cookie path"));
        }
        Ok(())
    }

    fn session_cookie(&self, value: &str, max_age_secs: i64) -> String {
        let mut cookie = format!(
            "{}={}; Path={}; HttpOnly; SameSite={}; Max-Age={}",
            self.session_name,
            value,
            self.path,
            self.same_site.as_str(),
            max_age_secs.max(0)
        );
        if self.secure {
            cookie.push_str("; Secure");
        }
        cookie
    }

    fn csrf_cookie(&self, value: &str, max_age_secs: i64) -> String {
        // No HttpOnly by design (double-submit); see type docs.
        let mut cookie = format!(
            "{}={}; Path={}; SameSite={}; Max-Age={}",
            self.csrf_name,
            value,
            self.path,
            self.same_site.as_str(),
            max_age_secs.max(0)
        );
        if self.secure {
            cookie.push_str("; Secure");
        }
        cookie
    }

    fn clear_session_cookie(&self) -> String {
        let mut cookie = format!(
            "{}=; Path={}; HttpOnly; SameSite={}; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
            self.session_name,
            self.path,
            self.same_site.as_str()
        );
        if self.secure {
            cookie.push_str("; Secure");
        }
        cookie
    }

    fn clear_csrf_cookie(&self) -> String {
        let mut cookie = format!(
            "{}=; Path={}; SameSite={}; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
            self.csrf_name,
            self.path,
            self.same_site.as_str()
        );
        if self.secure {
            cookie.push_str("; Secure");
        }
        cookie
    }
}

/// Web-profile wiring beyond the flow itself: cookie shape, the
/// provider's federated-logout endpoint (from discovery, when
/// advertised) and where the IdP returns the browser afterwards.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionWebConfig {
    pub cookies: SessionCookiePolicy,
    /// Discovery `end_session_endpoint`; `None` means federated
    /// logout is unavailable and must be reported as such.
    pub end_session_endpoint: Option<String>,
    /// RP-initiated logout return address on this application.
    pub post_logout_redirect_uri: String,
    /// OAuth client id, echoed to the IdP on federated logout when
    /// the provider requires identifying the client without a hint.
    pub client_id: Option<String>,
}

impl Default for SessionWebConfig {
    fn default() -> Self {
        Self {
            cookies: SessionCookiePolicy::default(),
            end_session_endpoint: None,
            post_logout_redirect_uri: "/".to_string(),
            client_id: None,
        }
    }
}

impl SessionWebConfig {
    pub fn validate(&self) -> Result<(), AuthnError> {
        self.cookies.validate()?;
        if self.post_logout_redirect_uri.is_empty()
            || self
                .post_logout_redirect_uri
                .chars()
                .any(|c| c.is_control())
        {
            return Err(invalid_config("invalid post-logout redirect URI"));
        }
        if let Some(endpoint) = &self.end_session_endpoint
            && !crate::config::valid_endpoint(endpoint, false)
        {
            return Err(invalid_config("invalid end-session endpoint"));
        }
        Ok(())
    }
}

fn append_cookie(headers: &mut HeaderMap, value: String) {
    if let Ok(header_value) = HeaderValue::from_str(&value) {
        headers.append(header::SET_COOKIE, header_value);
    }
}

/// Extract one cookie value by name from the request `Cookie`
/// header. Values here are hex tokens; anything else simply does
/// not match a stored hash downstream.
fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    raw.split(';')
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(key, _)| key.trim() == name)
        .map(|(_, value)| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

fn session_secret(headers: &HeaderMap, policy: &SessionCookiePolicy) -> Option<SecretText> {
    let raw = cookie_value(headers, &policy.session_name)?;
    SecretText::new(raw).ok()
}

fn session_error_response(error: &SessionError) -> Response {
    match error {
        SessionError::CsrfMismatch => (StatusCode::FORBIDDEN, "csrf check failed").into_response(),
        SessionError::Unavailable(problem) => {
            tracing::warn!(problem, "login session validation unavailable");
            (StatusCode::SERVICE_UNAVAILABLE, "session unavailable").into_response()
        }
        _ => (StatusCode::UNAUTHORIZED, "authentication failed").into_response(),
    }
}

/// Product-side continuation after a verified login.
#[async_trait]
pub trait CallbackSink: Send + Sync {
    /// Continue the product flow for `principal` and return the
    /// path to redirect the browser to. The external identity is
    /// the verified `(issuer, subject)` the principal was resolved
    /// from. With sessions wired, the handlers establish the login
    /// session themselves after this hook succeeds; the sink
    /// remains the product's bookkeeping/redirect decision and
    /// still never sees token material.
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
    sessions: Option<Arc<SessionService>>,
    session_web: SessionWebConfig,
}

impl OidcWebState {
    pub fn new(
        flow: Arc<OidcLoginFlow>,
        store: Arc<dyn LoginTransactionStore>,
        sink: Arc<dyn CallbackSink>,
    ) -> Self {
        Self {
            flow,
            store,
            sink,
            sessions: None,
            session_web: SessionWebConfig::default(),
        }
    }

    pub fn with_sessions(
        flow: Arc<OidcLoginFlow>,
        store: Arc<dyn LoginTransactionStore>,
        sink: Arc<dyn CallbackSink>,
        sessions: Arc<SessionService>,
        session_web: SessionWebConfig,
    ) -> Self {
        Self {
            flow,
            store,
            sink,
            sessions: Some(sessions),
            session_web,
        }
    }
}

/// The login/callback router to merge into a product router.
/// No session is issued: the sink alone continues the flow.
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

/// The login/callback router with login sessions: callback issues
/// the session cookies, and `GET /me` + `POST /auth/logout` are
/// mounted alongside. Validate `session_web` at wiring time; an
/// invalid cookie shape is a startup error there, not a handler
/// surprise.
pub fn oidc_login_router_with_sessions(
    flow: Arc<OidcLoginFlow>,
    store: Arc<dyn LoginTransactionStore>,
    sink: Arc<dyn CallbackSink>,
    sessions: Arc<SessionService>,
    session_web: SessionWebConfig,
) -> Router {
    Router::new()
        .route(LOGIN_PATH, axum::routing::get(login_handler))
        .route(CALLBACK_PATH, axum::routing::get(callback_handler))
        .route(ME_PATH, axum::routing::get(me_handler))
        .route(LOGOUT_PATH, axum::routing::post(logout_handler))
        .with_state(OidcWebState::with_sessions(
            flow,
            store,
            sink,
            sessions,
            session_web,
        ))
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
    let (principal, tokens) = match state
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
    let path = match state
        .sink
        .on_authenticated(principal.clone(), external.clone())
        .await
    {
        Ok(path) => path,
        Err(error) => {
            tracing::warn!(%error, "oidc login continuation failed");
            return (StatusCode::SERVICE_UNAVAILABLE, "login unavailable").into_response();
        }
    };
    // With sessions wired, the verified login (and only it) mints a
    // session; the tokens are handed to the session service and
    // dropped here, never rendered or logged.
    if let Some(sessions) = &state.sessions {
        let started = match sessions
            .start(&principal, &external, transaction.provider_id(), &tokens)
            .await
        {
            Ok(started) => started,
            Err(error) => {
                tracing::warn!(%error, "oidc login session could not be established");
                return (StatusCode::SERVICE_UNAVAILABLE, "login unavailable").into_response();
            }
        };
        let mut response = Redirect::to(&path).into_response();
        // The cookie outlives idle slides: its Max-Age is the
        // absolute bound, and the server enforces the idle bound
        // on every validation. (An idle-bound cookie would kill
        // active sessions at login+idle regardless of activity.)
        let max_age = sessions.policy().absolute_ttl_secs;
        append_cookie(
            response.headers_mut(),
            state
                .session_web
                .cookies
                .session_cookie(started.session_id().expose(), max_age),
        );
        append_cookie(
            response.headers_mut(),
            state
                .session_web
                .cookies
                .csrf_cookie(started.csrf_token().expose(), max_age),
        );
        return response;
    }
    Redirect::to(&path).into_response()
}

async fn me_handler(State(state): State<OidcWebState>, headers: HeaderMap) -> Response {
    let Some(sessions) = &state.sessions else {
        return (StatusCode::SERVICE_UNAVAILABLE, "session unavailable").into_response();
    };
    // Web profile only: the session cookie is the sole credential
    // consulted. An Authorization header — even a valid bearer —
    // is ignored here by construction.
    let Some(session_id) = session_secret(&headers, &state.session_web.cookies) else {
        return (StatusCode::UNAUTHORIZED, "authentication failed").into_response();
    };
    match sessions.validate(&session_id).await {
        Ok(validated) => {
            let groups: Vec<&str> = validated
                .groups()
                .iter()
                .map(|group| group.as_str())
                .collect();
            let body = serde_json::json!({
                "subject": validated.subject().as_str(),
                "account": validated.account().as_str(),
                "groups": groups,
                "issuer": validated.external().issuer(),
                "external_subject": validated.external().subject().as_str(),
                "authenticated_at_secs": validated.authenticated_at_secs(),
                "expires_at_secs": validated.expires_at_secs,
                "absolute_expires_at_secs": validated.absolute_expires_at_secs,
            });
            axum::Json(body).into_response()
        }
        Err(error) => session_error_response(&error),
    }
}

#[derive(Debug, Deserialize)]
struct LogoutQuery {
    federated: Option<String>,
}

async fn logout_handler(
    State(state): State<OidcWebState>,
    headers: HeaderMap,
    Query(query): Query<LogoutQuery>,
) -> Response {
    let Some(sessions) = &state.sessions else {
        return (StatusCode::SERVICE_UNAVAILABLE, "session unavailable").into_response();
    };
    let Some(session_id) = session_secret(&headers, &state.session_web.cookies) else {
        return (StatusCode::UNAUTHORIZED, "authentication failed").into_response();
    };
    // Session-cookie mutation: CSRF token required, checked
    // against the stored hash inside the service. A missing or
    // wrong token leaves the session fully intact.
    let csrf_presented = headers
        .get(SESSION_CSRF_HEADER)
        .and_then(|value| value.to_str().ok());
    if let Err(error) = sessions
        .authenticate_mutation(&session_id, csrf_presented)
        .await
    {
        return session_error_response(&error);
    }
    let federated_requested = matches!(
        query.federated.as_deref(),
        Some("true") | Some("1") | Some("True") | Some("TRUE")
    );
    // Federated logout is built from the live record *before*
    // local deletion, and only when the provider advertised the
    // endpoint. Without it the answer stays honestly local.
    let mut end_session_url: Option<String> = None;
    if federated_requested && let Some(endpoint) = &state.session_web.end_session_endpoint {
        end_session_url = sessions
            .federated_logout_url(
                &session_id,
                endpoint,
                &state.session_web.post_logout_redirect_uri,
                state.session_web.client_id.as_deref(),
            )
            .await
            .ok()
            .flatten();
    }
    if let Err(error) = sessions.logout(&session_id).await {
        tracing::warn!(%error, "oidc login session could not be deleted on logout");
        return (StatusCode::SERVICE_UNAVAILABLE, "session unavailable").into_response();
    }
    let federated = end_session_url.is_some();
    let body = serde_json::json!({
        "status": "logged_out",
        "scope": if federated { "federated" } else { "local" },
        "federated": federated,
        "federated_requested": federated_requested,
        "end_session_url": end_session_url,
    });
    let mut response = axum::Json(body).into_response();
    append_cookie(
        response.headers_mut(),
        state.session_web.cookies.clear_session_cookie(),
    );
    append_cookie(
        response.headers_mut(),
        state.session_web.cookies.clear_csrf_cookie(),
    );
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::Mutex;

    use axum::body::Body;
    use axum::http::{Request, StatusCode as HttpStatus};
    use hodei_authz::{
        AccountId, Attributes, AuthenticationError, Credentials, ExternalIdentity, GroupId,
        PrincipalAuthenticator, PrincipalClaims, PrincipalId, verify_principal,
    };
    use jsonwebtoken::jwk::JwkSet;
    use tower::ServiceExt;

    use crate::config::{
        ClaimMapping, KeySource, ProviderConfig, ResolutionMode, RotationPolicy, TokenPurpose,
    };
    use crate::flow::{LoginTokens, ProviderRegistry};
    use crate::ports::{Clock, IdentityLinkResolver, JwksFetcher, LinkedIdentity, TokenEndpoint};
    use crate::secret::SecretBytes;
    use crate::session::{InMemorySessionStore, SessionPolicy, StartedSession};
    use crate::store::InMemoryLoginTransactionStore;

    const ISSUER: &str = "https://idp.example.test";

    #[derive(Default)]
    struct FixedClock {
        now: Mutex<i64>,
    }

    impl FixedClock {
        fn new(now: i64) -> Arc<Self> {
            Arc::new(Self {
                now: Mutex::new(now),
            })
        }
    }

    impl Clock for FixedClock {
        fn now_secs(&self) -> i64 {
            *self.now.lock().unwrap()
        }
    }

    #[derive(Default)]
    struct FakeResolver {
        links: Mutex<HashMap<(String, String), LinkedIdentity>>,
    }

    fn linked_alice() -> LinkedIdentity {
        LinkedIdentity {
            subject: PrincipalId::new("hrn:hodei:iam::acme:User/alice").unwrap(),
            account: AccountId::new("acme").unwrap(),
            groups: [GroupId::new("acme-users").unwrap()].into_iter().collect(),
            attributes: Attributes::new(),
        }
    }

    impl FakeResolver {
        fn with_alice() -> Arc<Self> {
            let resolver = Arc::new(Self::default());
            resolver
                .links
                .lock()
                .unwrap()
                .insert((ISSUER.to_string(), "user-42".to_string()), linked_alice());
            resolver
        }

        fn remove_alice_link(&self) {
            self.links
                .lock()
                .unwrap()
                .remove(&(ISSUER.to_string(), "user-42".to_string()));
        }
    }

    #[async_trait]
    impl IdentityLinkResolver for FakeResolver {
        async fn resolve(
            &self,
            external: &ExternalIdentity,
        ) -> Result<Option<LinkedIdentity>, AuthnError> {
            let key = (
                external.issuer().to_string(),
                external.subject().as_str().to_string(),
            );
            Ok(self.links.lock().unwrap().get(&key).cloned())
        }
    }

    struct NullSink;

    #[async_trait]
    impl CallbackSink for NullSink {
        async fn on_authenticated(
            &self,
            _principal: VerifiedPrincipal,
            _external: ExternalIdentity,
        ) -> Result<String, AuthnError> {
            Ok("/".to_string())
        }
    }

    struct DeadEndpoint;

    #[async_trait]
    impl TokenEndpoint for DeadEndpoint {
        async fn exchange(
            &self,
            _provider: &ProviderConfig,
            _request: &crate::ports::TokenExchangeRequest,
        ) -> Result<crate::ports::TokenResponse, AuthnError> {
            Err(AuthnError::CodeExchangeFailed)
        }
    }

    struct DeadFetcher;

    #[async_trait]
    impl JwksFetcher for DeadFetcher {
        async fn fetch(&self, _provider: &ProviderConfig) -> Result<JwkSet, AuthnError> {
            Err(AuthnError::ProviderUnavailable("unused in these tests"))
        }
    }

    struct ClaimsAuth(PrincipalClaims);

    #[async_trait]
    impl PrincipalAuthenticator for ClaimsAuth {
        async fn authenticate(
            &self,
            _credentials: &Credentials,
        ) -> Result<PrincipalClaims, AuthenticationError> {
            Ok(self.0.clone())
        }
    }

    fn external() -> ExternalIdentity {
        ExternalIdentity::new(ISSUER, PrincipalId::new("user-42").unwrap()).unwrap()
    }

    async fn alice_principal() -> VerifiedPrincipal {
        let claims = PrincipalClaims::new(
            PrincipalId::new("hrn:hodei:iam::acme:User/alice").unwrap(),
            AccountId::new("acme").unwrap(),
        )
        .with_groups([GroupId::new("acme-users").unwrap()])
        .with_external_identity(external());
        verify_principal(&ClaimsAuth(claims), &Credentials::bearer("test"))
            .await
            .expect("verified")
    }

    fn login_tokens() -> LoginTokens {
        LoginTokens {
            id_token: SecretText::new("id-token-1").unwrap(),
            access_token: None,
            refresh_token: Some(SecretText::new("refresh-1").unwrap()),
            expires_in: Some(3600),
        }
    }

    fn flow(resolver: Arc<FakeResolver>, clock: Arc<dyn Clock>) -> Arc<OidcLoginFlow> {
        let provider = ProviderConfig {
            id: ProviderId::new("oidc").unwrap(),
            purpose: TokenPurpose::HumanLogin,
            issuer: ISSUER.to_string(),
            client_id: Some("hodei-web".to_string()),
            audience: None,
            redirect_uri: Some("https://app.example.test/auth/callback".to_string()),
            authorization_endpoint: Some("https://idp.example.test/authorize".to_string()),
            token_endpoint: Some("https://idp.example.test/token".to_string()),
            scopes: vec!["openid".to_string()],
            key_source: KeySource::Hs256 {
                secret: SecretBytes::hs256(vec![7u8; 32]).unwrap(),
            },
            rotation: RotationPolicy::RestartRequired,
            jwks_cache: crate::config::JwksCachePolicy::default(),
            claim_mapping: ClaimMapping::default(),
            resolution: ResolutionMode::LinkedByIssuerSubject,
            client_secret: None,
        };
        let registry = Arc::new(
            ProviderRegistry::new(
                vec![provider],
                resolver,
                Arc::new(DeadFetcher),
                clock.clone(),
            )
            .expect("provider valid"),
        );
        Arc::new(OidcLoginFlow::new(registry, Arc::new(DeadEndpoint), clock))
    }

    struct Seeded {
        router: Router,
        sessions: Arc<SessionService>,
        resolver: Arc<FakeResolver>,
        started: StartedSession,
        web: SessionWebConfig,
    }

    async fn seed(federated: bool) -> Seeded {
        let clock: Arc<dyn Clock> = FixedClock::new(1_700_000_100);
        let resolver = FakeResolver::with_alice();
        let policy = SessionPolicy::default();
        let sessions = Arc::new(
            SessionService::new(
                Arc::new(InMemorySessionStore::new(clock.clone(), policy)),
                resolver.clone(),
                clock.clone(),
                policy,
            )
            .expect("valid policy"),
        );
        let principal = alice_principal().await;
        let started = sessions
            .start(
                &principal,
                &external(),
                &ProviderId::new("oidc").unwrap(),
                &login_tokens(),
            )
            .await
            .expect("seeded session");
        let web = SessionWebConfig {
            cookies: SessionCookiePolicy {
                secure: false,
                ..SessionCookiePolicy::default()
            },
            end_session_endpoint: federated
                .then(|| "https://idp.example.test/endsession".to_string()),
            post_logout_redirect_uri: "https://app.example.test/".to_string(),
            client_id: Some("hodei-web".to_string()),
        };
        let router = oidc_login_router_with_sessions(
            flow(resolver.clone(), clock.clone()),
            Arc::new(InMemoryLoginTransactionStore::new(clock)),
            Arc::new(NullSink),
            sessions.clone(),
            web.clone(),
        );
        Seeded {
            router,
            sessions,
            resolver,
            started,
            web,
        }
    }

    fn cookie_header(seeded: &Seeded) -> String {
        format!(
            "{}={}; {}={}",
            seeded.web.cookies.session_name,
            seeded.started.session_id().expose(),
            seeded.web.cookies.csrf_name,
            seeded.started.csrf_token().expose()
        )
    }

    async fn call(router: &Router, request: Request<Body>) -> (HttpStatus, HeaderMap, String) {
        let response = router
            .clone()
            .oneshot(request)
            .await
            .expect("router answers");
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body readable");
        (
            status,
            headers,
            String::from_utf8_lossy(&bytes).into_owned(),
        )
    }

    fn get(path: &str) -> Request<Body> {
        Request::builder()
            .method("GET")
            .uri(path)
            .body(Body::empty())
            .expect("request")
    }

    #[tokio::test]
    async fn me_serves_the_session_identity_and_rejects_bearer_and_anonymous() {
        let seeded = seed(true).await;
        let raw_id = seeded.started.session_id().expose().to_string();

        let mut with_cookie = get(ME_PATH);
        with_cookie.headers_mut().insert(
            header::COOKIE,
            HeaderValue::from_str(&cookie_header(&seeded)).unwrap(),
        );
        let (status, headers, body) = call(&seeded.router, with_cookie).await;
        assert_eq!(status, HttpStatus::OK, "{body}");
        assert_eq!(
            headers
                .get(header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok()),
            Some("application/json")
        );
        let document: serde_json::Value = serde_json::from_str(&body).expect("json body");
        assert_eq!(document["subject"], "hrn:hodei:iam::acme:User/alice");
        assert_eq!(document["account"], "acme");
        assert_eq!(document["groups"], serde_json::json!(["acme-users"]));
        assert_eq!(document["issuer"], ISSUER);
        assert_eq!(document["external_subject"], "user-42");
        assert!(
            document.get("csrf_token").is_none(),
            "no token material: {body}"
        );
        assert!(!body.contains(&raw_id), "no session id in body: {body}");

        let (status, _, _) = call(&seeded.router, get(ME_PATH)).await;
        assert_eq!(status, HttpStatus::UNAUTHORIZED, "anonymous /me");

        // Profile separation: the session id (or any bearer) as an
        // Authorization header must not authenticate the web profile.
        for credential in [raw_id.as_str(), "some-valid-looking-jwt"] {
            let mut bearer_only = get(ME_PATH);
            bearer_only.headers_mut().insert(
                header::AUTHORIZATION,
                HeaderValue::from_str(&format!("Bearer {credential}")).unwrap(),
            );
            let (status, _, _) = call(&seeded.router, bearer_only).await;
            assert_eq!(
                status,
                HttpStatus::UNAUTHORIZED,
                "bearer must not open the web profile"
            );
        }
    }

    #[tokio::test]
    async fn logout_requires_csrf_then_replay_finds_nothing() {
        let seeded = seed(true).await;
        let cookie = cookie_header(&seeded);
        let csrf = seeded.started.csrf_token().expose().to_string();

        let post = |headers: Vec<(&'static str, String)>| {
            let mut request = Request::builder()
                .method("POST")
                .uri(LOGOUT_PATH)
                .body(Body::empty())
                .expect("request");
            for (name, value) in headers {
                request
                    .headers_mut()
                    .insert(name, HeaderValue::from_str(&value).expect("header value"));
            }
            request
        };

        // No CSRF header: refused, session intact.
        let (status, _, _) = call(&seeded.router, post(vec![("cookie", cookie.clone())])).await;
        assert_eq!(status, HttpStatus::FORBIDDEN);
        // Wrong CSRF header: refused, session intact.
        let (status, _, _) = call(
            &seeded.router,
            post(vec![
                ("cookie", cookie.clone()),
                (SESSION_CSRF_HEADER, "wrong-token".to_string()),
            ]),
        )
        .await;
        assert_eq!(status, HttpStatus::FORBIDDEN);
        let mut me = get(ME_PATH);
        me.headers_mut()
            .insert(header::COOKIE, HeaderValue::from_str(&cookie).unwrap());
        let (status, _, _) = call(&seeded.router, me).await;
        assert_eq!(status, HttpStatus::OK, "session survived CSRF failures");

        // Correct CSRF: local logout, cookies cleared.
        let (status, headers, body) = call(
            &seeded.router,
            post(vec![
                ("cookie", cookie.clone()),
                (SESSION_CSRF_HEADER, csrf),
            ]),
        )
        .await;
        assert_eq!(status, HttpStatus::OK, "{body}");
        let document: serde_json::Value = serde_json::from_str(&body).expect("json");
        assert_eq!(document["scope"], "local");
        assert_eq!(document["federated"], serde_json::Value::Bool(false));
        assert_eq!(document["end_session_url"], serde_json::Value::Null);
        let cleared: Vec<String> = headers
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .map(ToString::to_string)
            .collect();
        assert_eq!(cleared.len(), 2, "both cookies cleared: {cleared:?}");
        assert!(
            cleared.iter().all(|c| c.contains("Max-Age=0")),
            "{cleared:?}"
        );

        // Replay of the old cookie: unknown session.
        let mut me = get(ME_PATH);
        me.headers_mut()
            .insert(header::COOKIE, HeaderValue::from_str(&cookie).unwrap());
        let (status, _, _) = call(&seeded.router, me).await;
        assert_eq!(status, HttpStatus::UNAUTHORIZED, "replay after logout");
    }

    #[tokio::test]
    async fn get_logout_is_not_a_route_and_the_session_survives() {
        let seeded = seed(true).await;
        let mut request = get(LOGOUT_PATH);
        request.headers_mut().insert(
            header::COOKIE,
            HeaderValue::from_str(&cookie_header(&seeded)).unwrap(),
        );
        let (status, _, _) = call(&seeded.router, request).await;
        assert_eq!(status, HttpStatus::METHOD_NOT_ALLOWED);
        let mut me = get(ME_PATH);
        me.headers_mut().insert(
            header::COOKIE,
            HeaderValue::from_str(&cookie_header(&seeded)).unwrap(),
        );
        let (status, _, _) = call(&seeded.router, me).await;
        assert_eq!(status, HttpStatus::OK, "GET logout changed nothing");
    }

    #[tokio::test]
    async fn federated_logout_is_explicit_and_local_is_honest_without_it() {
        // Advertised endpoint + explicit request: federated URL.
        let seeded = seed(true).await;
        let mut request = Request::builder()
            .method("POST")
            .uri(format!("{LOGOUT_PATH}?federated=true"))
            .body(Body::empty())
            .expect("request");
        request.headers_mut().insert(
            header::COOKIE,
            HeaderValue::from_str(&cookie_header(&seeded)).unwrap(),
        );
        request.headers_mut().insert(
            SESSION_CSRF_HEADER,
            HeaderValue::from_str(seeded.started.csrf_token().expose()).unwrap(),
        );
        let (status, _, body) = call(&seeded.router, request).await;
        assert_eq!(status, HttpStatus::OK, "{body}");
        let document: serde_json::Value = serde_json::from_str(&body).expect("json");
        assert_eq!(document["scope"], "federated");
        assert_eq!(document["federated"], serde_json::Value::Bool(true));
        let url = document["end_session_url"]
            .as_str()
            .expect("federated url present");
        assert!(
            url.starts_with("https://idp.example.test/endsession"),
            "{url}"
        );
        assert!(url.contains("id_token_hint=id-token-1"), "{url}");
        assert!(!url.contains("refresh-1"), "{url}");

        // No advertised endpoint: requested federation stays local
        // and says so — never dressed up as federated.
        let seeded = seed(false).await;
        let mut request = Request::builder()
            .method("POST")
            .uri(format!("{LOGOUT_PATH}?federated=true"))
            .body(Body::empty())
            .expect("request");
        request.headers_mut().insert(
            header::COOKIE,
            HeaderValue::from_str(&cookie_header(&seeded)).unwrap(),
        );
        request.headers_mut().insert(
            SESSION_CSRF_HEADER,
            HeaderValue::from_str(seeded.started.csrf_token().expose()).unwrap(),
        );
        let (status, _, body) = call(&seeded.router, request).await;
        assert_eq!(status, HttpStatus::OK, "{body}");
        let document: serde_json::Value = serde_json::from_str(&body).expect("json");
        assert_eq!(document["scope"], "local");
        assert_eq!(document["federated"], serde_json::Value::Bool(false));
        assert_eq!(
            document["federated_requested"],
            serde_json::Value::Bool(true)
        );
        assert_eq!(document["end_session_url"], serde_json::Value::Null);
    }

    #[tokio::test]
    async fn me_denies_immediately_after_link_withdrawal() {
        let seeded = seed(true).await;
        let cookie = cookie_header(&seeded);
        seeded.resolver.remove_alice_link();
        let mut me = get(ME_PATH);
        me.headers_mut()
            .insert(header::COOKIE, HeaderValue::from_str(&cookie).unwrap());
        let (status, _, _) = call(&seeded.router, me).await;
        assert_eq!(
            status,
            HttpStatus::UNAUTHORIZED,
            "authoritative re-check honours the withdrawal at once"
        );
    }

    #[tokio::test]
    async fn plain_router_mounts_no_me() {
        let seeded = seed(true).await;
        let clock: Arc<dyn Clock> = FixedClock::new(1_700_000_100);
        let plain = oidc_login_router(
            flow(seeded.resolver.clone(), clock.clone()),
            Arc::new(InMemoryLoginTransactionStore::new(clock)),
            Arc::new(NullSink),
        );
        let (status, _, _) = call(&plain, get(ME_PATH)).await;
        assert_eq!(status, HttpStatus::NOT_FOUND);
        let _ = &seeded.sessions;
    }

    #[test]
    fn cookie_shapes_match_the_web_profile() {
        let secure = SessionCookiePolicy::default();
        let session = secure.session_cookie("abc123", 3600);
        assert!(session.starts_with("hodei_session=abc123"), "{session}");
        assert!(session.contains("HttpOnly"), "{session}");
        assert!(session.contains("SameSite=Lax"), "{session}");
        assert!(session.contains("Secure"), "{session}");
        assert!(session.contains("Max-Age=3600"), "{session}");
        let csrf = secure.csrf_cookie("tok456", 3600);
        assert!(csrf.contains("hodei_csrf=tok456"), "{csrf}");
        assert!(
            !csrf.contains("HttpOnly"),
            "double-submit needs script access: {csrf}"
        );
        let insecure = SessionCookiePolicy {
            secure: false,
            ..SessionCookiePolicy::default()
        };
        assert!(!insecure.session_cookie("x", 1).contains("Secure"));
        assert!(secure.clear_session_cookie().contains("Max-Age=0"));
        assert!(secure.validate().is_ok());
        let mut bad = SessionCookiePolicy::default();
        bad.csrf_name = bad.session_name.clone();
        assert!(bad.validate().is_err(), "names must differ");
    }
}
