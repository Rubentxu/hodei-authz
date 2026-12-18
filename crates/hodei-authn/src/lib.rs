//! Reusable human authentication (OIDC) for Hodei products.
//!
//! Logical owner: **hodei-authn** — credential verification, login
//! flows and login evidence. IAM keeps the `(issuer, subject)` links
//! and memberships; this crate only asks IAM through
//! [`IdentityLinkResolver`] and never invents a link (least of all from
//! an email claim).
//!
//! Layers, mirroring the base-reusable architecture:
//!
//! - **Core (always compiled, no Axum/tonic):** trusted provider
//!   configuration ([`ProviderConfig`]), provider selection with no
//!   fallback ([`ProviderRegistry`]), Code+PKCE login
//!   ([`OidcLoginFlow`]), bounded per-provider JWKS caching, the
//!   bearer authenticator for resource servers
//!   ([`OidcBearerAuthenticator`], a `hodei-authz`
//!   `PrincipalAuthenticator`), and login sessions
//!   ([`SessionService`]): server-side records behind an opaque
//!   cookie value, with declared idle/absolute expiry, refresh when
//!   the provider grants it, and revocation re-checks through the
//!   same link port under a declared freshness commitment.
//! - **`http` feature:** reqwest adapters for discovery, the token
//!   endpoint (code exchange and refresh) and JWKS fetching.
//!   Browser login stays HTTP/OIDC; no gRPC login surface exists.
//! - **`axum` feature:** `/auth/login` + `/auth/callback` handlers for
//!   the embedded browser profile; with sessions wired, also `GET
//!   /me` and `POST /auth/logout` (local by default, federated only
//!   when explicitly requested and advertised by the provider).
//!   The product's [`CallbackSink`] still decides the post-login
//!   redirect; session cookies are this crate's, set by the
//!   handlers.
//!
//! Identity-proof material (codes, verifiers, tokens) lives in
//! short-lived containers (`SecretText`, `LoginTransaction`,
//! `LoginTokens`) that are redacted in `Debug`, never copied into a
//! verified principal/context, and never logged.

#![allow(clippy::double_must_use)]

#[cfg(feature = "axum")]
pub mod axum;
pub mod config;
pub mod error;
pub mod flow;
#[cfg(feature = "http")]
pub mod http;
mod jwt;
pub mod ports;
pub mod secret;
pub mod session;
pub mod store;

pub use config::{
    ClaimMapping, JwksCachePolicy, KeySource, LinkBy, ProviderConfig, ProviderId, ResolutionMode,
    RotationPolicy, TokenPurpose,
};
pub use error::{AuthnError, InvalidTokenReason};
pub use flow::{
    CallbackParams, LOGIN_TRANSACTION_TTL_SECS, LoginOutcome, LoginTokens, LoginTransaction,
    OidcBearerAuthenticator, OidcLoginFlow, ProviderRegistry,
};
pub use ports::{
    Clock, IdentityLinkResolver, JwksFetcher, LinkedIdentity, SystemClock, TokenEndpoint,
    TokenExchangeRequest, TokenResponse,
};
pub use secret::{MIN_HS256_SECRET_BYTES, SecretBytes, SecretText};
pub use session::{
    DEFAULT_ABSOLUTE_TTL_SECS, DEFAULT_IDLE_TTL_SECS, DEFAULT_MAX_SESSIONS,
    DEFAULT_REFRESH_SKEW_SECS, InMemorySessionStore, LoginSessionRecord, SessionError,
    SessionPolicy, SessionRefresher, SessionService, SessionStore, StartedSession,
    ValidatedSession,
};
pub use store::{InMemoryLoginTransactionStore, LoginTransactionStore};

#[cfg(feature = "axum")]
pub use crate::axum::{
    CALLBACK_PATH, CallbackSink, LOGIN_PATH, LOGOUT_PATH, ME_PATH, OidcWebState,
    SESSION_CSRF_HEADER, SameSite, SessionCookiePolicy, SessionWebConfig, oidc_login_router,
    oidc_login_router_with_sessions,
};
#[cfg(feature = "http")]
pub use http::{
    DEFAULT_HTTP_TIMEOUT_SECS, DiscoveredEndpoints, ReqwestJwksFetcher, ReqwestTokenEndpoint,
    fetch_discovery, http_client,
};
