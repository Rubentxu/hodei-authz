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
//!   ([`OidcLoginFlow`]), bounded per-provider JWKS caching, and the
//!   bearer authenticator for resource servers
//!   ([`OidcBearerAuthenticator`], a `hodei-authz`
//!   `PrincipalAuthenticator`).
//! - **`http` feature:** reqwest adapters for discovery, the token
//!   endpoint and JWKS fetching. Browser login stays HTTP/OIDC; no
//!   gRPC login surface exists.
//! - **`axum` feature:** `/auth/login` + `/auth/callback` handlers for
//!   the embedded browser profile. Session issuance after the
//!   callback is the product's [`CallbackSink`], not this crate's.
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
pub use store::{InMemoryLoginTransactionStore, LoginTransactionStore};

#[cfg(feature = "axum")]
pub use crate::axum::{CALLBACK_PATH, CallbackSink, LOGIN_PATH, OidcWebState, oidc_login_router};
#[cfg(feature = "http")]
pub use http::{
    DEFAULT_HTTP_TIMEOUT_SECS, DiscoveredEndpoints, ReqwestJwksFetcher, ReqwestTokenEndpoint,
    fetch_discovery, http_client,
};
