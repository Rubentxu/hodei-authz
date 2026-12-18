//! Ports the core depends on. No transport type crosses these traits:
//! the `http` feature supplies reqwest adapters, the `axum` feature
//! supplies browser handlers over the same ports, and tests supply
//! loopback fixtures. IAM resolution is a port because IAM owns links
//! and memberships — this crate only ever asks, never invents a link.

use std::collections::BTreeSet;

use async_trait::async_trait;
use hodei_authz::{AccountId, Attributes, ExternalIdentity, GroupId, PrincipalId};
use jsonwebtoken::jwk::JwkSet;

use crate::config::ProviderConfig;
use crate::error::AuthnError;
use crate::secret::SecretText;

/// Wall-clock port. JWT libraries read the system clock internally;
/// this port drives transaction expiry and JWKS-cache ageing, which
/// tests control deterministically.
pub trait Clock: Send + Sync {
    fn now_secs(&self) -> i64;
}

/// System clock (unix seconds).
#[derive(Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_secs(&self) -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    }
}

/// One authorization-code exchange. Secrets travel as `SecretText` so
/// they cannot leak through `Debug` formatting of the request.
#[derive(Clone)]
pub struct TokenExchangeRequest {
    /// The authorization code from the callback.
    pub code: SecretText,
    /// Exact redirect URI registered for the provider; must equal the
    /// one sent in the authorize request.
    pub redirect_uri: String,
    /// PKCE verifier for the transaction that produced the code.
    pub code_verifier: SecretText,
    /// Confidential-client secret, when the client is confidential.
    pub client_secret: Option<SecretText>,
}

/// Tokens returned by the token endpoint. Identity-proof material for
/// the remote call lives here and nowhere else: it is deliberately not
/// part of the verified principal or context (AC#4).
#[derive(Clone)]
pub struct TokenResponse {
    /// The signed `id_token` (login flow) — proof of the login.
    pub id_token: SecretText,
    /// Access token, when the provider issued one. Held only so the
    /// caller can hand it to its session issuer and drop it; this
    /// crate never treats it as the human-login proof.
    pub access_token: Option<SecretText>,
    /// Refresh token, when the provider granted one (`offline_access`
    /// or equivalent). Held only by the session layer, rotated on use,
    /// never returned in a verified principal or HTTP response body.
    pub refresh_token: Option<SecretText>,
    /// Provider-declared access-token lifetime, when present. The
    /// session layer derives its refresh due instant from it; absent
    /// means "refresh before the idle deadline", never "never expires".
    pub expires_in: Option<u64>,
}

/// Token-endpoint port (OIDC token exchange over HTTP).
#[async_trait]
pub trait TokenEndpoint: Send + Sync {
    async fn exchange(
        &self,
        provider: &ProviderConfig,
        request: &TokenExchangeRequest,
    ) -> Result<TokenResponse, AuthnError>;

    /// Exchange a refresh token for fresh tokens (refresh grant).
    /// The default implementation declares the capability absent:
    /// sessions then simply expire at their idle/absolute bounds
    /// instead of refreshing. Implementations that support it return
    /// a fresh `id_token` (this crate requires one to extend a login
    /// session: a refresh response without identity proof proves
    /// nothing about who is still at the browser).
    async fn refresh(
        &self,
        _provider: &ProviderConfig,
        _refresh_token: &SecretText,
    ) -> Result<TokenResponse, AuthnError> {
        Err(AuthnError::MissingCapability(
            "token endpoint does not support refresh",
        ))
    }
}

/// JWKS fetch port for remote providers. Implementations fetch the
/// provider's `jwks_uri`; the cache in this crate owns freshness,
/// bounds and per-provider segregation.
#[async_trait]
pub trait JwksFetcher: Send + Sync {
    async fn fetch(&self, provider: &ProviderConfig) -> Result<JwkSet, AuthnError>;
}

/// What IAM resolved for one verified external identity: the internal
/// principal the `(issuer, subject)` link points at, with the account,
/// groups and attributes IAM owns. Nothing here comes from token
/// claims except the verified pair that was looked up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkedIdentity {
    /// Internal principal (normally an HRN).
    pub subject: PrincipalId,
    /// Owning account per IAM.
    pub account: AccountId,
    /// Group memberships per IAM.
    pub groups: BTreeSet<GroupId>,
    /// Attributes per IAM.
    pub attributes: Attributes,
}

/// IAM link-resolution port. Receives only the verified
/// [`ExternalIdentity`]; there is no email parameter to abuse, by
/// construction.
#[async_trait]
pub trait IdentityLinkResolver: Send + Sync {
    async fn resolve(
        &self,
        external: &ExternalIdentity,
    ) -> Result<Option<LinkedIdentity>, AuthnError>;
}
