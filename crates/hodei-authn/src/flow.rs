//! Provider registry and the authorization-code + PKCE login flow.
//!
//! Selection is by configured provider id only. The registry indexes
//! providers in a map and looks the selected one up directly: there is
//! no iteration over providers anywhere in an authentication path, so
//! a failure under the selected provider cannot fall through to a
//! weaker one (AC#3). The tests prove this with counting spies.

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hodei_authz::{
    AccountId, AuthenticationError, Credentials, ExternalIdentity, PrincipalAuthenticator,
    PrincipalClaims, PrincipalId, VerifiedPrincipal,
};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::config::{ProviderConfig, ProviderId, ResolutionMode, TokenPurpose};
use crate::error::{AuthnError, InvalidTokenReason, invalid_config};
use crate::jwt::{ProviderKeyStore, VerifiedTokenClaims, verify_token};
use crate::ports::{
    Clock, IdentityLinkResolver, JwksFetcher, TokenEndpoint, TokenExchangeRequest, TokenResponse,
};
use crate::secret::SecretText;

/// Bound for one login transaction. A callback arriving later is
/// expired before any code exchange is attempted.
pub const LOGIN_TRANSACTION_TTL_SECS: i64 = 600;

/// SHA-256 hex of a state value: the store key. Raw state (a browser
/// bearer of the transaction) is never a storage key.
pub(crate) fn hash_state(state: &str) -> String {
    let digest = Sha256::digest(state.as_bytes());
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

pub(crate) fn random_hex() -> String {
    Uuid::new_v4().simple().to_string()
}

fn pkce_challenge(verifier: &SecretText) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.expose().as_bytes()))
}

pub(crate) fn percent_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// One in-flight browser login: the ephemeral proof material for a
/// single redirect round-trip. Stored separately from any verified
/// context (see the transaction store), consumed exactly once, and
/// expired by the flow clock.
#[derive(Clone)]
pub struct LoginTransaction {
    provider_id: ProviderId,
    state: SecretText,
    nonce: String,
    verifier: SecretText,
    redirect_uri: String,
    expires_at_secs: i64,
}

impl LoginTransaction {
    pub fn provider_id(&self) -> &ProviderId {
        &self.provider_id
    }

    pub fn expires_at_secs(&self) -> i64 {
        self.expires_at_secs
    }

    /// Store key for this transaction: SHA-256 of the state value.
    /// Stores key by this hash, never by the raw state.
    pub fn state_hash(&self) -> String {
        hash_state(self.state.expose())
    }
}

impl fmt::Debug for LoginTransaction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginTransaction")
            .field("provider_id", &self.provider_id)
            .field("state", &"<redacted>")
            .field("nonce", &"<redacted>")
            .field("verifier", &"<redacted>")
            .field("redirect_uri", &self.redirect_uri)
            .field("expires_at_secs", &self.expires_at_secs)
            .finish()
    }
}

/// Callback parameters as received from the browser redirect. The code
/// is proof material; `Debug` redacts both fields.
pub struct CallbackParams {
    code: SecretText,
    state: String,
}

impl CallbackParams {
    pub fn new(code: impl Into<String>, state: impl Into<String>) -> Result<Self, AuthnError> {
        let state = state.into();
        if state.is_empty() || state.len() > 256 {
            return Err(AuthnError::InvalidState);
        }
        Ok(Self {
            code: SecretText::new(code)?,
            state,
        })
    }
}

impl fmt::Debug for CallbackParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CallbackParams")
            .field("code", &"<redacted>")
            .field("state", &"<redacted>")
            .finish()
    }
}

/// Tokens from a completed exchange, kept apart from the verified
/// principal. The session layer (`SessionService::start`, HSP-571)
/// retains the refresh token and the last `id_token` (as the
/// federated-logout hint) inside the server-side session record and
/// drops the rest; nothing here is stored in a `VerifiedContext`
/// (AC#4).
#[derive(Clone)]
pub struct LoginTokens {
    /// The verified-at-exchange `id_token`.
    pub id_token: SecretText,
    /// Access token when the provider issued one.
    pub access_token: Option<SecretText>,
    /// Refresh token when the provider granted one. Rotated by the
    /// session layer on each refresh; never exposed to browsers.
    pub refresh_token: Option<SecretText>,
    /// Provider-declared lifetime in seconds, when present.
    pub expires_in: Option<u64>,
}

impl fmt::Debug for LoginTokens {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginTokens")
            .field("id_token", &"<redacted>")
            .field(
                "access_token",
                &self.access_token.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "<redacted>"),
            )
            .field("expires_in", &self.expires_in)
            .finish()
    }
}

/// A completed login before the final `verify_principal` wrapping, or
/// the claims half of it after wrapping (see `LoginOutcome` users).
pub struct LoginOutcome {
    pub claims: PrincipalClaims,
    pub tokens: LoginTokens,
}

/// Trusted provider registry. Built once at startup from validated
/// configuration; an invalid or empty registration fails construction
/// instead of booting a binary that would degrade later (AC#2).
pub struct ProviderRegistry {
    providers: HashMap<ProviderId, ProviderConfig>,
    resolver: Arc<dyn IdentityLinkResolver>,
    keys: ProviderKeyStore,
}

impl ProviderRegistry {
    pub fn new(
        configs: Vec<ProviderConfig>,
        resolver: Arc<dyn IdentityLinkResolver>,
        fetcher: Arc<dyn JwksFetcher>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, AuthnError> {
        if configs.is_empty() {
            return Err(invalid_config(
                "at least one authentication provider must be configured",
            ));
        }
        let mut providers: HashMap<ProviderId, ProviderConfig> = HashMap::new();
        for config in configs {
            config.validate()?;
            if providers.insert(config.id.clone(), config).is_some() {
                return Err(invalid_config("duplicate provider id"));
            }
        }
        Ok(Self {
            keys: ProviderKeyStore::new(fetcher, clock),
            providers,
            resolver,
        })
    }

    pub fn provider(&self, id: &ProviderId) -> Option<&ProviderConfig> {
        self.providers.get(id)
    }

    /// The one login provider, when exactly one is registered. Used by
    /// browser handlers that do not carry an explicit provider choice.
    pub fn default_login_provider(&self) -> Option<&ProviderConfig> {
        let logins: Vec<&ProviderConfig> = self
            .providers
            .values()
            .filter(|p| p.purpose == TokenPurpose::HumanLogin)
            .collect();
        match logins.as_slice() {
            [only] => Some(*only),
            _ => None,
        }
    }

    fn select(
        &self,
        id: &ProviderId,
        purpose: TokenPurpose,
    ) -> Result<&ProviderConfig, AuthnError> {
        let provider = self.providers.get(id).ok_or(AuthnError::UnknownProvider)?;
        if provider.purpose != purpose {
            return Err(AuthnError::PurposeMismatch);
        }
        Ok(provider)
    }

    /// Authenticate a bearer token under exactly the selected
    /// resource-server provider. Resolution follows the provider's
    /// configured mode; failure here never tries another provider.
    pub async fn authenticate_bearer(
        &self,
        provider_id: &ProviderId,
        credentials: &Credentials,
    ) -> Result<PrincipalClaims, AuthnError> {
        let provider = self.select(provider_id, TokenPurpose::ResourceServer)?;
        let token = match credentials {
            Credentials::Bearer(token) => token.as_str(),
            _ => return Err(AuthnError::MissingCredentials),
        };
        let audience = provider
            .audience
            .as_deref()
            .ok_or(AuthnError::MissingCapability(
                "resource-server provider without audience",
            ))?;
        let verified = verify_token(provider, token, &self.keys, audience).await?;
        self.resolve_claims(provider, verified).await
    }

    pub(crate) async fn resolve_claims(
        &self,
        provider: &ProviderConfig,
        verified: VerifiedTokenClaims,
    ) -> Result<PrincipalClaims, AuthnError> {
        let external_subject = PrincipalId::new(verified.subject.clone())
            .map_err(|_| AuthnError::InvalidToken(InvalidTokenReason::MissingSubject))?;
        let external = ExternalIdentity::new(verified.issuer.clone(), external_subject)
            .map_err(|_| AuthnError::InvalidToken(InvalidTokenReason::MissingSubject))?;
        match provider.resolution {
            ResolutionMode::LinkedByIssuerSubject => {
                let linked = self
                    .resolver
                    .resolve(&external)
                    .await?
                    .ok_or(AuthnError::IdentityNotLinked)?;
                if linked.subject.as_str().starts_with("hrn:") {
                    let hrn: hodei_authz::hodei_hrn::Hrn = linked
                        .subject
                        .as_str()
                        .parse()
                        .map_err(|_| AuthnError::LinkedIdentityMismatch)?;
                    if hrn.account() != linked.account.as_str() {
                        return Err(AuthnError::LinkedIdentityMismatch);
                    }
                }
                Ok(PrincipalClaims::new(linked.subject, linked.account)
                    .with_groups(linked.groups)
                    .with_attributes(linked.attributes)
                    .with_external_identity(external))
            }
            ResolutionMode::DirectHrnClaims => {
                let hrn: hodei_authz::hodei_hrn::Hrn = verified
                    .subject
                    .parse()
                    .map_err(|_| AuthnError::InvalidToken(InvalidTokenReason::MissingSubject))?;
                let account_raw = verified
                    .account_claim
                    .ok_or(AuthnError::InvalidToken(InvalidTokenReason::MissingClaim))?;
                let account = AccountId::new(account_raw)
                    .map_err(|_| AuthnError::InvalidToken(InvalidTokenReason::MissingClaim))?;
                if hrn.account() != account.as_str() {
                    return Err(AuthnError::InvalidToken(
                        InvalidTokenReason::AccountMismatch,
                    ));
                }
                Ok(PrincipalClaims::new(external.subject().clone(), account)
                    .with_external_identity(external))
            }
        }
    }
}

/// Authorization-code + PKCE login over a [`ProviderRegistry`].
pub struct OidcLoginFlow {
    registry: Arc<ProviderRegistry>,
    token_endpoint: Arc<dyn TokenEndpoint>,
    clock: Arc<dyn Clock>,
}

impl OidcLoginFlow {
    pub fn new(
        registry: Arc<ProviderRegistry>,
        token_endpoint: Arc<dyn TokenEndpoint>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            registry,
            token_endpoint,
            clock,
        }
    }

    pub fn registry(&self) -> &Arc<ProviderRegistry> {
        &self.registry
    }

    /// Start a login: build the authorize URL (with S256 PKCE, state
    /// and nonce) and the transaction the callback must consume once.
    pub fn begin(
        &self,
        provider_id: &ProviderId,
    ) -> Result<(String, LoginTransaction), AuthnError> {
        let verifier = format!("{}{}", random_hex(), random_hex());
        self.begin_with_material(
            provider_id,
            random_hex(),
            random_hex(),
            SecretText::new(verifier)?,
        )
    }

    /// Start a login with caller-supplied entropy material (the
    /// composition root's RNG, or a test's fixed values). The verifier
    /// must satisfy RFC 7636 length and alphabet rules.
    pub fn begin_with_material(
        &self,
        provider_id: &ProviderId,
        state: impl Into<String>,
        nonce: impl Into<String>,
        verifier: SecretText,
    ) -> Result<(String, LoginTransaction), AuthnError> {
        let provider = self
            .registry
            .select(provider_id, TokenPurpose::HumanLogin)?;
        let state = state.into();
        let nonce = nonce.into();
        if state.is_empty() || nonce.is_empty() {
            return Err(invalid_config("login state and nonce must be non-empty"));
        }
        if !(43..=128).contains(&verifier.len())
            || !verifier
                .expose()
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.' || c == '_' || c == '~')
        {
            return Err(invalid_config("invalid PKCE verifier"));
        }
        let client_id = provider
            .client_id
            .as_deref()
            .ok_or(AuthnError::MissingCapability(
                "login provider without client_id",
            ))?;
        let redirect_uri =
            provider
                .redirect_uri
                .as_deref()
                .ok_or(AuthnError::MissingCapability(
                    "login provider without redirect_uri",
                ))?;
        let authorization_endpoint =
            provider
                .authorization_endpoint
                .as_deref()
                .ok_or(AuthnError::MissingCapability(
                    "login provider without authorization endpoint",
                ))?;
        let scopes = provider.scopes.join(" ");
        let challenge = pkce_challenge(&verifier);
        let separator = if authorization_endpoint.contains('?') {
            "&"
        } else {
            "?"
        };
        let url = format!(
            "{authorization_endpoint}{separator}response_type=code&client_id={}&redirect_uri={}&scope={}&state={}&nonce={}&code_challenge={}&code_challenge_method=S256",
            percent_encode(client_id),
            percent_encode(redirect_uri),
            percent_encode(&scopes),
            percent_encode(&state),
            percent_encode(&nonce),
            percent_encode(&challenge),
        );
        let transaction = LoginTransaction {
            provider_id: provider_id.clone(),
            state: SecretText::new(state)?,
            nonce,
            verifier,
            redirect_uri: redirect_uri.to_string(),
            expires_at_secs: self.clock.now_secs() + LOGIN_TRANSACTION_TTL_SECS,
        };
        Ok((url, transaction))
    }

    /// Complete a login from the browser callback. Consumes nothing:
    /// single-use enforcement belongs to the transaction store, which
    /// removes the transaction before this call (see `store`).
    pub async fn complete_login(
        &self,
        callback: &CallbackParams,
        transaction: &LoginTransaction,
    ) -> Result<LoginOutcome, AuthnError> {
        if hash_state(&callback.state) != transaction.state_hash() {
            return Err(AuthnError::InvalidState);
        }
        if self.clock.now_secs() > transaction.expires_at_secs {
            return Err(AuthnError::TransactionExpired);
        }
        let provider = self
            .registry
            .select(&transaction.provider_id, TokenPurpose::HumanLogin)?;
        if transaction.redirect_uri
            != provider
                .redirect_uri
                .as_deref()
                .ok_or(AuthnError::MissingCapability(
                    "login provider without redirect_uri",
                ))?
        {
            return Err(AuthnError::InvalidState);
        }
        let client_id = provider
            .client_id
            .as_deref()
            .ok_or(AuthnError::MissingCapability(
                "login provider without client_id",
            ))?;
        let response: TokenResponse = self
            .token_endpoint
            .exchange(
                provider,
                &TokenExchangeRequest {
                    code: callback.code.clone(),
                    redirect_uri: transaction.redirect_uri.clone(),
                    code_verifier: transaction.verifier.clone(),
                    client_secret: provider.client_secret.clone(),
                },
            )
            .await?;
        let verified = verify_token(
            provider,
            response.id_token.expose(),
            &self.registry.keys,
            client_id,
        )
        .await?;
        if verified.nonce.as_deref() != Some(transaction.nonce.as_str()) {
            return Err(AuthnError::InvalidToken(InvalidTokenReason::WrongNonce));
        }
        let claims = self.registry.resolve_claims(provider, verified).await?;
        Ok(LoginOutcome {
            claims,
            tokens: LoginTokens {
                id_token: response.id_token,
                access_token: response.access_token,
                refresh_token: response.refresh_token,
                expires_in: response.expires_in,
            },
        })
    }

    /// Complete a login and wrap the result in a verified principal
    /// through the only public path `hodei-authz` offers.
    pub async fn complete_login_verified(
        &self,
        callback: &CallbackParams,
        transaction: &LoginTransaction,
    ) -> Result<(VerifiedPrincipal, LoginTokens), AuthnError> {
        let outcome = self.complete_login(callback, transaction).await?;
        struct ClaimsAuthenticator(PrincipalClaims);
        #[async_trait]
        impl PrincipalAuthenticator for ClaimsAuthenticator {
            async fn authenticate(
                &self,
                _credentials: &Credentials,
            ) -> Result<PrincipalClaims, AuthenticationError> {
                Ok(self.0.clone())
            }
        }
        let principal = hodei_authz::verify_principal(
            &ClaimsAuthenticator(outcome.claims),
            &Credentials::bearer("verified-by-oidc-login-flow"),
        )
        .await
        .map_err(|_| AuthnError::InvalidToken(InvalidTokenReason::AccountMismatch))?;
        Ok((principal, outcome.tokens))
    }

    /// Refresh a login with a previously granted refresh token.
    ///
    /// The fresh `id_token` is verified exactly like the login one
    /// (signature, issuer, audience, expiry) and re-resolved through
    /// the link port, so a refresh can never resurrect a principal
    /// whose link was withdrawn or whose evidence changed: the
    /// session layer compares the outcome against its snapshot and
    /// fails closed on any difference. There is no transaction and
    /// therefore no nonce to check on this path.
    pub async fn refresh_login(
        &self,
        provider_id: &ProviderId,
        refresh_token: &SecretText,
    ) -> Result<LoginOutcome, AuthnError> {
        let provider = self
            .registry
            .select(provider_id, TokenPurpose::HumanLogin)?;
        let client_id = provider
            .client_id
            .as_deref()
            .ok_or(AuthnError::MissingCapability(
                "login provider without client_id",
            ))?;
        let response: TokenResponse = self.token_endpoint.refresh(provider, refresh_token).await?;
        let verified = verify_token(
            provider,
            response.id_token.expose(),
            &self.registry.keys,
            client_id,
        )
        .await?;
        let claims = self.registry.resolve_claims(provider, verified).await?;
        Ok(LoginOutcome {
            claims,
            tokens: LoginTokens {
                id_token: response.id_token,
                access_token: response.access_token,
                refresh_token: response.refresh_token,
                expires_in: response.expires_in,
            },
        })
    }
}

#[async_trait]
impl crate::session::SessionRefresher for OidcLoginFlow {
    async fn refresh_login(
        &self,
        provider_id: &ProviderId,
        refresh_token: &SecretText,
    ) -> Result<LoginOutcome, AuthnError> {
        OidcLoginFlow::refresh_login(self, provider_id, refresh_token).await
    }
}

/// Bearer authenticator bound to one selected resource-server provider,
/// for consumers behind `hodei-authz::PrincipalAuthenticator`.
pub struct OidcBearerAuthenticator {
    registry: Arc<ProviderRegistry>,
    provider_id: ProviderId,
}

impl OidcBearerAuthenticator {
    pub fn new(
        registry: Arc<ProviderRegistry>,
        provider_id: ProviderId,
    ) -> Result<Self, AuthnError> {
        // Fail at composition time if the selection cannot ever serve.
        registry.select(&provider_id, TokenPurpose::ResourceServer)?;
        Ok(Self {
            registry,
            provider_id,
        })
    }
}

#[async_trait]
impl PrincipalAuthenticator for OidcBearerAuthenticator {
    async fn authenticate(
        &self,
        credentials: &Credentials,
    ) -> Result<PrincipalClaims, AuthenticationError> {
        self.registry
            .authenticate_bearer(&self.provider_id, credentials)
            .await
            .map_err(|error| error.to_authentication_error())
    }
}
