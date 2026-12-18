//! Trusted provider configuration.
//!
//! A provider is selected, and its issuer/audience/purpose/mapping are
//! fixed, exclusively by this configuration — which the composition root
//! builds from a trusted authority (values Secret references materialized
//! by the host, environment, or an operator). Request data never selects
//! a provider implicitly and never widens one: a token that fails under
//! the selected provider fails, full stop (no fallback, AC#3).
//!
//! Key sources and rotation are explicit per provider because they have
//! different operational meanings (AC#6/#7):
//!
//! - `RemoteJwks`: keys rotate at the IdP; the bounded per-provider
//!   cache reloads them with **no restart**.
//! - `LocalJwks` / `Hs256`: material is fixed at startup; rotation
//!   requires a **restart** (or a new binary start with new material).
//!
//! Secrets enter only as material supplied by the composition root from
//! a reference; serialization redacts them and values files carry
//! references, never inline secrets.

use std::fmt;

use jsonwebtoken::jwk::JwkSet;
use serde::{Deserialize, Serialize};

use crate::error::{AuthnError, invalid_config};
use crate::secret::{MIN_HS256_SECRET_BYTES, SecretBytes, SecretText};

/// Registered provider identifier (configuration-side name, never a
/// token claim).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ProviderId(String);

impl ProviderId {
    pub fn new(value: impl Into<String>) -> Result<Self, AuthnError> {
        let value = value.into();
        if value.is_empty()
            || value.len() > 128
            || !value.is_ascii()
            || value.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(invalid_config("invalid provider id"));
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ProviderId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// What tokens issued under this provider may be used for. A provider
/// serves exactly one purpose; asking for the other is a mismatch, not
/// a prompt to try a weaker provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum TokenPurpose {
    /// Browser login: the `id_token` returned by the authorization-code
    /// flow. Its audience must contain the configured `client_id`.
    HumanLogin,
    /// Resource-server bearer tokens presented by already-authenticated
    /// clients. Their audience must contain the configured `audience`.
    ResourceServer,
}

/// How a verified `(issuer, subject)` becomes internal columns. The
/// subject comes from IAM's link table for OIDC providers; direct-HRN
/// mode exists for local bearer issuers whose subject already is the
/// internal HRN. There is deliberately no email-based variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum ResolutionMode {
    /// Resolve `(issuer, subject)` through the IAM-owned link port.
    /// Login providers must use this mode.
    LinkedByIssuerSubject,
    /// The verified subject already is the internal HRN and the token
    /// carries the account claim (local issuers only).
    DirectHrnClaims,
}

/// Claim mapping fixed by trusted configuration. The subject claim name
/// is configurable for non-default IdPs; the link key is not: it is
/// always the verified `(issuer, subject)` pair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimMapping {
    /// Claim carrying the external subject. OIDC default: `sub`.
    pub subject_claim: String,
    /// Claim carrying the account in direct-HRN mode. Ignored in linked
    /// mode, where IAM owns the account.
    pub account_claim: String,
    /// The only supported link derivation.
    pub link_by: LinkBy,
}

/// How an external identity is derived from verified claims.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum LinkBy {
    /// The verified `(issuer, subject)` pair. An email claim is never a
    /// link key: mailboxes move, are reassigned and are asserted with
    /// weaker proof than the signed subject.
    IssuerSubject,
}

impl Default for ClaimMapping {
    fn default() -> Self {
        Self {
            subject_claim: "sub".into(),
            account_claim: "account".into(),
            link_by: LinkBy::IssuerSubject,
        }
    }
}

impl ClaimMapping {
    fn validate(&self) -> Result<(), AuthnError> {
        for claim in [&self.subject_claim, &self.account_claim] {
            if claim.is_empty()
                || claim.len() > 64
                || !claim
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
            {
                return Err(invalid_config("invalid claim mapping name"));
            }
        }
        Ok(())
    }
}

/// Where verification keys come from, and what rotating them means.
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
#[non_exhaustive]
pub enum KeySource {
    /// Fetch the provider's JWKS over HTTPS (loopback HTTP in tests).
    /// Rotation is a cache reload: no restart.
    RemoteJwks {
        /// Absolute JWKS URI published by the provider.
        jwks_uri: String,
    },
    /// A JWKS supplied whole at startup. Rotation requires a restart
    /// with new material. Public keys only.
    LocalJwks {
        /// The startup key set.
        jwks: JwkSet,
    },
    /// Shared HS256 secret for local/development issuers. Rotation
    /// requires a restart. Never serialized (see `SecretBytes`).
    Hs256 {
        /// At least 32 bytes, enforced at construction and here.
        secret: SecretBytes,
    },
}

impl fmt::Debug for KeySource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RemoteJwks { jwks_uri } => f
                .debug_struct("RemoteJwks")
                .field("jwks_uri", jwks_uri)
                .finish(),
            Self::LocalJwks { jwks } => f
                .debug_struct("LocalJwks")
                .field("keys", &jwks.keys.len())
                .finish(),
            Self::Hs256 { .. } => f.write_str("Hs256(<redacted>)"),
        }
    }
}

/// Declared rotation semantics. `Reload` is only coherent for a remote
/// JWKS; the other sources are fixed at startup and say so.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum RotationPolicy {
    /// New keys are picked up by the bounded cache refresh.
    Reload,
    /// A restart with new material is required to rotate.
    RestartRequired,
}

/// Bounds for the per-provider remote-JWKS cache (AC#6). Every bound is
/// finite and validated: an unbounded cache or an unbounded refresh
/// rate would let a hostile `kid` stream pin the provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct JwksCachePolicy {
    /// How long a fetched set may be reused, in seconds (1..=3600).
    pub max_age_secs: u64,
    /// Minimum interval between refreshes triggered by unknown `kid`s,
    /// in seconds. Caps refresh amplification during an attack.
    pub min_refresh_interval_secs: u64,
    /// Maximum keys accepted in one fetched set (1..=100).
    pub max_keys: usize,
}

impl Default for JwksCachePolicy {
    fn default() -> Self {
        Self {
            max_age_secs: 300,
            min_refresh_interval_secs: 60,
            max_keys: 20,
        }
    }
}

impl JwksCachePolicy {
    fn validate(&self) -> Result<(), AuthnError> {
        if !(1..=3600).contains(&self.max_age_secs)
            || self.min_refresh_interval_secs > self.max_age_secs
            || !(1..=100).contains(&self.max_keys)
        {
            return Err(invalid_config("invalid JWKS cache bounds"));
        }
        Ok(())
    }
}

/// One trusted provider registration. Fields are public because this is
/// a configuration record assembled by the composition root; every
/// constructor path that matters calls [`Self::validate`] (the registry
/// refuses an invalid registration at startup).
#[derive(Clone, Serialize, Deserialize)]
pub struct ProviderConfig {
    /// Configuration-side provider name used for selection.
    pub id: ProviderId,
    /// The single purpose this provider serves.
    pub purpose: TokenPurpose,
    /// Exact expected `iss` value. Compared byte-for-byte after
    /// signature verification; never normalized.
    pub issuer: String,
    /// OAuth client id. Required for login providers (also the expected
    /// `id_token` audience); forbidden to be empty when present.
    pub client_id: Option<String>,
    /// Expected bearer audience. Required for resource-server
    /// providers; must be `None` for login providers, whose token
    /// audience is the client id.
    pub audience: Option<String>,
    /// Exact callback URI for login providers. The callback must match
    /// this string byte-for-byte.
    pub redirect_uri: Option<String>,
    /// Authorization endpoint (discovery-resolved at composition time).
    pub authorization_endpoint: Option<String>,
    /// Token endpoint (discovery-resolved at composition time).
    pub token_endpoint: Option<String>,
    /// Requested scopes. Login providers must include `openid`.
    pub scopes: Vec<String>,
    /// Verification key source and its rotation meaning.
    pub key_source: KeySource,
    /// Declared rotation semantics; must agree with `key_source`.
    pub rotation: RotationPolicy,
    /// Bounds for the remote-JWKS cache of this provider.
    pub jwks_cache: JwksCachePolicy,
    /// Trusted claim mapping.
    pub claim_mapping: ClaimMapping,
    /// How verified claims become an internal principal.
    pub resolution: ResolutionMode,
    /// Confidential-client secret, materialized by the composition root
    /// from a Secret reference. `None` is a public PKCE client. Never
    /// serialized: values carry the reference, not this material.
    #[serde(default, skip_serializing)]
    pub client_secret: Option<SecretText>,
}

impl fmt::Debug for ProviderConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProviderConfig")
            .field("id", &self.id)
            .field("purpose", &self.purpose)
            .field("issuer", &self.issuer)
            .field("client_id", &self.client_id)
            .field("audience", &self.audience)
            .field("redirect_uri", &self.redirect_uri)
            .field("authorization_endpoint", &self.authorization_endpoint)
            .field("token_endpoint", &self.token_endpoint)
            .field("scopes", &self.scopes)
            .field("key_source", &self.key_source)
            .field("rotation", &self.rotation)
            .field("jwks_cache", &self.jwks_cache)
            .field("claim_mapping", &self.claim_mapping)
            .field("resolution", &self.resolution)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

impl ProviderConfig {
    /// A complete human-login provider backed by a remote JWKS, with
    /// discovery-resolved endpoints supplied by the composition root.
    /// Callers still pass the result through validation (the registry
    /// does); this constructor only fills the login defaults.
    #[must_use]
    pub fn human_login_remote_jwks(
        id: ProviderId,
        issuer: impl Into<String>,
        client_id: impl Into<String>,
        redirect_uri: impl Into<String>,
        authorization_endpoint: impl Into<String>,
        token_endpoint: impl Into<String>,
        jwks_uri: impl Into<String>,
    ) -> Self {
        Self {
            id,
            purpose: TokenPurpose::HumanLogin,
            issuer: issuer.into(),
            client_id: Some(client_id.into()),
            audience: None,
            redirect_uri: Some(redirect_uri.into()),
            authorization_endpoint: Some(authorization_endpoint.into()),
            token_endpoint: Some(token_endpoint.into()),
            scopes: vec!["openid".into()],
            key_source: KeySource::RemoteJwks {
                jwks_uri: jwks_uri.into(),
            },
            rotation: RotationPolicy::Reload,
            jwks_cache: JwksCachePolicy::default(),
            claim_mapping: ClaimMapping::default(),
            resolution: ResolutionMode::LinkedByIssuerSubject,
            client_secret: None,
        }
    }

    /// Attach confidential-client material supplied from a Secret
    /// reference by the composition root.
    #[must_use]
    pub fn with_client_secret(mut self, secret: SecretText) -> Self {
        self.client_secret = Some(secret);
        self
    }

    /// Reject a registration that startup must not accept. Called by
    /// the registry for every provider; safe to call again at any gate.
    pub fn validate(&self) -> Result<(), AuthnError> {
        // Deserialization constructs the id without the constructor
        // checks, so validation re-applies them.
        if self.id.as_str().is_empty()
            || self.id.as_str().len() > 128
            || !self.id.as_str().is_ascii()
            || self
                .id
                .as_str()
                .chars()
                .any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(invalid_config("invalid provider id"));
        }
        if !valid_endpoint(&self.issuer, true) {
            return Err(invalid_config(
                "issuer must be an https URL (http only for loopback) without fragment",
            ));
        }
        for endpoint in [
            &self.authorization_endpoint,
            &self.token_endpoint,
            &self.redirect_uri,
        ] {
            if let Some(value) = endpoint
                && !valid_endpoint(value, false)
            {
                return Err(invalid_config(
                    "endpoint URLs must be https (http only for loopback) without fragment",
                ));
            }
        }
        if let Some(client_id) = &self.client_id
            && (client_id.is_empty()
                || client_id.len() > 256
                || client_id
                    .chars()
                    .any(|c| c.is_control() || c.is_whitespace()))
        {
            return Err(invalid_config("invalid client_id"));
        }
        if let Some(audience) = &self.audience
            && (audience.is_empty()
                || audience.len() > 256
                || audience
                    .chars()
                    .any(|c| c.is_control() || c.is_whitespace()))
        {
            return Err(invalid_config("invalid audience"));
        }
        for scope in &self.scopes {
            if scope.is_empty()
                || scope.len() > 64
                || scope.chars().any(|c| c.is_control() || c.is_whitespace())
            {
                return Err(invalid_config("invalid scope"));
            }
        }
        self.claim_mapping.validate()?;
        self.jwks_cache.validate()?;
        match self.key_source {
            KeySource::RemoteJwks { ref jwks_uri } => {
                if !valid_endpoint(jwks_uri, false) {
                    return Err(invalid_config(
                        "JWKS URI must be https (http only for loopback)",
                    ));
                }
                if self.rotation != RotationPolicy::Reload {
                    return Err(invalid_config(
                        "remote JWKS rotation is a cache reload, not a restart",
                    ));
                }
            }
            KeySource::LocalJwks { ref jwks } => {
                if self.rotation != RotationPolicy::RestartRequired {
                    return Err(invalid_config(
                        "a startup-supplied JWKS rotates only by restart",
                    ));
                }
                if jwks.keys.is_empty() || jwks.keys.len() > self.jwks_cache.max_keys {
                    return Err(invalid_config("local JWKS key count out of bounds"));
                }
            }
            KeySource::Hs256 { ref secret } => {
                if self.rotation != RotationPolicy::RestartRequired {
                    return Err(invalid_config("an HS256 secret rotates only by restart"));
                }
                if secret.len() < MIN_HS256_SECRET_BYTES {
                    return Err(invalid_config("HS256 secret must be at least 32 bytes"));
                }
            }
        }
        match self.purpose {
            TokenPurpose::HumanLogin => {
                if self.client_id.is_none()
                    || self.redirect_uri.is_none()
                    || self.authorization_endpoint.is_none()
                    || self.token_endpoint.is_none()
                {
                    return Err(invalid_config(
                        "human-login providers require client_id, redirect_uri and resolved endpoints",
                    ));
                }
                if self.audience.is_some() {
                    return Err(invalid_config(
                        "human-login providers take their token audience from client_id, not audience",
                    ));
                }
                if !self.scopes.iter().any(|s| s == "openid") {
                    return Err(invalid_config(
                        "human-login providers must request the openid scope",
                    ));
                }
                if self.resolution != ResolutionMode::LinkedByIssuerSubject {
                    return Err(invalid_config(
                        "human-login providers resolve the verified issuer-subject link",
                    ));
                }
            }
            TokenPurpose::ResourceServer => {
                if self.audience.is_none() {
                    return Err(invalid_config(
                        "resource-server providers require an audience",
                    ));
                }
            }
        }
        Ok(())
    }
}

/// HTTPS everywhere, except a literal loopback `http` host for local
/// development and the fixture IdP. Userinfo and fragments are refused:
/// an issuer with either could never match discovery byte-for-byte in a
/// trustworthy way.
pub(crate) fn valid_endpoint(value: &str, is_issuer: bool) -> bool {
    if value.is_empty()
        || value.len() > 1024
        || value.chars().any(|c| c.is_control() || c.is_whitespace())
        || value.contains('#')
        || (is_issuer && value.contains('?'))
    {
        return false;
    }
    let Some((scheme, authority)) = value.split_once("://") else {
        return false;
    };
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    let authority = authority.split(['/', '?']).next().unwrap_or_default();
    let host: &str = if let Some(rest) = authority.strip_prefix('[') {
        match rest.split(']').next() {
            Some(inner) if rest.contains(']') => inner,
            _ => "",
        }
    } else {
        authority.split(':').next().unwrap_or_default()
    };
    let host = if authority.starts_with('[') && host == "::1" {
        "[::1]"
    } else {
        host
    };
    match scheme {
        "https" => !host.is_empty(),
        "http" => matches!(host, "127.0.0.1" | "localhost" | "[::1]"),
        _ => false,
    }
}
