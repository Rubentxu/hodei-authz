//! Token verification and the bounded, per-provider JWKS cache.
//!
//! Segregation is structural: cache entries are keyed by provider id,
//! so one provider's keys can never satisfy (or poison) another's, and
//! an unknown `kid` triggers at most one refresh per configured
//! interval — a hostile `kid` stream cannot convert verification into
//! a fetch amplifier (AC#6).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use jsonwebtoken::jwk::{AlgorithmParameters, Jwk, JwkSet, KeyAlgorithm, PublicKeyUse};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use serde::Deserialize;
use serde_json::{Map, Value};

use crate::config::{KeySource, ProviderConfig};
use crate::error::{AuthnError, InvalidTokenReason};
use crate::ports::{Clock, JwksFetcher};

const CLOCK_LEEWAY_SECS: u64 = 60;

#[derive(Debug, Deserialize)]
struct RawClaims {
    iss: String,
    aud: Value,
    // Presence/type checked here; expiry itself is enforced by the
    // jsonwebtoken Validation before this struct is populated.
    #[allow(dead_code)]
    exp: i64,
    #[serde(default)]
    nonce: Option<String>,
    #[serde(default)]
    azp: Option<String>,
    #[serde(flatten)]
    extra: Map<String, Value>,
}

/// Claims that survived signature, issuer, audience and time checks.
/// Still not a principal: resolution through IAM (or the direct-HRN
/// rule) happens in the flow layer.
pub(crate) struct VerifiedTokenClaims {
    pub(crate) subject: String,
    pub(crate) issuer: String,
    pub(crate) nonce: Option<String>,
    /// Account claim in direct-HRN mode, when the mapping named one and
    /// the token carried it.
    pub(crate) account_claim: Option<String>,
}

struct CacheEntry {
    set: Arc<JwkSet>,
    fetched_at: i64,
    last_refresh_at: i64,
}

/// Per-provider segregated key store. `LocalJwks` and `Hs256` providers
/// never touch the cache; remote providers fetch through the port.
pub(crate) struct ProviderKeyStore {
    fetcher: Arc<dyn JwksFetcher>,
    clock: Arc<dyn Clock>,
    entries: Mutex<HashMap<String, CacheEntry>>,
}

impl ProviderKeyStore {
    pub(crate) fn new(fetcher: Arc<dyn JwksFetcher>, clock: Arc<dyn Clock>) -> Self {
        Self {
            fetcher,
            clock,
            entries: Mutex::new(HashMap::new()),
        }
    }

    async fn fetch_and_store(&self, provider: &ProviderConfig) -> Result<Arc<JwkSet>, AuthnError> {
        let set = self.fetcher.fetch(provider).await?;
        if set.keys.len() > provider.jwks_cache.max_keys {
            return Err(AuthnError::ProviderUnavailable(
                "provider JWKS exceeds the configured key bound",
            ));
        }
        let now = self.clock.now_secs();
        let set = Arc::new(set);
        self.entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(
                provider.id.as_str().to_string(),
                CacheEntry {
                    set: Arc::clone(&set),
                    fetched_at: now,
                    last_refresh_at: now,
                },
            );
        Ok(set)
    }

    async fn jwk_for(&self, provider: &ProviderConfig, kid: &str) -> Result<Jwk, AuthnError> {
        let now = self.clock.now_secs();
        let (cached, needs_refresh) = {
            let entries = self
                .entries
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            match entries.get(provider.id.as_str()) {
                Some(entry)
                    if now.saturating_sub(entry.fetched_at)
                        <= provider.jwks_cache.max_age_secs as i64 =>
                {
                    let hit = entry.set.find(kid).cloned();
                    // Fresh set without the kid: one bounded refresh,
                    // throttled by min_refresh_interval_secs.
                    let refresh = hit.is_none()
                        && now.saturating_sub(entry.last_refresh_at)
                            >= provider.jwks_cache.min_refresh_interval_secs as i64;
                    (hit, refresh)
                }
                Some(_) => (None, true),
                None => (None, true),
            }
        };
        if let Some(jwk) = cached {
            return Ok(jwk);
        }
        if !needs_refresh {
            return Err(AuthnError::InvalidToken(InvalidTokenReason::UnknownKey));
        }
        let set = self.fetch_and_store(provider).await?;
        set.find(kid)
            .cloned()
            .ok_or(AuthnError::InvalidToken(InvalidTokenReason::UnknownKey))
    }
}

fn asymmetric_algorithm(alg: KeyAlgorithm) -> Option<Algorithm> {
    match alg {
        KeyAlgorithm::RS256 => Some(Algorithm::RS256),
        KeyAlgorithm::RS384 => Some(Algorithm::RS384),
        KeyAlgorithm::RS512 => Some(Algorithm::RS512),
        KeyAlgorithm::ES256 => Some(Algorithm::ES256),
        KeyAlgorithm::ES384 => Some(Algorithm::ES384),
        KeyAlgorithm::PS256 => Some(Algorithm::PS256),
        KeyAlgorithm::PS384 => Some(Algorithm::PS384),
        KeyAlgorithm::PS512 => Some(Algorithm::PS512),
        _ => None,
    }
}

fn audience_strings(value: &Value) -> Vec<String> {
    match value {
        Value::String(one) => vec![one.clone()],
        Value::Array(many) => many
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect(),
        _ => Vec::new(),
    }
}

/// Verify `token` under exactly one provider for exactly one expected
/// audience. There is no second provider to try: every failure returns
/// to the caller, which must not fall back (AC#3).
pub(crate) async fn verify_token(
    provider: &ProviderConfig,
    token: &str,
    keys: &ProviderKeyStore,
    expected_audience: &str,
) -> Result<VerifiedTokenClaims, AuthnError> {
    let header = decode_header(token)
        .map_err(|_| AuthnError::InvalidToken(InvalidTokenReason::Malformed))?;
    let (key, algorithm) = match &provider.key_source {
        KeySource::Hs256 { secret } => {
            if header.alg != Algorithm::HS256 {
                return Err(AuthnError::InvalidToken(
                    InvalidTokenReason::UnsupportedAlgorithm,
                ));
            }
            (DecodingKey::from_secret(secret.expose()), Algorithm::HS256)
        }
        KeySource::LocalJwks { jwks } => {
            let jwk = jwks_key(provider, jwks, &header)?;
            decoding_key(&jwk, &header)?
        }
        KeySource::RemoteJwks { .. } => {
            let kid = header.kid.as_deref().filter(|kid| !kid.is_empty()).ok_or(
                AuthnError::InvalidToken(InvalidTokenReason::UnsupportedAlgorithm),
            )?;
            let jwk = keys.jwk_for(provider, kid).await?;
            decoding_key(&jwk, &header)?
        }
    };

    let mut validation = Validation::new(algorithm);
    validation.set_issuer(&[provider.issuer.as_str()]);
    validation.set_audience(&[expected_audience]);
    validation.required_spec_claims = ["exp", "iss", "aud"]
        .into_iter()
        .map(str::to_string)
        .collect();
    validation.validate_nbf = true;
    validation.leeway = CLOCK_LEEWAY_SECS;

    let claims = decode::<RawClaims>(token, &key, &validation)
        .map(|data| data.claims)
        .map_err(|error| match error.kind() {
            jsonwebtoken::errors::ErrorKind::ExpiredSignature => {
                AuthnError::InvalidToken(InvalidTokenReason::Expired)
            }
            jsonwebtoken::errors::ErrorKind::InvalidAudience => {
                AuthnError::InvalidToken(InvalidTokenReason::WrongAudience)
            }
            jsonwebtoken::errors::ErrorKind::InvalidIssuer => {
                AuthnError::InvalidToken(InvalidTokenReason::WrongIssuer)
            }
            jsonwebtoken::errors::ErrorKind::ImmatureSignature => {
                AuthnError::InvalidToken(InvalidTokenReason::Immature)
            }
            jsonwebtoken::errors::ErrorKind::MissingRequiredClaim(_) => {
                AuthnError::InvalidToken(InvalidTokenReason::MissingClaim)
            }
            jsonwebtoken::errors::ErrorKind::InvalidSignature => {
                AuthnError::InvalidToken(InvalidTokenReason::BadSignature)
            }
            jsonwebtoken::errors::ErrorKind::InvalidToken
            | jsonwebtoken::errors::ErrorKind::Json(_)
            | jsonwebtoken::errors::ErrorKind::Utf8(_) => {
                AuthnError::InvalidToken(InvalidTokenReason::Malformed)
            }
            _ => AuthnError::InvalidToken(InvalidTokenReason::BadSignature),
        })?;

    if claims.iss != provider.issuer {
        return Err(AuthnError::InvalidToken(InvalidTokenReason::WrongIssuer));
    }
    if audience_strings(&claims.aud).is_empty() {
        return Err(AuthnError::InvalidToken(InvalidTokenReason::MissingClaim));
    }
    if let (Some(azp), Some(client_id)) = (&claims.azp, &provider.client_id)
        && azp != client_id
    {
        return Err(AuthnError::InvalidToken(InvalidTokenReason::WrongAudience));
    }
    let subject = claims
        .extra
        .get(&provider.claim_mapping.subject_claim)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or(AuthnError::InvalidToken(InvalidTokenReason::MissingSubject))?
        .to_string();
    let account_claim = claims
        .extra
        .get(&provider.claim_mapping.account_claim)
        .and_then(Value::as_str)
        .map(str::to_string);
    Ok(VerifiedTokenClaims {
        subject,
        issuer: claims.iss,
        nonce: claims.nonce,
        account_claim,
    })
}

fn jwks_key(
    provider: &ProviderConfig,
    jwks: &JwkSet,
    header: &jsonwebtoken::Header,
) -> Result<Jwk, AuthnError> {
    let _ = provider;
    let kid =
        header
            .kid
            .as_deref()
            .filter(|kid| !kid.is_empty())
            .ok_or(AuthnError::InvalidToken(
                InvalidTokenReason::UnsupportedAlgorithm,
            ))?;
    jwks.find(kid)
        .cloned()
        .ok_or(AuthnError::InvalidToken(InvalidTokenReason::UnknownKey))
}

fn decoding_key(
    jwk: &Jwk,
    header: &jsonwebtoken::Header,
) -> Result<(DecodingKey, Algorithm), AuthnError> {
    let asymmetric = matches!(
        header.alg,
        Algorithm::RS256
            | Algorithm::RS384
            | Algorithm::RS512
            | Algorithm::ES256
            | Algorithm::ES384
            | Algorithm::PS256
            | Algorithm::PS384
            | Algorithm::PS512
    );
    if !asymmetric {
        return Err(AuthnError::InvalidToken(
            InvalidTokenReason::UnsupportedAlgorithm,
        ));
    }
    match &jwk.algorithm {
        AlgorithmParameters::RSA(_) | AlgorithmParameters::EllipticCurve(_) => {}
        AlgorithmParameters::OctetKey(_) | AlgorithmParameters::OctetKeyPair(_) => {
            return Err(AuthnError::InvalidToken(
                InvalidTokenReason::UnsupportedAlgorithm,
            ));
        }
    }
    if let Some(key_use) = &jwk.common.public_key_use
        && *key_use != PublicKeyUse::Signature
    {
        return Err(AuthnError::InvalidToken(
            InvalidTokenReason::UnsupportedAlgorithm,
        ));
    }
    if let Some(declared) = jwk.common.key_algorithm
        && asymmetric_algorithm(declared) != Some(header.alg)
    {
        return Err(AuthnError::InvalidToken(
            InvalidTokenReason::UnsupportedAlgorithm,
        ));
    }
    let key = DecodingKey::from_jwk(jwk)
        .map_err(|_| AuthnError::InvalidToken(InvalidTokenReason::UnsupportedAlgorithm))?;
    Ok((key, header.alg))
}
