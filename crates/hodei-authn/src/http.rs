//! Reqwest adapters for the ports (feature `http`).
//!
//! These are the only outbound HTTP calls the login flow makes:
//! discovery and JWKS at composition/verification time, and the token
//! exchange in the callback. Response bodies are never copied into
//! errors — a provider error body may echo the code or verifier — and
//! every request carries the client deadline (AC#4, CTR-19).

use std::time::Duration;

use async_trait::async_trait;
use jsonwebtoken::jwk::JwkSet;
use serde::Deserialize;

use crate::config::{KeySource, ProviderConfig};
use crate::error::AuthnError;
use crate::ports::{JwksFetcher, TokenEndpoint, TokenExchangeRequest, TokenResponse};
use crate::secret::SecretText;

const MAX_BODY_BYTES: usize = 256 * 1024;

/// Default deadline for one provider call.
pub const DEFAULT_HTTP_TIMEOUT_SECS: u64 = 5;

/// Build the bounded client the adapters expect.
pub fn http_client(timeout_secs: u64) -> Result<reqwest::Client, AuthnError> {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(timeout_secs.max(1)))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|_| AuthnError::ProviderUnavailable("could not build HTTP client"))
}

/// Endpoints resolved from an issuer's discovery document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredEndpoints {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
    /// RP-initiated logout endpoint (`end_session_endpoint`), when the
    /// provider advertises one. Absence means federated logout is
    /// unavailable at this provider and must be reported as such,
    /// never disguised as a local logout.
    pub end_session_endpoint: Option<String>,
}

#[derive(Debug, Deserialize)]
struct DiscoveryDocument {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
    #[serde(default)]
    end_session_endpoint: Option<String>,
}

/// Fetch `{issuer}/.well-known/openid-configuration` and require the
/// document's issuer to equal the configured issuer byte-for-byte.
/// Composition roots run this at startup (AC#2): a mismatch is a boot
/// failure, not a runtime surprise.
pub async fn fetch_discovery(
    client: &reqwest::Client,
    issuer: &str,
) -> Result<DiscoveredEndpoints, AuthnError> {
    let url = format!(
        "{}/.well-known/openid-configuration",
        issuer.trim_end_matches('/')
    );
    let response = client
        .get(&url)
        .send()
        .await
        .map_err(|_| AuthnError::ProviderUnavailable("discovery request failed"))?;
    if !response.status().is_success() {
        return Err(AuthnError::ProviderUnavailable(
            "discovery returned an error status",
        ));
    }
    let text = response
        .text()
        .await
        .map_err(|_| AuthnError::ProviderUnavailable("discovery body unreadable"))?;
    if text.len() > MAX_BODY_BYTES {
        return Err(AuthnError::ProviderUnavailable(
            "discovery document too large",
        ));
    }
    let document: DiscoveryDocument = serde_json::from_str(&text)
        .map_err(|_| AuthnError::ProviderUnavailable("discovery document malformed"))?;
    if document.issuer != issuer {
        return Err(AuthnError::ProviderUnavailable(
            "discovery issuer does not match the configured issuer",
        ));
    }
    // A malformed logout endpoint fails discovery outright: silently
    // dropping it would turn a declared federated logout into a local
    // one without anyone noticing (HSP-571).
    if let Some(endpoint) = &document.end_session_endpoint
        && !crate::config::valid_endpoint(endpoint, false)
    {
        return Err(AuthnError::ProviderUnavailable(
            "discovery end_session_endpoint malformed",
        ));
    }
    Ok(DiscoveredEndpoints {
        issuer: document.issuer,
        authorization_endpoint: document.authorization_endpoint,
        token_endpoint: document.token_endpoint,
        jwks_uri: document.jwks_uri,
        end_session_endpoint: document.end_session_endpoint,
    })
}

/// Reqwest-backed token endpoint.
pub struct ReqwestTokenEndpoint {
    client: reqwest::Client,
}

impl ReqwestTokenEndpoint {
    pub fn new(client: reqwest::Client) -> Self {
        Self { client }
    }
}

#[derive(Debug, Deserialize)]
struct TokenEndpointBody {
    #[serde(default)]
    id_token: Option<String>,
    #[serde(default)]
    access_token: Option<String>,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    expires_in: Option<u64>,
}

/// Parse a token-endpoint success body. A fresh `id_token` is required
/// on both grants this crate performs: without identity proof there is
/// nothing to verify or resolve, and accepting the response would
/// extend a login on an access token alone. Bodies are never copied
/// into errors (they may echo request material).
fn parse_token_response(text: &str) -> Result<TokenResponse, AuthnError> {
    let body: TokenEndpointBody =
        serde_json::from_str(text).map_err(|_| AuthnError::CodeExchangeFailed)?;
    let id_token = SecretText::new(body.id_token.ok_or(AuthnError::CodeExchangeFailed)?)
        .map_err(|_| AuthnError::CodeExchangeFailed)?;
    let access_token = match body.access_token {
        Some(token) => Some(SecretText::new(token).map_err(|_| AuthnError::CodeExchangeFailed)?),
        None => None,
    };
    let refresh_token = match body.refresh_token {
        Some(token) => Some(SecretText::new(token).map_err(|_| AuthnError::CodeExchangeFailed)?),
        None => None,
    };
    Ok(TokenResponse {
        id_token,
        access_token,
        refresh_token,
        expires_in: body.expires_in,
    })
}

#[async_trait]
impl TokenEndpoint for ReqwestTokenEndpoint {
    async fn exchange(
        &self,
        provider: &ProviderConfig,
        request: &TokenExchangeRequest,
    ) -> Result<TokenResponse, AuthnError> {
        let token_endpoint =
            provider
                .token_endpoint
                .as_deref()
                .ok_or(AuthnError::MissingCapability(
                    "login provider without token endpoint",
                ))?;
        let client_id = provider
            .client_id
            .as_deref()
            .ok_or(AuthnError::MissingCapability(
                "login provider without client_id",
            ))?;
        // A confidential client's secret travels once, in the
        // Authorization header — never also in the form body.
        let form = vec![
            ("grant_type", "authorization_code".to_string()),
            ("code", request.code.expose().to_string()),
            ("redirect_uri", request.redirect_uri.clone()),
            ("client_id", client_id.to_string()),
            ("code_verifier", request.code_verifier.expose().to_string()),
        ];
        let mut outgoing = self.client.post(token_endpoint).form(&form);
        if let Some(secret) = &request.client_secret {
            outgoing = outgoing.basic_auth(client_id, Some(secret.expose()));
        }
        let response = outgoing
            .send()
            .await
            .map_err(|_| AuthnError::CodeExchangeFailed)?;
        if !response.status().is_success() {
            return Err(AuthnError::CodeExchangeFailed);
        }
        let text = response
            .text()
            .await
            .map_err(|_| AuthnError::CodeExchangeFailed)?;
        if text.len() > MAX_BODY_BYTES {
            return Err(AuthnError::CodeExchangeFailed);
        }
        parse_token_response(&text)
    }

    async fn refresh(
        &self,
        provider: &ProviderConfig,
        refresh_token: &SecretText,
    ) -> Result<TokenResponse, AuthnError> {
        let token_endpoint =
            provider
                .token_endpoint
                .as_deref()
                .ok_or(AuthnError::MissingCapability(
                    "login provider without token endpoint",
                ))?;
        let client_id = provider
            .client_id
            .as_deref()
            .ok_or(AuthnError::MissingCapability(
                "login provider without client_id",
            ))?;
        // Same confidential-client rule as the code exchange: the
        // secret travels once, in the Authorization header.
        let form = vec![
            ("grant_type", "refresh_token".to_string()),
            ("refresh_token", refresh_token.expose().to_string()),
            ("client_id", client_id.to_string()),
        ];
        let mut outgoing = self.client.post(token_endpoint).form(&form);
        if let Some(secret) = &provider.client_secret {
            outgoing = outgoing.basic_auth(client_id, Some(secret.expose()));
        }
        let response = outgoing
            .send()
            .await
            .map_err(|_| AuthnError::CodeExchangeFailed)?;
        if !response.status().is_success() {
            return Err(AuthnError::CodeExchangeFailed);
        }
        let text = response
            .text()
            .await
            .map_err(|_| AuthnError::CodeExchangeFailed)?;
        if text.len() > MAX_BODY_BYTES {
            return Err(AuthnError::CodeExchangeFailed);
        }
        parse_token_response(&text)
    }
}

/// Reqwest-backed JWKS fetcher for remote providers.
pub struct ReqwestJwksFetcher {
    client: reqwest::Client,
}

impl ReqwestJwksFetcher {
    pub fn new(client: reqwest::Client) -> Self {
        Self { client }
    }
}

#[async_trait]
impl JwksFetcher for ReqwestJwksFetcher {
    async fn fetch(&self, provider: &ProviderConfig) -> Result<JwkSet, AuthnError> {
        let jwks_uri = match &provider.key_source {
            KeySource::RemoteJwks { jwks_uri } => jwks_uri.as_str(),
            _ => {
                return Err(AuthnError::MissingCapability(
                    "provider does not use a remote JWKS",
                ));
            }
        };
        let response = self
            .client
            .get(jwks_uri)
            .send()
            .await
            .map_err(|_| AuthnError::ProviderUnavailable("JWKS request failed"))?;
        if !response.status().is_success() {
            return Err(AuthnError::ProviderUnavailable(
                "JWKS endpoint returned an error status",
            ));
        }
        let text = response
            .text()
            .await
            .map_err(|_| AuthnError::ProviderUnavailable("JWKS body unreadable"))?;
        if text.len() > MAX_BODY_BYTES {
            return Err(AuthnError::ProviderUnavailable("JWKS document too large"));
        }
        serde_json::from_str(&text)
            .map_err(|_| AuthnError::ProviderUnavailable("JWKS document malformed"))
    }
}
