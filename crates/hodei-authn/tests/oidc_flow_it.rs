//! HSP-570 reference-IdP fixture and provider-contract tests (web-oidc).
//!
//! The fixture is a loopback-only HTTP IdP speaking discovery,
//! authorization (Code+PKCE S256), token and JWKS endpoints. It uses
//! two RSA keys so rotation is observable, and per-test knobs to forge
//! wrong issuer/audience/nonce/expiry tokens. It never leaves the
//! test process and its private keys are test-only fixtures.
//!
//! Requires the `http` feature (the reqwest adapters under test);
//! the axum browser test additionally requires `axum`.

#![cfg(feature = "http")]

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hodei_authn::config::{KeySource, ProviderConfig, ProviderId, ResolutionMode, TokenPurpose};
use hodei_authn::error::{AuthnError, InvalidTokenReason};
use hodei_authn::flow::{CallbackParams, OidcLoginFlow, ProviderRegistry};
use hodei_authn::http::{ReqwestJwksFetcher, ReqwestTokenEndpoint, fetch_discovery, http_client};
use hodei_authn::ports::{
    Clock, IdentityLinkResolver, JwksFetcher, LinkedIdentity, TokenEndpoint, TokenExchangeRequest,
    TokenResponse,
};
use hodei_authn::secret::{SecretBytes, SecretText};
use hodei_authn::store::{InMemoryLoginTransactionStore, LoginTransactionStore};
use hodei_authz::{
    AccountId, Credentials, ExternalIdentity, GroupId, PrincipalAuthenticator, PrincipalId,
};
use jsonwebtoken::jwk::JwkSet;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const KEY1_PEM: &str = include_str!("fixtures/idp-key-1-private.pem");
const KEY2_PEM: &str = include_str!("fixtures/idp-key-2-private.pem");
const KEY1_JWK: &str = include_str!("fixtures/idp-key-1.jwk.json");
const KEY2_JWK: &str = include_str!("fixtures/idp-key-2.jwk.json");
const FAR_FUTURE_EXP: i64 = 4_102_444_800; // 2100-01-01
const HS256_SECRET: &str = "hs256-fixture-secret-at-least-32-bytes";
const HS_ISSUER: &str = "https://127.0.0.1:9443";
const RESOURCE_AUDIENCE: &str = "hodei-api";

#[derive(Clone)]
struct FixtureUser {
    sub: String,
    email: String,
}

struct PendingCode {
    challenge: String,
    nonce: String,
    client_id: String,
    redirect_uri: String,
    user: FixtureUser,
}

#[derive(Clone)]
struct FixtureKey {
    kid: String,
    pem: &'static str,
    jwk: Value,
}

#[derive(Default)]
struct FixtureState {
    keys: Vec<FixtureKey>,
    active_kid: String,
    serve_kids: Vec<String>,
    codes: HashMap<String, PendingCode>,
    current_user: Option<FixtureUser>,
    audience_override: Option<String>,
    issuer_override: Option<String>,
    nonce_override: Option<String>,
    exp_override: Option<i64>,
    signing_kid_override: Option<String>,
    header_kid_override: Option<String>,
    error_echoes_verifier: bool,
    code_counter: u64,
    authorize_queries: Vec<String>,
    refresh_tokens: HashMap<String, FixtureUser>,
    refresh_counter: u64,
    refresh_calls: usize,
    omit_id_token_on_refresh: bool,
}

struct FixtureIdp {
    base: String,
    state: Arc<Mutex<FixtureState>>,
}

fn fixture_keys() -> Vec<FixtureKey> {
    vec![
        FixtureKey {
            kid: "fixture-key-1".into(),
            pem: KEY1_PEM,
            jwk: serde_json::from_str::<Value>(KEY1_JWK)
                .unwrap()
                .pointer("/keys/0")
                .unwrap()
                .clone(),
        },
        FixtureKey {
            kid: "fixture-key-2".into(),
            pem: KEY2_PEM,
            jwk: serde_json::from_str::<Value>(KEY2_JWK)
                .unwrap()
                .pointer("/keys/0")
                .unwrap()
                .clone(),
        },
    ]
}

async fn spawn_fixture_idp() -> FixtureIdp {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fixture IdP");
    let base = format!("http://{}", listener.local_addr().unwrap());
    let state = Arc::new(Mutex::new(FixtureState {
        keys: fixture_keys(),
        active_kid: "fixture-key-1".into(),
        serve_kids: vec!["fixture-key-1".into()],
        ..Default::default()
    }));
    let served = Arc::clone(&state);
    let served_base = base.clone();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                continue;
            };
            let conn_state = Arc::clone(&served);
            let conn_base = served_base.clone();
            tokio::spawn(async move {
                let _ = handle_conn(stream, conn_state, conn_base).await;
            });
        }
    });
    FixtureIdp { base, state }
}

fn pct_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
            if let Ok(byte) = u8::from_str_radix(hex, 16) {
                out.push(byte);
                i += 3;
                continue;
            }
        }
        out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_params(raw: &str) -> HashMap<String, String> {
    raw.split('&')
        .filter(|pair| !pair.is_empty())
        .filter_map(|pair| pair.split_once('='))
        .map(|(k, v)| (pct_decode(k), pct_decode(v)))
        .collect()
}

async fn read_request(stream: &mut TcpStream) -> Option<(String, String, String)> {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        let read = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut chunk))
            .await
            .ok()?
            .ok()?;
        if read == 0 {
            return None;
        }
        buffer.extend_from_slice(&chunk[..read]);
        if let Some(pos) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buffer.len() > 64 * 1024 {
            return None;
        }
    };
    let head = String::from_utf8_lossy(&buffer[..header_end]).into_owned();
    let mut lines = head.lines();
    let first = lines.next()?;
    let mut parts = first.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    let content_length: usize = head
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.trim().eq_ignore_ascii_case("content-length"))
        .and_then(|(_, value)| value.trim().parse().ok())
        .unwrap_or(0);
    let mut body = buffer[header_end..].to_vec();
    while body.len() < content_length {
        let read = stream.read(&mut chunk).await.ok()?;
        if read == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..read]);
    }
    Some((method, target, String::from_utf8_lossy(&body).into_owned()))
}

async fn write_response(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    body: &str,
    location: Option<&str>,
) -> std::io::Result<()> {
    let mut response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    if let Some(location) = location {
        response.push_str(&format!("Location: {location}\r\n"));
    }
    response.push_str("\r\n");
    stream.write_all(response.as_bytes()).await?;
    stream.write_all(body.as_bytes()).await?;
    stream.flush().await
}

fn sign_id_token(state: &FixtureState, base: &str, pending: &PendingCode) -> String {
    let signing_kid = state
        .signing_kid_override
        .clone()
        .unwrap_or_else(|| state.active_kid.clone());
    let key = state
        .keys
        .iter()
        .find(|k| k.kid == signing_kid)
        .expect("fixture signing key exists");
    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256);
    header.kid = Some(
        state
            .header_kid_override
            .clone()
            .unwrap_or_else(|| signing_kid.clone()),
    );
    let claims = json!({
        "iss": state.issuer_override.as_deref().unwrap_or(base),
        "aud": state.audience_override.as_deref().unwrap_or(&pending.client_id),
        "sub": pending.user.sub,
        "email": pending.user.email,
        "name": "Fixture User",
        "nonce": state.nonce_override.as_deref().unwrap_or(&pending.nonce),
        "iat": 1_700_000_000,
        "exp": state.exp_override.unwrap_or(FAR_FUTURE_EXP),
    });
    jsonwebtoken::encode(
        &header,
        &claims,
        &jsonwebtoken::EncodingKey::from_rsa_pem(key.pem.as_bytes()).expect("fixture PEM"),
    )
    .expect("sign fixture token")
}

fn sign_refresh_token(
    state: &FixtureState,
    base: &str,
    user: &FixtureUser,
    client_id: &str,
) -> String {
    let key = state
        .keys
        .iter()
        .find(|k| k.kid == state.active_kid)
        .expect("fixture signing key exists");
    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256);
    header.kid = Some(state.active_kid.clone());
    let claims = json!({
        "iss": base,
        "aud": client_id,
        "sub": user.sub,
        "email": user.email,
        "name": "Fixture User",
        "iat": 1_700_000_000,
        "exp": FAR_FUTURE_EXP,
    });
    jsonwebtoken::encode(
        &header,
        &claims,
        &jsonwebtoken::EncodingKey::from_rsa_pem(key.pem.as_bytes()).expect("fixture PEM"),
    )
    .expect("sign fixture refresh token")
}

async fn handle_conn(
    mut stream: TcpStream,
    state: Arc<Mutex<FixtureState>>,
    base: String,
) -> std::io::Result<()> {
    let Some((method, target, body)) = read_request(&mut stream).await else {
        return Ok(());
    };
    let (path, query) = target.split_once('?').unwrap_or((target.as_str(), ""));
    match (method.as_str(), path) {
        ("GET", "/.well-known/openid-configuration") => {
            let doc = json!({
                "issuer": base,
                "authorization_endpoint": format!("{base}/authorize"),
                "token_endpoint": format!("{base}/token"),
                "jwks_uri": format!("{base}/jwks"),
                "end_session_endpoint": format!("{base}/endsession"),
                "response_types_supported": ["code"],
                "code_challenge_methods_supported": ["S256"],
            });
            write_response(&mut stream, 200, "application/json", &doc.to_string(), None).await
        }
        ("GET", "/jwks") => {
            let body = {
                let guard = state.lock().unwrap();
                let keys: Vec<Value> = guard
                    .keys
                    .iter()
                    .filter(|k| guard.serve_kids.contains(&k.kid))
                    .map(|k| k.jwk.clone())
                    .collect();
                json!({ "keys": keys }).to_string()
            };
            write_response(&mut stream, 200, "application/json", &body, None).await
        }
        ("GET", "/authorize") => {
            let params = parse_params(query);
            let location = {
                let mut guard = state.lock().unwrap();
                guard.authorize_queries.push(query.to_string());
                let user = guard.current_user.clone().unwrap_or(FixtureUser {
                    sub: "user-42".into(),
                    email: "alice@acme.test".into(),
                });
                let required = [
                    "response_type",
                    "client_id",
                    "redirect_uri",
                    "state",
                    "nonce",
                    "code_challenge",
                ];
                if params.get("response_type").map(String::as_str) != Some("code")
                    || params.get("code_challenge_method").map(String::as_str) != Some("S256")
                    || required.iter().any(|k| !params.contains_key(*k))
                {
                    None
                } else {
                    guard.code_counter += 1;
                    let code = format!("fixture-code-CANARY-{}", guard.code_counter);
                    guard.codes.insert(
                        code.clone(),
                        PendingCode {
                            challenge: params["code_challenge"].clone(),
                            nonce: params["nonce"].clone(),
                            client_id: params["client_id"].clone(),
                            redirect_uri: params["redirect_uri"].clone(),
                            user,
                        },
                    );
                    Some(format!(
                        "{}?code={}&state={}",
                        params["redirect_uri"], code, params["state"]
                    ))
                }
            };
            match location {
                Some(location) => {
                    write_response(&mut stream, 302, "text/plain", "", Some(&location)).await
                }
                None => {
                    write_response(
                        &mut stream,
                        400,
                        "text/plain",
                        "bad authorize request",
                        None,
                    )
                    .await
                }
            }
        }
        ("GET", "/endsession") => {
            write_response(&mut stream, 200, "text/plain", "ended", None).await
        }
        ("POST", "/token") => {
            let params = parse_params(&body);
            let (status, message) = {
                let mut guard = state.lock().unwrap();
                if params.get("grant_type").map(String::as_str) == Some("refresh_token") {
                    guard.refresh_calls += 1;
                    let presented = params.get("refresh_token").cloned().unwrap_or_default();
                    match guard.refresh_tokens.remove(&presented) {
                        None => (400, json!({ "error": "invalid_grant" }).to_string()),
                        Some(user) => {
                            guard.refresh_counter += 1;
                            let rotated =
                                format!("fixture-refresh-CANARY-{}", guard.refresh_counter);
                            guard.refresh_tokens.insert(rotated.clone(), user.clone());
                            let client_id = params
                                .get("client_id")
                                .cloned()
                                .unwrap_or_else(|| "hodei-web".to_string());
                            let mut payload = json!({
                                "access_token": "fixture-access-CANARY",
                                "token_type": "Bearer",
                                "expires_in": 3600,
                                "refresh_token": rotated,
                            });
                            if !guard.omit_id_token_on_refresh {
                                payload["id_token"] =
                                    json!(sign_refresh_token(&guard, &base, &user, &client_id));
                            }
                            (200, payload.to_string())
                        }
                    }
                } else {
                    let code = params.get("code").cloned().unwrap_or_default();
                    let verifier = params.get("code_verifier").cloned().unwrap_or_default();
                    let reject = |guard: &FixtureState| {
                        if guard.error_echoes_verifier {
                            json!({ "error": "invalid_grant", "error_description": verifier })
                                .to_string()
                        } else {
                            json!({ "error": "invalid_grant" }).to_string()
                        }
                    };
                    match guard.codes.remove(&code) {
                        None => (400, reject(&guard)),
                        Some(pending) => {
                            let challenge =
                                URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
                            let valid = challenge == pending.challenge
                                && params.get("grant_type").map(String::as_str)
                                    == Some("authorization_code")
                                && params.get("redirect_uri").map(String::as_str)
                                    == Some(pending.redirect_uri.as_str())
                                && params.get("client_id").map(String::as_str)
                                    == Some(pending.client_id.as_str());
                            if !valid {
                                (400, reject(&guard))
                            } else {
                                let id_token = sign_id_token(&guard, &base, &pending);
                                guard.refresh_counter += 1;
                                let refresh_token =
                                    format!("fixture-refresh-CANARY-{}", guard.refresh_counter);
                                guard
                                    .refresh_tokens
                                    .insert(refresh_token.clone(), pending.user.clone());
                                let payload = json!({
                                    "access_token": "fixture-access-CANARY",
                                    "id_token": id_token,
                                    "refresh_token": refresh_token,
                                    "token_type": "Bearer",
                                    "expires_in": 3600,
                                });
                                (200, payload.to_string())
                            }
                        }
                    }
                }
            };
            write_response(&mut stream, status, "application/json", &message, None).await
        }
        _ => write_response(&mut stream, 404, "text/plain", "not found", None).await,
    }
}

#[derive(Default)]
struct TestClock {
    now: Mutex<i64>,
}

impl TestClock {
    fn new(now: i64) -> Arc<Self> {
        Arc::new(Self {
            now: Mutex::new(now),
        })
    }

    fn advance(&self, secs: i64) {
        *self.now.lock().unwrap() += secs;
    }
}

impl Clock for TestClock {
    fn now_secs(&self) -> i64 {
        *self.now.lock().unwrap()
    }
}

#[derive(Default)]
struct SpyResolver {
    links: Mutex<HashMap<(String, String), LinkedIdentity>>,
    calls: Mutex<Vec<(String, String)>>,
}

#[async_trait]
impl IdentityLinkResolver for SpyResolver {
    async fn resolve(
        &self,
        external: &ExternalIdentity,
    ) -> Result<Option<LinkedIdentity>, AuthnError> {
        let key = (
            external.issuer().to_string(),
            external.subject().as_str().to_string(),
        );
        self.calls.lock().unwrap().push(key.clone());
        Ok(self.links.lock().unwrap().get(&key).cloned())
    }
}

struct CountingFetcher {
    inner: ReqwestJwksFetcher,
    calls: Arc<Mutex<Vec<String>>>,
}

#[async_trait]
impl JwksFetcher for CountingFetcher {
    async fn fetch(&self, provider: &ProviderConfig) -> Result<JwkSet, AuthnError> {
        self.calls
            .lock()
            .unwrap()
            .push(provider.id.as_str().to_string());
        self.inner.fetch(provider).await
    }
}

struct CountingTokenEndpoint {
    inner: ReqwestTokenEndpoint,
    calls: Arc<Mutex<usize>>,
}

#[async_trait]
impl TokenEndpoint for CountingTokenEndpoint {
    async fn exchange(
        &self,
        provider: &ProviderConfig,
        request: &TokenExchangeRequest,
    ) -> Result<TokenResponse, AuthnError> {
        *self.calls.lock().unwrap() += 1;
        self.inner.exchange(provider, request).await
    }

    async fn refresh(
        &self,
        provider: &ProviderConfig,
        refresh_token: &hodei_authn::SecretText,
    ) -> Result<TokenResponse, AuthnError> {
        *self.calls.lock().unwrap() += 1;
        self.inner.refresh(provider, refresh_token).await
    }
}

fn linked_alice() -> LinkedIdentity {
    LinkedIdentity {
        subject: PrincipalId::new("hrn:hodei:iam::acme:User/alice").unwrap(),
        account: AccountId::new("acme").unwrap(),
        groups: [GroupId::new("acme-users").unwrap()].into_iter().collect(),
        attributes: Default::default(),
    }
}

struct Harness {
    idp: FixtureIdp,
    clock: Arc<TestClock>,
    resolver: Arc<SpyResolver>,
    fetch_calls: Arc<Mutex<Vec<String>>>,
    token_calls: Arc<Mutex<usize>>,
    registry: Arc<ProviderRegistry>,
    flow: Arc<OidcLoginFlow>,
    store: Arc<InMemoryLoginTransactionStore>,
    login_id: ProviderId,
    resource_id: ProviderId,
    hs256_id: ProviderId,
}

async fn harness() -> Harness {
    harness_with_redirect("http://127.0.0.1:9/auth/callback").await
}

async fn harness_with_redirect(redirect_uri: &str) -> Harness {
    let idp = spawn_fixture_idp().await;
    let client = http_client(5).expect("http client");
    let discovered = fetch_discovery(&client, &idp.base)
        .await
        .expect("fixture discovery");
    let clock = TestClock::new(1_700_000_000);
    let mut links = HashMap::new();
    links.insert((idp.base.clone(), "user-42".to_string()), linked_alice());
    let resolver = Arc::new(SpyResolver {
        links: Mutex::new(links),
        calls: Mutex::new(Vec::new()),
    });
    let fetch_calls = Arc::new(Mutex::new(Vec::new()));
    let fetcher: Arc<dyn JwksFetcher> = Arc::new(CountingFetcher {
        inner: ReqwestJwksFetcher::new(client.clone()),
        calls: Arc::clone(&fetch_calls),
    });
    let login_id = ProviderId::new("login-main").unwrap();
    let resource_id = ProviderId::new("resource-remote").unwrap();
    let hs256_id = ProviderId::new("resource-hs256").unwrap();
    let login = ProviderConfig::human_login_remote_jwks(
        login_id.clone(),
        idp.base.clone(),
        "hodei-web",
        redirect_uri,
        discovered.authorization_endpoint,
        discovered.token_endpoint,
        discovered.jwks_uri.clone(),
    );
    let mut resource = login.clone();
    resource.id = resource_id.clone();
    resource.purpose = TokenPurpose::ResourceServer;
    resource.audience = Some(RESOURCE_AUDIENCE.into());
    resource.redirect_uri = None;
    resource.authorization_endpoint = None;
    resource.token_endpoint = None;
    resource.scopes = Vec::new();
    let mut hs256 = resource.clone();
    hs256.id = hs256_id.clone();
    hs256.issuer = HS_ISSUER.into();
    hs256.key_source = KeySource::Hs256 {
        secret: SecretBytes::hs256(HS256_SECRET.as_bytes()).expect("hs256 secret"),
    };
    hs256.rotation = hodei_authn::RotationPolicy::RestartRequired;
    hs256.resolution = ResolutionMode::DirectHrnClaims;
    let registry = Arc::new(
        ProviderRegistry::new(
            vec![login, resource, hs256],
            resolver.clone(),
            fetcher,
            clock.clone(),
        )
        .expect("registry"),
    );
    let token_calls = Arc::new(Mutex::new(0usize));
    let endpoint: Arc<dyn TokenEndpoint> = Arc::new(CountingTokenEndpoint {
        inner: ReqwestTokenEndpoint::new(client),
        calls: Arc::clone(&token_calls),
    });
    let flow = Arc::new(OidcLoginFlow::new(
        registry.clone(),
        endpoint,
        clock.clone(),
    ));
    let store = Arc::new(InMemoryLoginTransactionStore::new(clock.clone()));
    Harness {
        idp,
        clock,
        resolver,
        fetch_calls,
        token_calls,
        registry,
        flow,
        store,
        login_id,
        resource_id,
        hs256_id,
    }
}

async fn drive_authorize(url: &str) -> (String, String) {
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let response = client.get(url).send().await.expect("authorize GET");
    assert_eq!(response.status().as_u16(), 302, "fixture must redirect");
    let location = response
        .headers()
        .get(reqwest::header::LOCATION)
        .expect("Location")
        .to_str()
        .unwrap()
        .to_string();
    let query = location.split_once('?').map(|(_, q)| q).unwrap_or_default();
    let params = parse_params(query);
    (
        params.get("code").cloned().expect("code in Location"),
        params.get("state").cloned().expect("state in Location"),
    )
}

async fn begin_drive_complete(h: &Harness) -> Result<hodei_authn::LoginTokens, AuthnError> {
    let (url, txn) = h.flow.begin(&h.login_id).expect("begin");
    h.store.save(txn.clone()).await.expect("save txn");
    let (code, state) = drive_authorize(&url).await;
    let taken = h
        .store
        .take(&txn.state_hash())
        .await
        .expect("take")
        .expect("stored txn");
    let params = CallbackParams::new(code, state)?;
    let (_principal, tokens) = h.flow.complete_login_verified(&params, &taken).await?;
    Ok(tokens)
}

fn sign_rs256_bearer(base: &str, audience: &str, sub: &str, kid: &str) -> String {
    let pem = if kid == "fixture-key-2" {
        KEY2_PEM
    } else {
        KEY1_PEM
    };
    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256);
    header.kid = Some(kid.to_string());
    let claims = json!({
        "iss": base, "aud": audience, "sub": sub, "exp": FAR_FUTURE_EXP, "iat": 1_700_000_000,
    });
    jsonwebtoken::encode(
        &header,
        &claims,
        &jsonwebtoken::EncodingKey::from_rsa_pem(pem.as_bytes()).unwrap(),
    )
    .unwrap()
}

fn sign_hs256_bearer(claims: Value) -> String {
    jsonwebtoken::encode(
        &jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256),
        &claims,
        &jsonwebtoken::EncodingKey::from_secret(HS256_SECRET.as_bytes()),
    )
    .unwrap()
}

#[tokio::test]
async fn code_pkce_callback_links_verified_issuer_subject() {
    let h = harness().await;
    let (url, txn) = h.flow.begin(&h.login_id).expect("begin");
    h.store.save(txn.clone()).await.expect("save");
    let (code, state) = drive_authorize(&url).await;

    // The authorize request carried S256 PKCE, state and nonce.
    let seen = h.idp.state.lock().unwrap().authorize_queries.clone();
    let query = seen.last().expect("authorize seen");
    for needle in [
        "response_type=code",
        "code_challenge_method=S256",
        "code_challenge=",
        "nonce=",
        "client_id=hodei-web",
    ] {
        assert!(
            query.contains(needle),
            "authorize query missing {needle}: {query}"
        );
    }

    let taken = h.store.take(&txn.state_hash()).await.unwrap().expect("txn");
    let params = CallbackParams::new(code, state).unwrap();
    let (principal, tokens) = h
        .flow
        .complete_login_verified(&params, &taken)
        .await
        .expect("login completes");

    // The verified link is (issuer, IdP subject); the internal HRN and
    // account come from IAM's link, never from the email claim.
    assert_eq!(
        principal.subject().as_str(),
        "hrn:hodei:iam::acme:User/alice"
    );
    assert_eq!(principal.account().as_str(), "acme");
    let external = principal.external_identity().expect("external identity");
    assert_eq!(external.issuer(), h.idp.base);
    assert_eq!(external.subject().as_str(), "user-42");
    assert_eq!(
        h.resolver.calls.lock().unwrap().clone(),
        vec![(h.idp.base.clone(), "user-42".to_string())]
    );

    // Tokens stayed in their separate container: Debug is redacted and
    // neither the access-token canary nor a JWT body is rendered.
    let rendered = format!("{tokens:?}");
    assert!(rendered.contains("<redacted>"), "{rendered}");
    assert!(!rendered.contains("CANARY"), "{rendered}");
}

#[tokio::test]
async fn email_match_without_issuer_subject_link_is_rejected() {
    let h = harness().await;
    h.idp.state.lock().unwrap().current_user = Some(FixtureUser {
        sub: "unlinked-7".into(),
        // The mailbox of the linked user: must not create a link.
        email: "alice@acme.test".into(),
    });
    let (url, txn) = h.flow.begin(&h.login_id).expect("begin");
    h.store.save(txn.clone()).await.unwrap();
    let (code, state) = drive_authorize(&url).await;
    let taken = h.store.take(&txn.state_hash()).await.unwrap().unwrap();
    let params = CallbackParams::new(code, state).unwrap();
    let error = h
        .flow
        .complete_login_verified(&params, &taken)
        .await
        .expect_err("unlinked subject must fail");
    assert_eq!(error, AuthnError::IdentityNotLinked);
    assert_eq!(
        h.resolver.calls.lock().unwrap().clone(),
        vec![(h.idp.base.clone(), "unlinked-7".to_string())]
    );
}

#[tokio::test]
async fn invalid_credential_never_falls_back_to_weaker_provider() {
    let h = harness().await;

    // Control: this HS256 token IS valid for the weak local provider.
    // If selection fell back, the assertions below would see Ok.
    let weak_token = sign_hs256_bearer(json!({
        "iss": HS_ISSUER, "aud": RESOURCE_AUDIENCE,
        "sub": "hrn:hodei:iam::acme:User/alice", "account": "acme",
        "exp": FAR_FUTURE_EXP,
    }));
    assert!(
        h.registry
            .authenticate_bearer(&h.hs256_id, &Credentials::bearer(&weak_token))
            .await
            .is_ok(),
        "control token must authenticate under its own provider"
    );
    let resolver_calls_before = h.resolver.calls.lock().unwrap().len();

    // The same token presented under the strict RS256 provider fails,
    // with no fallback to the provider that would accept it.
    let strict_error = h
        .registry
        .authenticate_bearer(&h.resource_id, &Credentials::bearer(&weak_token))
        .await
        .expect_err("strict provider must reject the HS256 token");
    assert!(
        matches!(
            strict_error,
            AuthnError::InvalidToken(InvalidTokenReason::UnsupportedAlgorithm)
        ),
        "{strict_error:?}"
    );
    assert_eq!(
        h.resolver.calls.lock().unwrap().len(),
        resolver_calls_before,
        "failed strict attempt must not resolve (or fall back) anywhere"
    );

    // Login path: IdP signs with a key it no longer serves. The login
    // fails as UnknownKey; no other provider is consulted.
    h.idp.state.lock().unwrap().signing_kid_override = Some("fixture-key-2".into());
    let (url, txn) = h.flow.begin(&h.login_id).expect("begin");
    h.store.save(txn.clone()).await.unwrap();
    let (code, state) = drive_authorize(&url).await;
    let taken = h.store.take(&txn.state_hash()).await.unwrap().unwrap();
    let params = CallbackParams::new(code, state).unwrap();
    let error = h
        .flow
        .complete_login_verified(&params, &taken)
        .await
        .expect_err("unknown signing key must fail the login");
    assert_eq!(
        error,
        AuthnError::InvalidToken(InvalidTokenReason::UnknownKey)
    );
    assert_eq!(
        h.resolver.calls.lock().unwrap().len(),
        resolver_calls_before,
        "login failure must not consult the link resolver via any provider"
    );
    assert!(
        h.fetch_calls
            .lock()
            .unwrap()
            .iter()
            .all(|id| id == h.login_id.as_str()),
        "only the selected provider's JWKS may be fetched"
    );
}

#[tokio::test]
async fn wrong_issuer_audience_nonce_and_expiry_are_each_rejected() {
    let cases: Vec<(&str, InvalidTokenReason)> = vec![
        ("issuer", InvalidTokenReason::WrongIssuer),
        ("audience", InvalidTokenReason::WrongAudience),
        ("expiry", InvalidTokenReason::Expired),
    ];
    for (knob, reason) in cases {
        let h = harness().await;
        {
            let mut guard = h.idp.state.lock().unwrap();
            match knob {
                "issuer" => guard.issuer_override = Some("https://evil.example.test".into()),
                "audience" => guard.audience_override = Some("someone-else".into()),
                _ => guard.exp_override = Some(1_000_000_000),
            }
        }
        let (url, txn) = h.flow.begin(&h.login_id).expect("begin");
        h.store.save(txn.clone()).await.unwrap();
        let (code, state) = drive_authorize(&url).await;
        let taken = h.store.take(&txn.state_hash()).await.unwrap().unwrap();
        let params = CallbackParams::new(code, state).unwrap();
        let error = h
            .flow
            .complete_login_verified(&params, &taken)
            .await
            .expect_err("forged token claim must fail");
        assert_eq!(error, AuthnError::InvalidToken(reason), "case {knob}");
    }

    // Nonce mismatch is caught by the flow after cryptographic checks.
    let h = harness().await;
    h.idp.state.lock().unwrap().nonce_override = Some("attacker-nonce".into());
    let (url, txn) = h.flow.begin(&h.login_id).expect("begin");
    h.store.save(txn.clone()).await.unwrap();
    let (code, state) = drive_authorize(&url).await;
    let taken = h.store.take(&txn.state_hash()).await.unwrap().unwrap();
    let params = CallbackParams::new(code, state).unwrap();
    let error = h
        .flow
        .complete_login_verified(&params, &taken)
        .await
        .expect_err("wrong nonce must fail");
    assert_eq!(
        error,
        AuthnError::InvalidToken(InvalidTokenReason::WrongNonce)
    );
}

#[tokio::test]
async fn provider_selection_and_startup_validation_fail_closed() {
    let h = harness().await;
    let unknown = ProviderId::new("nope").unwrap();
    assert_eq!(
        h.registry
            .authenticate_bearer(&unknown, &Credentials::bearer("x"))
            .await
            .expect_err("unknown provider"),
        AuthnError::UnknownProvider
    );
    // A login provider cannot serve bearer traffic, and vice versa.
    assert_eq!(
        h.registry
            .authenticate_bearer(&h.login_id, &Credentials::bearer("x"))
            .await
            .expect_err("purpose mismatch"),
        AuthnError::PurposeMismatch
    );
    assert_eq!(
        h.flow
            .begin(&h.resource_id)
            .expect_err("begin is login-only"),
        AuthnError::PurposeMismatch
    );

    let clock: Arc<TestClock> = TestClock::new(1_700_000_000);
    let resolver: Arc<dyn IdentityLinkResolver> = Arc::new(SpyResolver::default());
    let client = http_client(5).unwrap();
    let fetcher: Arc<dyn JwksFetcher> = Arc::new(ReqwestJwksFetcher::new(client));
    let make = |id: &str| {
        ProviderConfig::human_login_remote_jwks(
            ProviderId::new(id).unwrap(),
            "https://127.0.0.1:9443",
            "web",
            "https://127.0.0.1:9443/callback",
            "https://127.0.0.1:9443/authorize",
            "https://127.0.0.1:9443/token",
            "https://127.0.0.1:9443/jwks",
        )
    };
    // Empty registry: no silent default provider.
    assert!(matches!(
        ProviderRegistry::new(vec![], resolver.clone(), fetcher.clone(), clock.clone()),
        Err(AuthnError::InvalidConfig { .. })
    ));
    // Duplicate id.
    assert!(matches!(
        ProviderRegistry::new(
            vec![make("dup"), make("dup")],
            resolver.clone(),
            fetcher.clone(),
            clock.clone()
        ),
        Err(AuthnError::InvalidConfig { .. })
    ));
    // Non-loopback http issuer.
    let mut bad = make("a");
    bad.issuer = "http://idp.example.test".into();
    assert!(matches!(
        ProviderRegistry::new(vec![bad], resolver.clone(), fetcher.clone(), clock.clone()),
        Err(AuthnError::InvalidConfig { .. })
    ));
    // Rotation disagreement: remote JWKS reloads, never restarts.
    let mut bad = make("a");
    bad.rotation = hodei_authn::RotationPolicy::RestartRequired;
    assert!(matches!(
        ProviderRegistry::new(vec![bad], resolver.clone(), fetcher.clone(), clock.clone()),
        Err(AuthnError::InvalidConfig { .. })
    ));
    // Login provider carrying a resource audience.
    let mut bad = make("a");
    bad.audience = Some("api".into());
    assert!(matches!(
        ProviderRegistry::new(vec![bad], resolver.clone(), fetcher.clone(), clock.clone()),
        Err(AuthnError::InvalidConfig { .. })
    ));
    // Login provider without the openid scope.
    let mut bad = make("a");
    bad.scopes = vec!["profile".into()];
    assert!(matches!(
        ProviderRegistry::new(vec![bad], resolver.clone(), fetcher.clone(), clock.clone()),
        Err(AuthnError::InvalidConfig { .. })
    ));
    // Login provider without resolved endpoints.
    let mut bad = make("a");
    bad.token_endpoint = None;
    assert!(matches!(
        ProviderRegistry::new(vec![bad], resolver.clone(), fetcher.clone(), clock.clone()),
        Err(AuthnError::InvalidConfig { .. })
    ));
    // Undersized HS256 secret.
    assert!(matches!(
        SecretBytes::hs256(b"too-short"),
        Err(AuthnError::InvalidConfig { .. })
    ));
    // Email-based linking cannot even be configured.
    let email_mapping = r#"{"subject_claim":"sub","account_claim":"account","link_by":"email"}"#;
    assert!(serde_json::from_str::<hodei_authn::ClaimMapping>(email_mapping).is_err());
}

#[tokio::test]
async fn jwks_rotation_reloads_bounded_and_scoped_per_provider() {
    let h = harness().await;
    let login_fetches = |h: &Harness| {
        h.fetch_calls
            .lock()
            .unwrap()
            .iter()
            .filter(|id| id.as_str() == h.login_id.as_str())
            .count()
    };

    // First login primes the login provider's cache only.
    begin_drive_complete(&h).await.expect("login 1");
    assert_eq!(login_fetches(&h), 1);
    // Second login hits the cache: no refetch.
    begin_drive_complete(&h).await.expect("login 2");
    assert_eq!(login_fetches(&h), 1);

    // The resource provider has its own segregated cache.
    let bearer = sign_rs256_bearer(&h.idp.base, RESOURCE_AUDIENCE, "user-42", "fixture-key-1");
    h.registry
        .authenticate_bearer(&h.resource_id, &Credentials::bearer(&bearer))
        .await
        .expect("bearer primes its own cache");
    assert_eq!(
        h.fetch_calls
            .lock()
            .unwrap()
            .iter()
            .filter(|id| id.as_str() == h.resource_id.as_str())
            .count(),
        1
    );

    // Rotation at the IdP: the next login refreshes once (unknown kid)
    // and succeeds with the new key, no restart. Time passes first, as
    // it does between cache priming and a real rotation.
    h.clock.advance(61);
    {
        let mut guard = h.idp.state.lock().unwrap();
        guard.active_kid = "fixture-key-2".into();
        guard.serve_kids = vec!["fixture-key-2".into()];
    }
    begin_drive_complete(&h)
        .await
        .expect("login after rotation");
    assert_eq!(login_fetches(&h), 2);

    // Forged kid: one refresh attempt, then throttled by the minimum
    // refresh interval until the test clock advances past it.
    let forged = |h: &Harness| {
        let (url, txn) = h.flow.begin(&h.login_id).unwrap();
        (url, txn)
    };
    h.idp.state.lock().unwrap().header_kid_override = Some("forged-kid".into());
    // Past the throttle window since the rotation refresh: the first
    // forged kid earns exactly one refresh; the next is throttled.
    h.clock.advance(61);
    for expected_fetches in [3usize, 3] {
        let (url, txn) = forged(&h);
        h.store.save(txn.clone()).await.unwrap();
        let (code, state) = drive_authorize(&url).await;
        let taken = h.store.take(&txn.state_hash()).await.unwrap().unwrap();
        let params = CallbackParams::new(code, state).unwrap();
        let error = h
            .flow
            .complete_login_verified(&params, &taken)
            .await
            .expect_err("forged kid must fail");
        assert_eq!(
            error,
            AuthnError::InvalidToken(InvalidTokenReason::UnknownKey)
        );
        assert_eq!(login_fetches(&h), expected_fetches);
    }
    h.clock.advance(61);
    let (url, txn) = forged(&h);
    h.store.save(txn.clone()).await.unwrap();
    let (code, state) = drive_authorize(&url).await;
    let taken = h.store.take(&txn.state_hash()).await.unwrap().unwrap();
    let params = CallbackParams::new(code, state).unwrap();
    assert!(
        h.flow
            .complete_login_verified(&params, &taken)
            .await
            .is_err()
    );
    assert_eq!(login_fetches(&h), 4, "one refresh per interval, bounded");
}

#[tokio::test]
async fn secrets_never_reach_errors_debug_or_serialized_config() {
    let h = harness().await;
    let bad_verifier = "bad-verifier-CANARY-0123456789-0123456789-01";
    h.idp.state.lock().unwrap().error_echoes_verifier = true;

    // Authorize with the good verifier via fixed material, then
    // complete with a transaction carrying a different verifier under
    // the same state: the fixture rejects and echoes the bad verifier
    // in its error body. The client-facing error must not contain it.
    let good_verifier = "good-verifier-CANARY-0123456789-0123456789-01";
    let (url, _txn) = h
        .flow
        .begin_with_material(
            &h.login_id,
            "state-fixed-1",
            "nonce-fixed-1",
            SecretText::new(good_verifier).unwrap(),
        )
        .expect("begin fixed");
    let (code, state) = drive_authorize(&url).await;
    let (_url2, bad_txn) = h
        .flow
        .begin_with_material(
            &h.login_id,
            "state-fixed-1",
            "nonce-fixed-1",
            SecretText::new(bad_verifier).unwrap(),
        )
        .expect("begin bad");
    let params = CallbackParams::new(code.clone(), state).unwrap();
    let params_rendered = format!("{params:?}");
    assert!(!params_rendered.contains("CANARY"), "{params_rendered}");
    assert!(!params_rendered.contains(&code), "{params_rendered}");
    let error = h
        .flow
        .complete_login_verified(&params, &bad_txn)
        .await
        .expect_err("wrong verifier must fail exchange");
    assert_eq!(error, AuthnError::CodeExchangeFailed);
    let rendered = format!("{error:?} {error}");
    assert!(!rendered.contains("CANARY"), "{rendered}");
    assert!(!rendered.contains(bad_verifier), "{rendered}");
    assert!(!rendered.contains(&code), "{rendered}");

    // Serialized and Debug config never emit secret material.
    let mut config = h.registry.provider(&h.login_id).unwrap().clone();
    config.client_secret = Some(SecretText::new("client-secret-CANARY").unwrap());
    let serialized = serde_json::to_string(&config).unwrap();
    assert!(!serialized.contains("CANARY"), "{serialized}");
    assert!(!format!("{:?}", config).contains("CANARY"));

    let mut hs = h.registry.provider(&h.hs256_id).unwrap().clone();
    hs.key_source = KeySource::Hs256 {
        secret: SecretBytes::hs256(HS256_SECRET.as_bytes()).unwrap(),
    };
    let serialized_hs = serde_json::to_string(&hs).unwrap();
    assert!(!serialized_hs.contains(HS256_SECRET), "{serialized_hs}");
}

#[tokio::test]
async fn bearer_modes_linked_remote_and_direct_hs256() {
    let h = harness().await;

    // Linked remote bearer: opaque IdP subject resolved through IAM.
    let token = sign_rs256_bearer(&h.idp.base, RESOURCE_AUDIENCE, "user-42", "fixture-key-1");
    let claims = h
        .registry
        .authenticate_bearer(&h.resource_id, &Credentials::bearer(&token))
        .await
        .expect("remote bearer");
    assert_eq!(claims.subject().as_str(), "hrn:hodei:iam::acme:User/alice");
    assert!(claims.external_identity().is_some());

    // Through the PrincipalAuthenticator seam + verify_principal.
    let authenticator =
        hodei_authn::OidcBearerAuthenticator::new(h.registry.clone(), h.resource_id.clone())
            .expect("authenticator");
    let principal = hodei_authz::verify_principal(&authenticator, &Credentials::bearer(&token))
        .await
        .expect("verified principal");
    assert_eq!(principal.account().as_str(), "acme");

    // Wrong resource audience maps to WrongAudience at that boundary
    // without detail.
    let wrong_aud = sign_rs256_bearer(&h.idp.base, "other-api", "user-42", "fixture-key-1");
    let boundary_error = authenticator
        .authenticate(&Credentials::bearer(&wrong_aud))
        .await
        .expect_err("wrong audience");
    assert_eq!(
        boundary_error,
        hodei_authz::AuthenticationError::WrongAudience
    );

    // Direct-HRN HS256 bearer: no resolver consultation.
    let calls_before = h.resolver.calls.lock().unwrap().len();
    let direct = sign_hs256_bearer(json!({
        "iss": HS_ISSUER, "aud": RESOURCE_AUDIENCE,
        "sub": "hrn:hodei:iam::acme:User/alice", "account": "acme",
        "exp": FAR_FUTURE_EXP,
    }));
    let claims = h
        .registry
        .authenticate_bearer(&h.hs256_id, &Credentials::bearer(&direct))
        .await
        .expect("direct bearer");
    assert_eq!(claims.account().as_str(), "acme");
    assert_eq!(h.resolver.calls.lock().unwrap().len(), calls_before);

    // Direct token whose account claim disagrees with its HRN subject.
    let lying = sign_hs256_bearer(json!({
        "iss": HS_ISSUER, "aud": RESOURCE_AUDIENCE,
        "sub": "hrn:hodei:iam::acme:User/alice", "account": "globex",
        "exp": FAR_FUTURE_EXP,
    }));
    assert_eq!(
        h.registry
            .authenticate_bearer(&h.hs256_id, &Credentials::bearer(&lying))
            .await
            .expect_err("account mismatch"),
        AuthnError::InvalidToken(InvalidTokenReason::AccountMismatch)
    );
}

#[tokio::test]
async fn transaction_expiry_blocks_exchange_and_store_is_single_use() {
    let h = harness().await;

    // Expired between begin and complete: no token call is attempted.
    let (url, txn) = h.flow.begin(&h.login_id).expect("begin");
    let (code, state) = drive_authorize(&url).await;
    h.clock.advance(601);
    let params = CallbackParams::new(code, state).unwrap();
    let calls_before = *h.token_calls.lock().unwrap();
    assert_eq!(
        h.flow
            .complete_login_verified(&params, &txn)
            .await
            .expect_err("expired transaction"),
        AuthnError::TransactionExpired
    );
    assert_eq!(*h.token_calls.lock().unwrap(), calls_before);

    // Store semantics: take consumes; a replay finds nothing. The raw
    // state is not a key — only its hash is.
    let h2 = harness().await;
    let (_url, txn) = h2.flow.begin(&h2.login_id).unwrap();
    h2.store.save(txn.clone()).await.unwrap();
    assert!(
        h2.store.take("not-the-hash").await.unwrap().is_none(),
        "unknown keys find nothing"
    );
    assert!(h2.store.take(&txn.state_hash()).await.unwrap().is_some());
    assert!(
        h2.store.take(&txn.state_hash()).await.unwrap().is_none(),
        "second take must find the transaction consumed"
    );
}

#[cfg(feature = "axum")]
mod axum_browser {
    use super::*;
    use hodei_authn::axum::{CallbackSink, oidc_login_router};
    use hodei_authz::{ExternalIdentity, VerifiedPrincipal};

    /// (subject HRN, account, issuer, external subject) as captured.
    type CapturedLogin = Arc<Mutex<Option<(String, String, String, String)>>>;

    struct CaptureSink {
        captured: CapturedLogin,
    }

    #[async_trait]
    impl CallbackSink for CaptureSink {
        async fn on_authenticated(
            &self,
            principal: VerifiedPrincipal,
            external: ExternalIdentity,
        ) -> Result<String, AuthnError> {
            *self.captured.lock().unwrap() = Some((
                principal.subject().as_str().to_string(),
                principal.account().as_str().to_string(),
                external.issuer().to_string(),
                external.subject().as_str().to_string(),
            ));
            Ok("/dashboard".into())
        }
    }

    #[tokio::test]
    async fn browser_login_callback_and_replay_over_http() {
        // Bind the app first so the registered redirect URI is exact.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let app_addr = format!("http://{}", listener.local_addr().unwrap());
        let redirect_uri = format!("{app_addr}/auth/callback");
        let h = harness_with_redirect(&redirect_uri).await;

        let captured = Arc::new(Mutex::new(None));
        let sink: Arc<dyn CallbackSink> = Arc::new(CaptureSink {
            captured: Arc::clone(&captured),
        });
        let app = oidc_login_router(h.flow.clone(), h.store.clone(), sink);
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let no_redirect = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let first = no_redirect
            .get(format!("{app_addr}/auth/login"))
            .send()
            .await
            .unwrap();
        assert_eq!(first.status().as_u16(), 303, "axum Redirect::to is 303");
        let authorize_url = first
            .headers()
            .get(reqwest::header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(
            authorize_url.starts_with(&format!("{}/authorize", h.idp.base)),
            "{authorize_url}"
        );

        // Follow the whole browser chain: IdP -> callback -> sink.
        let following = reqwest::Client::builder().build().unwrap();
        let final_response = following.get(&authorize_url).send().await.unwrap();
        // /dashboard has no route in this harness app; the sink having
        // captured the principal is the success signal.
        let _ = final_response.status();
        let seen = captured.lock().unwrap().clone().expect("sink captured");
        assert_eq!(seen.0, "hrn:hodei:iam::acme:User/alice");
        assert_eq!(seen.1, "acme");
        assert_eq!(seen.2, h.idp.base);
        assert_eq!(seen.3, "user-42");

        // Replay: start a fresh login, complete it once through the
        // callback manually, then replay the identical callback URL.
        let first = no_redirect
            .get(format!("{app_addr}/auth/login"))
            .send()
            .await
            .unwrap();
        let authorize_url2 = first
            .headers()
            .get(reqwest::header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        // Capture the callback URL from the fixture redirect without
        // following it, then complete exactly once through the app.
        let response = no_redirect.get(&authorize_url2).send().await.unwrap();
        let callback_url = response
            .headers()
            .get(reqwest::header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        let ok = no_redirect.get(&callback_url).send().await.unwrap();
        assert_eq!(ok.status().as_u16(), 303, "first callback completes");
        let replay = no_redirect.get(&callback_url).send().await.unwrap();
        assert_eq!(replay.status().as_u16(), 401, "replayed callback fails");

        // Unknown state fails closed.
        let bogus = no_redirect
            .get(format!(
                "{app_addr}/auth/callback?code=whatever&state=bogus-state"
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(bogus.status().as_u16(), 401);
    }
}

#[tokio::test]
async fn refresh_login_rotates_reverifies_and_honours_link_withdrawal() {
    let h = harness().await;
    let client = hodei_authn::http_client(5).expect("http client");
    let discovered = hodei_authn::fetch_discovery(&client, &h.idp.base)
        .await
        .expect("discovery");
    assert_eq!(
        discovered.end_session_endpoint.as_deref(),
        Some(format!("{}/endsession", h.idp.base).as_str()),
        "discovery carries the advertised logout endpoint"
    );

    let tokens = begin_drive_complete(&h).await.expect("login");
    let first = tokens.refresh_token.clone().expect("refresh granted");
    assert_eq!(tokens.expires_in, Some(3600));

    let outcome = h
        .flow
        .refresh_login(&h.login_id, &first)
        .await
        .expect("refresh reverifies");
    assert_eq!(
        outcome.claims.subject().as_str(),
        "hrn:hodei:iam::acme:User/alice"
    );
    let second = outcome
        .tokens
        .refresh_token
        .clone()
        .expect("rotation granted");
    assert_ne!(second, first, "refresh token rotated");

    // The presented (now rotated-away) token is dead at the provider.
    let replay = h.flow.refresh_login(&h.login_id, &first).await;
    assert!(
        matches!(replay, Err(AuthnError::CodeExchangeFailed)),
        "rotated-away token must be refused"
    );

    // Link withdrawal: the next refresh resolves nothing and fails
    // closed — a refresh never resurrects an unlinked identity.
    h.resolver
        .links
        .lock()
        .unwrap()
        .remove(&(h.idp.base.clone(), "user-42".to_string()));
    let withdrawn = h.flow.refresh_login(&h.login_id, &second).await;
    assert!(
        matches!(withdrawn, Err(AuthnError::IdentityNotLinked)),
        "withdrawn link must fail closed on refresh"
    );
}

#[tokio::test]
async fn refresh_without_a_fresh_id_token_is_rejected() {
    let h = harness().await;
    let tokens = begin_drive_complete(&h).await.expect("login");
    let first = tokens.refresh_token.clone().expect("refresh granted");
    h.idp.state.lock().unwrap().omit_id_token_on_refresh = true;
    let outcome = h.flow.refresh_login(&h.login_id, &first).await;
    assert!(
        matches!(outcome, Err(AuthnError::CodeExchangeFailed)),
        "a refresh response without identity proof cannot extend a login"
    );
}
