//! Login sessions (HSP-571, PROP-I-06): the observable, revocable
//! server-side session a verified OIDC login establishes.
//!
//! Ownership follows the base-reusable contract: **hodei-authn owns
//! the login session** (creation after verified login, refresh,
//! expiry, logout, CSRF material); IAM owns people, `(issuer,
//! subject)` links and memberships, which this module only *asks*
//! about through [`IdentityLinkResolver`] — the same port that
//! resolved the login. The vocabulary value
//! `hodei_authz::LoginSession` (id, external identity, issued-at,
//! revocation state) is composed inside [`LoginSessionRecord`]
//! rather than duplicated: the record is its storage form plus the
//! principal snapshot and operational fields (idle tracking,
//! revocation-check instant, refresh token, CSRF hash).
//!
//! Freshness commitment, declared by [`SessionPolicy::freshness`]:
//! the policy bounds how old the last revocation re-check may be.
//! The default — and the production wiring in artifacts — is
//! [`FreshnessPolicy::authoritative`]: *every* validation
//! re-resolves the link and compares the session evidence
//! (subject, account, groups, attributes) against the snapshot
//! taken at login. A withdrawn link or changed evidence
//! invalidates the session on that very request; there is no cache
//! window. A bounded profile (`CentralService`, positive bound)
//! re-checks only once the bound is exceeded, so revocation is
//! honoured within that bound and never later — the bound is the
//! promise, and expiry (idle/absolute) always applies on top of it.
//!
//! The raw session id exists only as the browser cookie value: the
//! store is keyed by its SHA-256 hex (the vocabulary id carries
//! that hash, never the raw bearer), the CSRF token is stored only
//! as a hash, and refresh/id-token material lives in redacted
//! containers that never leave this module except as the
//! `id_token_hint` inside a federated-logout URL built for the
//! browser redirect (CTR-19).

use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use hodei_authz::{
    AccountId, Attributes, ExternalIdentity, FreshnessPolicy, FreshnessProfile, GroupId,
    LoginSession as VocabularyLoginSession, LoginSessionId, PrincipalId, VerifiedPrincipal,
};

use crate::config::ProviderId;
use crate::error::{AuthnError, InvalidTokenReason, invalid_config};
use crate::flow::{LoginOutcome, LoginTokens, hash_state, percent_encode, random_hex};
use crate::ports::{Clock, IdentityLinkResolver, LinkedIdentity};
use crate::secret::SecretText;

/// Default idle bound: a session unused for one hour expires.
pub const DEFAULT_IDLE_TTL_SECS: i64 = 3600;
/// Default absolute bound: no login session lives past twelve hours
/// from the original authentication, however active or refreshed.
pub const DEFAULT_ABSOLUTE_TTL_SECS: i64 = 43_200;
/// Default seconds before the idle/token deadline at which a granted
/// refresh token is exercised.
pub const DEFAULT_REFRESH_SKEW_SECS: i64 = 60;

/// Maximum idle bound a policy may declare (12 hours).
pub const MAX_IDLE_TTL_SECS: i64 = 43_200;
/// Maximum absolute bound a policy may declare (7 days).
pub const MAX_ABSOLUTE_TTL_SECS: i64 = 604_800;
/// Maximum refresh skew a policy may declare (1 hour).
pub const MAX_REFRESH_SKEW_SECS: i64 = 3600;

/// Declared guarantees of the sessions this policy mints: freshness
/// commitment for revocation re-checks, idle and absolute expiry,
/// and how early a granted refresh token is exercised. Every bound
/// is finite and validated; an unbounded session is refused at
/// construction of the service, never at first use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionPolicy {
    /// Revocation-freshness commitment (see module docs).
    pub freshness: FreshnessPolicy,
    /// Idle bound in seconds (1..=12h): sliding on each successful
    /// validation.
    pub idle_ttl_secs: i64,
    /// Absolute bound in seconds from the original authentication
    /// (`idle..=7d`): refresh and activity never extend it.
    pub absolute_ttl_secs: i64,
    /// Seconds before a deadline at which refresh is attempted
    /// (0..=1h, never more than the idle bound).
    pub refresh_skew_secs: i64,
}

impl Default for SessionPolicy {
    fn default() -> Self {
        Self {
            freshness: FreshnessPolicy::authoritative(),
            idle_ttl_secs: DEFAULT_IDLE_TTL_SECS,
            absolute_ttl_secs: DEFAULT_ABSOLUTE_TTL_SECS,
            refresh_skew_secs: DEFAULT_REFRESH_SKEW_SECS,
        }
    }
}

impl SessionPolicy {
    pub fn validate(&self) -> Result<(), AuthnError> {
        if !(1..=MAX_IDLE_TTL_SECS).contains(&self.idle_ttl_secs) {
            return Err(invalid_config("session idle bound out of range"));
        }
        if self.absolute_ttl_secs < self.idle_ttl_secs
            || self.absolute_ttl_secs > MAX_ABSOLUTE_TTL_SECS
        {
            return Err(invalid_config("session absolute bound out of range"));
        }
        if !(0..=MAX_REFRESH_SKEW_SECS).contains(&self.refresh_skew_secs)
            || self.refresh_skew_secs > self.idle_ttl_secs
        {
            return Err(invalid_config("session refresh skew out of range"));
        }
        Ok(())
    }

    /// Whether a validation at `now_secs` must re-resolve the link:
    /// always under the authoritative profile (regardless of clock
    /// granularity), otherwise once the declared bound is exceeded.
    fn revocation_check_due(&self, last_checked_at_secs: i64, now_secs: i64) -> bool {
        match self.freshness.profile() {
            FreshnessProfile::AuthoritativeLocal => true,
            _ => self
                .freshness
                .check(last_checked_at_secs, now_secs)
                .is_err(),
        }
    }
}

/// Why a session validation failed. The variants are deliberately
/// coarse at the HTTP edge (unknown/expired/revoked all answer
/// "authentication failed") but distinct here so logs, tests and
/// the composition root can tell *why* without leaking which raw
/// identifier was presented.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SessionError {
    /// No session exists for the presented id (never issued, already
    /// logged out, already invalidated, or replayed after logout).
    Unknown,
    /// The idle or absolute bound passed; the record was deleted.
    Expired,
    /// The link resolver no longer resolves the session's external
    /// identity (link/membership withdrawn); the record was deleted.
    Revoked,
    /// The resolver answered with different evidence than the login
    /// snapshot (subject, account, groups or attributes changed);
    /// the record was deleted. Re-login is required.
    EvidenceChanged,
    /// A due refresh failed (provider refusal, unverifiable fresh
    /// `id_token`, or changed evidence on refresh); the record was
    /// deleted. Fail-closed: a session that cannot be refreshed as
    /// promised is not silently extended.
    RefreshFailed,
    /// The CSRF header did not match the session's token. The
    /// session itself is untouched.
    CsrfMismatch,
    /// A backing source could not answer (revocation re-check or
    /// store). The request is denied but the record is kept: a
    /// transient outage must not be rewritten as a revocation, nor
    /// served from stale snapshot under an authoritative policy.
    Unavailable(&'static str),
}

impl fmt::Display for SessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Unknown => "unknown session",
            Self::Expired => "session expired",
            Self::Revoked => "session revoked",
            Self::EvidenceChanged => "session evidence changed",
            Self::RefreshFailed => "session refresh failed",
            Self::CsrfMismatch => "csrf check failed",
            Self::Unavailable(problem) => return write!(f, "session unavailable: {problem}"),
        })
    }
}

impl SessionError {
    fn unavailable_from(error: &AuthnError) -> Self {
        match error {
            AuthnError::ProviderUnavailable(problem) | AuthnError::MissingCapability(problem) => {
                Self::Unavailable(problem)
            }
            _ => Self::Unavailable("session backing source unavailable"),
        }
    }
}

/// Stored form of one login session. Constructed only by
/// [`SessionService::start`]; ids are hashes (see module docs), so
/// inspection of the store never yields a usable cookie value.
#[derive(Clone)]
pub struct LoginSessionRecord {
    vocabulary: VocabularyLoginSession,
    subject: PrincipalId,
    account: AccountId,
    groups: BTreeSet<GroupId>,
    attributes: Attributes,
    provider_id: ProviderId,
    last_seen_at_secs: i64,
    last_revocation_check_at_secs: i64,
    refresh_due_at_secs: Option<i64>,
    refresh_token: Option<SecretText>,
    id_token_hint: Option<SecretText>,
    csrf_token_hash: String,
}

impl LoginSessionRecord {
    /// The `hodei-authz` vocabulary session this record stores:
    /// hashed id, verified external identity, issuance instant
    /// (the authentication instant; refresh never moves it) and
    /// revocation state. Records at rest are always `Active`:
    /// invalidation deletes the record and reports its cause as a
    /// [`SessionError`], so a tombstone here would only be a second
    /// source of truth.
    pub fn vocabulary_session(&self) -> &VocabularyLoginSession {
        &self.vocabulary
    }

    /// Store key: SHA-256 hex of the raw session id presented in
    /// the cookie. Equal to the vocabulary session id by
    /// construction.
    pub fn session_id_hash(&self) -> &str {
        self.vocabulary.id().as_str()
    }

    pub fn subject(&self) -> &PrincipalId {
        &self.subject
    }

    pub fn account(&self) -> &AccountId {
        &self.account
    }

    pub fn groups(&self) -> &BTreeSet<GroupId> {
        &self.groups
    }

    pub fn attributes(&self) -> &Attributes {
        &self.attributes
    }

    pub fn external(&self) -> &ExternalIdentity {
        self.vocabulary.external_identity()
    }

    pub fn provider_id(&self) -> &ProviderId {
        &self.provider_id
    }

    /// Authentication instant (the vocabulary issuance instant).
    pub fn authenticated_at_secs(&self) -> i64 {
        self.vocabulary.issued_at_secs()
    }

    pub fn last_seen_at_secs(&self) -> i64 {
        self.last_seen_at_secs
    }

    fn snapshot_matches(&self, link: &LinkedIdentity) -> bool {
        link.subject == self.subject
            && link.account == self.account
            && link.groups == self.groups
            && link.attributes == self.attributes
    }
}

impl fmt::Debug for LoginSessionRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginSessionRecord")
            .field("session_id_hash", &"<redacted>")
            .field("subject", &self.subject)
            .field("account", &self.account)
            .field("groups", &self.groups)
            .field("external", &self.external())
            .field("provider_id", &self.provider_id)
            .field("authenticated_at_secs", &self.authenticated_at_secs())
            .field("last_seen_at_secs", &self.last_seen_at_secs)
            .field(
                "last_revocation_check_at_secs",
                &self.last_revocation_check_at_secs,
            )
            .field("refresh_due_at_secs", &self.refresh_due_at_secs)
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "id_token_hint",
                &self.id_token_hint.as_ref().map(|_| "<redacted>"),
            )
            .field("csrf_token_hash", &"<redacted>")
            .finish()
    }
}

/// One-time material handed to the HTTP layer at login: the raw
/// session id and CSRF token to put in cookies. Shown once; only
/// their hashes persist. `Debug` redacts both secrets (CTR-19).
#[derive(Clone)]
pub struct StartedSession {
    session_id: SecretText,
    csrf_token: SecretText,
    subject: PrincipalId,
    account: AccountId,
    /// Idle deadline under the minting policy.
    pub expires_at_secs: i64,
    /// Absolute deadline under the minting policy.
    pub absolute_expires_at_secs: i64,
}

impl StartedSession {
    pub fn session_id(&self) -> &SecretText {
        &self.session_id
    }

    pub fn csrf_token(&self) -> &SecretText {
        &self.csrf_token
    }

    pub fn subject(&self) -> &PrincipalId {
        &self.subject
    }

    pub fn account(&self) -> &AccountId {
        &self.account
    }
}

impl fmt::Debug for StartedSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StartedSession")
            .field("session_id", &"<redacted>")
            .field("csrf_token", &"<redacted>")
            .field("subject", &self.subject)
            .field("account", &self.account)
            .field("expires_at_secs", &self.expires_at_secs)
            .field("absolute_expires_at_secs", &self.absolute_expires_at_secs)
            .finish()
    }
}

/// The verified identity a valid session currently proves, after
/// expiry, refresh and (when due) revocation re-checks. Carries no
/// token material: callers learn *who*, under which account, until
/// when — nothing with which to impersonate the IdP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedSession {
    subject: PrincipalId,
    account: AccountId,
    groups: BTreeSet<GroupId>,
    attributes: Attributes,
    external: ExternalIdentity,
    provider_id: ProviderId,
    authenticated_at_secs: i64,
    /// Idle deadline after this validation slid it.
    pub expires_at_secs: i64,
    /// Absolute deadline; never moved by activity or refresh.
    pub absolute_expires_at_secs: i64,
}

impl ValidatedSession {
    pub fn subject(&self) -> &PrincipalId {
        &self.subject
    }

    pub fn account(&self) -> &AccountId {
        &self.account
    }

    pub fn groups(&self) -> &BTreeSet<GroupId> {
        &self.groups
    }

    pub fn attributes(&self) -> &Attributes {
        &self.attributes
    }

    pub fn external(&self) -> &ExternalIdentity {
        &self.external
    }

    pub fn provider_id(&self) -> &ProviderId {
        &self.provider_id
    }

    pub fn authenticated_at_secs(&self) -> i64 {
        self.authenticated_at_secs
    }
}

/// Session persistence port. The in-memory adapter suits the
/// embedded single-replica profile; a shared store implements the
/// same contract (keyed by session-id hash, evidence carried in
/// the record) without the service noticing.
#[async_trait]
pub trait SessionStore: Send + Sync {
    async fn create(&self, record: LoginSessionRecord) -> Result<(), AuthnError>;
    async fn get(&self, session_id_hash: &str) -> Result<Option<LoginSessionRecord>, AuthnError>;
    /// Upsert a mutated record (idle slide, refresh rotation,
    /// revocation-check instant).
    async fn replace(&self, record: LoginSessionRecord) -> Result<(), AuthnError>;
    async fn delete(&self, session_id_hash: &str) -> Result<(), AuthnError>;
    /// Delete every session of one internal subject (administrative
    /// revocation: membership loss reported by IAM). Returns how
    /// many records were removed.
    async fn delete_all_for_subject(&self, subject: &str) -> Result<usize, AuthnError>;
}

/// Bound for the in-memory store.
pub const DEFAULT_MAX_SESSIONS: usize = 10_000;

/// Bounded process-local session store. Expired records (under the
/// minting policy) are swept on write so a wedged login flood
/// cannot grow it without limit; expiry is additionally enforced
/// by the service on every validation.
pub struct InMemorySessionStore {
    inner: Mutex<HashMap<String, LoginSessionRecord>>,
    clock: Arc<dyn Clock>,
    policy: SessionPolicy,
    max_entries: usize,
}

impl InMemorySessionStore {
    pub fn new(clock: Arc<dyn Clock>, policy: SessionPolicy) -> Self {
        Self::with_max_entries(clock, policy, DEFAULT_MAX_SESSIONS)
    }

    pub fn with_max_entries(
        clock: Arc<dyn Clock>,
        policy: SessionPolicy,
        max_entries: usize,
    ) -> Self {
        Self {
            inner: Mutex::new(HashMap::new()),
            clock,
            policy,
            max_entries,
        }
    }

    fn sweep_expired(&self, entries: &mut HashMap<String, LoginSessionRecord>, now: i64) {
        let idle = self.policy.idle_ttl_secs;
        let absolute = self.policy.absolute_ttl_secs;
        entries.retain(|_, record| {
            now <= record.last_seen_at_secs.saturating_add(idle)
                && now <= record.authenticated_at_secs().saturating_add(absolute)
        });
    }
}

#[async_trait]
impl SessionStore for InMemorySessionStore {
    async fn create(&self, record: LoginSessionRecord) -> Result<(), AuthnError> {
        let now = self.clock.now_secs();
        let mut entries = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.sweep_expired(&mut entries, now);
        if entries.len() >= self.max_entries && !entries.contains_key(record.session_id_hash()) {
            return Err(AuthnError::ProviderUnavailable(
                "login session store is full",
            ));
        }
        entries.insert(record.session_id_hash().to_string(), record);
        Ok(())
    }

    async fn get(&self, session_id_hash: &str) -> Result<Option<LoginSessionRecord>, AuthnError> {
        let entries = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        Ok(entries.get(session_id_hash).cloned())
    }

    async fn replace(&self, record: LoginSessionRecord) -> Result<(), AuthnError> {
        let mut entries = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        entries.insert(record.session_id_hash().to_string(), record);
        Ok(())
    }

    async fn delete(&self, session_id_hash: &str) -> Result<(), AuthnError> {
        let mut entries = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        entries.remove(session_id_hash);
        Ok(())
    }

    async fn delete_all_for_subject(&self, subject: &str) -> Result<usize, AuthnError> {
        let mut entries = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let before = entries.len();
        entries.retain(|_, record| record.subject.as_str() != subject);
        Ok(before - entries.len())
    }
}

/// Refresh capability the session layer needs: exchange a stored
/// refresh token and return the re-verified login outcome.
/// `OidcLoginFlow` implements it; tests fake it. Absence of a
/// refresher (or of a refresh token) simply means sessions expire
/// at their bounds instead of refreshing.
#[async_trait]
pub trait SessionRefresher: Send + Sync {
    async fn refresh_login(
        &self,
        provider_id: &ProviderId,
        refresh_token: &SecretText,
    ) -> Result<LoginOutcome, AuthnError>;
}

/// Session lifecycle service: start, validate (with refresh and
/// revocation re-checks), authenticate mutations (validation plus
/// CSRF), local logout and administrative revocation. The resolver
/// it re-checks through is the same IAM port that resolved the
/// login, so link/membership withdrawal and evidence changes are
/// observed with exactly the freshness the policy declares.
pub struct SessionService {
    store: Arc<dyn SessionStore>,
    resolver: Arc<dyn IdentityLinkResolver>,
    clock: Arc<dyn Clock>,
    policy: SessionPolicy,
    refresher: Option<Arc<dyn SessionRefresher>>,
}

impl SessionService {
    /// Build the service. An invalid policy fails construction:
    /// a session service with unbounded or contradictory bounds
    /// must never boot.
    pub fn new(
        store: Arc<dyn SessionStore>,
        resolver: Arc<dyn IdentityLinkResolver>,
        clock: Arc<dyn Clock>,
        policy: SessionPolicy,
    ) -> Result<Self, AuthnError> {
        policy.validate()?;
        Ok(Self {
            store,
            resolver,
            clock,
            policy,
            refresher: None,
        })
    }

    /// Attach the refresh capability (`OidcLoginFlow` in
    /// production wiring).
    #[must_use]
    pub fn with_refresher(mut self, refresher: Arc<dyn SessionRefresher>) -> Self {
        self.refresher = Some(refresher);
        self
    }

    pub fn policy(&self) -> &SessionPolicy {
        &self.policy
    }

    fn refresh_due_at(&self, now: i64, tokens: &LoginTokens) -> Option<i64> {
        tokens.refresh_token.as_ref()?;
        let base = match tokens.expires_in {
            Some(expires_in) => now.saturating_add(expires_in.min(i64::MAX as u64) as i64),
            None => now.saturating_add(self.policy.idle_ttl_secs),
        };
        Some(base.saturating_sub(self.policy.refresh_skew_secs))
    }

    /// Establish a session for a just-verified login. The principal
    /// and the external identity must be the pair the flow resolved
    /// together, and `provider_id` is the login provider that
    /// verified them (from the consumed transaction); anything else
    /// is refused rather than stored.
    pub async fn start(
        &self,
        principal: &VerifiedPrincipal,
        external: &ExternalIdentity,
        provider_id: &ProviderId,
        tokens: &LoginTokens,
    ) -> Result<StartedSession, AuthnError> {
        if principal.external_identity() != Some(external) {
            return Err(AuthnError::LinkedIdentityMismatch);
        }
        let now = self.clock.now_secs();
        let raw_session_id = format!("{}{}", random_hex(), random_hex());
        let raw_csrf_token = format!("{}{}", random_hex(), random_hex());
        let session_id_hash = hash_state(&raw_session_id);
        let vocabulary_id = LoginSessionId::new(session_id_hash.clone())
            .map_err(|_| AuthnError::InvalidToken(InvalidTokenReason::MissingClaim))?;
        let vocabulary = VocabularyLoginSession::new(vocabulary_id, external.clone(), now);
        let record = LoginSessionRecord {
            vocabulary,
            subject: principal.subject().clone(),
            account: principal.account().clone(),
            groups: principal.groups().clone(),
            attributes: principal.attributes().clone(),
            provider_id: provider_id.clone(),
            last_seen_at_secs: now,
            last_revocation_check_at_secs: now,
            refresh_due_at_secs: self.refresh_due_at(now, tokens),
            refresh_token: tokens.refresh_token.clone(),
            id_token_hint: Some(tokens.id_token.clone()),
            csrf_token_hash: hash_state(&raw_csrf_token),
        };
        self.store.create(record).await?;
        let session_id = SecretText::new(raw_session_id)
            .map_err(|_| AuthnError::InvalidToken(InvalidTokenReason::Malformed))?;
        let csrf_token = SecretText::new(raw_csrf_token)
            .map_err(|_| AuthnError::InvalidToken(InvalidTokenReason::Malformed))?;
        Ok(StartedSession {
            session_id,
            csrf_token,
            subject: principal.subject().clone(),
            account: principal.account().clone(),
            expires_at_secs: now.saturating_add(self.policy.idle_ttl_secs),
            absolute_expires_at_secs: now.saturating_add(self.policy.absolute_ttl_secs),
        })
    }

    async fn load(&self, session_id: &SecretText) -> Result<LoginSessionRecord, SessionError> {
        let hash = hash_state(session_id.expose());
        match self.store.get(&hash).await {
            Ok(Some(record)) => Ok(record),
            Ok(None) => Err(SessionError::Unknown),
            Err(error) => Err(SessionError::unavailable_from(&error)),
        }
    }

    async fn delete_quietly(&self, session_id_hash: &str) {
        // Best-effort: the validation outcome (expired/revoked/…)
        // already denies this request; a store that cannot delete
        // will deny again on the next presentation because expiry
        // and re-checks are re-evaluated per request.
        let _ = self.store.delete(session_id_hash).await;
    }

    async fn validate_inner(
        &self,
        session_id: &SecretText,
    ) -> Result<(ValidatedSession, LoginSessionRecord), SessionError> {
        let mut record = self.load(session_id).await?;
        let now = self.clock.now_secs();
        let absolute_expires = record
            .authenticated_at_secs()
            .saturating_add(self.policy.absolute_ttl_secs);
        let idle_expires = record
            .last_seen_at_secs
            .saturating_add(self.policy.idle_ttl_secs);
        if now > absolute_expires || now > idle_expires {
            self.delete_quietly(record.session_id_hash()).await;
            return Err(SessionError::Expired);
        }
        if record.vocabulary.state() == hodei_authz::RevocationState::Revoked {
            self.delete_quietly(record.session_id_hash()).await;
            return Err(SessionError::Revoked);
        }

        // Refresh when due and possible. A provider that granted no
        // refresh token (or a wiring without a refresher) simply
        // lets the session expire at its bounds.
        let refresh_due = record.refresh_token.is_some()
            && record.refresh_due_at_secs.is_some_and(|due| now >= due);
        if refresh_due && let Some(refresher) = &self.refresher {
            // `refresh_due` already required the token to be present.
            let presented = record
                .refresh_token
                .clone()
                .expect("refresh due implies a stored refresh token");
            match refresher
                .refresh_login(&record.provider_id, &presented)
                .await
            {
                Ok(outcome)
                    if outcome.claims.subject() == record.subject()
                        && outcome.claims.account() == record.account()
                        && outcome.claims.external_identity() == Some(record.external())
                        && outcome.claims.groups() == record.groups()
                        && outcome.claims.attributes() == record.attributes() =>
                {
                    // Rotate: a returned token replaces the presented
                    // one; absence keeps the presented token (some
                    // providers rotate silently only on use).
                    if outcome.tokens.refresh_token.is_some() {
                        record.refresh_token = outcome.tokens.refresh_token.clone();
                    }
                    record.id_token_hint = Some(outcome.tokens.id_token.clone());
                    record.refresh_due_at_secs = self.refresh_due_at(now, &outcome.tokens);
                }
                Ok(_) => {
                    self.delete_quietly(record.session_id_hash()).await;
                    return Err(SessionError::EvidenceChanged);
                }
                Err(_) => {
                    self.delete_quietly(record.session_id_hash()).await;
                    return Err(SessionError::RefreshFailed);
                }
            }
        }

        // Revocation re-check under the declared freshness
        // commitment. Authoritative re-resolves on every request;
        // bounded serves the snapshot inside its window and never
        // beyond it.
        if self
            .policy
            .revocation_check_due(record.last_revocation_check_at_secs, now)
        {
            match self.resolver.resolve(record.external()).await {
                Ok(Some(link)) if record.snapshot_matches(&link) => {
                    record.last_revocation_check_at_secs = now;
                }
                Ok(Some(_)) => {
                    self.delete_quietly(record.session_id_hash()).await;
                    return Err(SessionError::EvidenceChanged);
                }
                Ok(None) => {
                    self.delete_quietly(record.session_id_hash()).await;
                    return Err(SessionError::Revoked);
                }
                Err(error) => return Err(SessionError::unavailable_from(&error)),
            }
        }

        record.last_seen_at_secs = now;
        self.store
            .replace(record.clone())
            .await
            .map_err(|error| SessionError::unavailable_from(&error))?;
        let validated = ValidatedSession {
            subject: record.subject.clone(),
            account: record.account.clone(),
            groups: record.groups.clone(),
            attributes: record.attributes.clone(),
            external: record.external().clone(),
            provider_id: record.provider_id.clone(),
            authenticated_at_secs: record.authenticated_at_secs(),
            expires_at_secs: now.saturating_add(self.policy.idle_ttl_secs),
            absolute_expires_at_secs: absolute_expires,
        };
        Ok((validated, record))
    }

    /// Validate a raw session id (the cookie value): expiry,
    /// due refresh and the declared revocation freshness are all
    /// enforced, and the idle bound slides on success.
    pub async fn validate(
        &self,
        session_id: &SecretText,
    ) -> Result<ValidatedSession, SessionError> {
        Ok(self.validate_inner(session_id).await?.0)
    }

    /// Validate and additionally require the CSRF header value.
    /// This is the gate for every session-cookie mutation in the
    /// web profile; bearer-profile routes never pass through here.
    pub async fn authenticate_mutation(
        &self,
        session_id: &SecretText,
        csrf_presented: Option<&str>,
    ) -> Result<ValidatedSession, SessionError> {
        let (validated, record) = self.validate_inner(session_id).await?;
        let presented = csrf_presented.filter(|value| !value.is_empty());
        let matches = presented.is_some_and(|value| hash_state(value) == record.csrf_token_hash);
        if !matches {
            return Err(SessionError::CsrfMismatch);
        }
        Ok(validated)
    }

    /// Local logout: delete the session record. Returns whether a
    /// record existed. Federated (IdP) logout is a separate,
    /// explicitly requested step — see `federated_logout_url` —
    /// and is never implied by this deletion.
    pub async fn logout(&self, session_id: &SecretText) -> Result<bool, AuthnError> {
        let hash = hash_state(session_id.expose());
        let existed = matches!(self.store.get(&hash).await, Ok(Some(_)));
        self.store.delete(&hash).await?;
        Ok(existed)
    }

    /// Administrative revocation of every session of one subject
    /// (membership loss reported by IAM). Returns how many
    /// sessions were removed.
    pub async fn revoke_all_for_subject(&self, subject: &PrincipalId) -> Result<usize, AuthnError> {
        self.store.delete_all_for_subject(subject.as_str()).await
    }

    /// Build the RP-initiated federated logout URL for a live
    /// session, when the provider advertised an end-session
    /// endpoint. The last `id_token` travels only as the
    /// `id_token_hint` parameter the browser presents to the IdP;
    /// it is never returned by `/me` or logged. Callers combine
    /// this with [`Self::logout`] and must report federated logout
    /// as *requested, not performed* if this returns `None` or the
    /// caller never invoked it.
    pub async fn federated_logout_url(
        &self,
        session_id: &SecretText,
        end_session_endpoint: &str,
        post_logout_redirect_uri: &str,
        client_id: Option<&str>,
    ) -> Result<Option<String>, SessionError> {
        let record = self.load(session_id).await?;
        let separator = if end_session_endpoint.contains('?') {
            "&"
        } else {
            "?"
        };
        let mut url = format!(
            "{end_session_endpoint}{separator}post_logout_redirect_uri={}",
            percent_encode(post_logout_redirect_uri)
        );
        if let Some(hint) = &record.id_token_hint {
            url.push_str(&format!("&id_token_hint={}", percent_encode(hint.expose())));
        }
        if let Some(client_id) = client_id.filter(|value| !value.is_empty()) {
            url.push_str(&format!("&client_id={}", percent_encode(client_id)));
        }
        url.push_str(&format!("&state={}", percent_encode(&random_hex())));
        Ok(Some(url))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hodei_authz::{
        AuthenticationError, Credentials, PrincipalAuthenticator, PrincipalClaims, verify_principal,
    };

    const ISSUER: &str = "https://idp.example.test";
    const T0: i64 = 1_700_000_000;

    #[derive(Default)]
    struct FakeClock {
        now: Mutex<i64>,
    }

    impl FakeClock {
        fn new(now: i64) -> Arc<Self> {
            Arc::new(Self {
                now: Mutex::new(now),
            })
        }

        fn advance(&self, secs: i64) {
            *self.now.lock().unwrap() += secs;
        }
    }

    impl Clock for FakeClock {
        fn now_secs(&self) -> i64 {
            *self.now.lock().unwrap()
        }
    }

    #[derive(Default)]
    struct FakeResolver {
        links: Mutex<HashMap<(String, String), LinkedIdentity>>,
        calls: Mutex<usize>,
        fail: Mutex<bool>,
    }

    impl FakeResolver {
        fn with_alice() -> Arc<Self> {
            let resolver = Arc::new(Self::default());
            resolver.set_link(linked("user-42", alice_subject(), "acme", &["acme-users"]));
            resolver
        }

        fn set_link(&self, link: LinkedIdentity) {
            self.links
                .lock()
                .unwrap()
                .insert((ISSUER.to_string(), external_subject_of(&link)), link);
        }

        fn remove(&self) {
            self.links.lock().unwrap().clear();
        }

        fn set_fail(&self, fail: bool) {
            *self.fail.lock().unwrap() = fail;
        }

        fn calls(&self) -> usize {
            *self.calls.lock().unwrap()
        }
    }

    fn external_subject_of(link: &LinkedIdentity) -> String {
        // Only alice (user-42) and bob (user-7) exist in these tests;
        // the resolver is keyed redundantly so links can be rebuilt
        // closed over the external identity they answer for.
        if link.subject.as_str().ends_with("/alice") {
            "user-42".to_string()
        } else {
            "user-7".to_string()
        }
    }

    #[async_trait]
    impl IdentityLinkResolver for FakeResolver {
        async fn resolve(
            &self,
            external: &ExternalIdentity,
        ) -> Result<Option<LinkedIdentity>, AuthnError> {
            *self.calls.lock().unwrap() += 1;
            if *self.fail.lock().unwrap() {
                return Err(AuthnError::ProviderUnavailable(
                    "identity provider unavailable",
                ));
            }
            let key = (
                external.issuer().to_string(),
                external.subject().as_str().to_string(),
            );
            Ok(self.links.lock().unwrap().get(&key).cloned())
        }
    }

    struct FakeRefresher {
        outcomes: Mutex<HashMap<String, (PrincipalClaims, LoginTokens)>>,
        presented: Mutex<Vec<String>>,
    }

    impl FakeRefresher {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                outcomes: Mutex::new(HashMap::new()),
                presented: Mutex::new(Vec::new()),
            })
        }

        fn grant(&self, presented: &str, claims: PrincipalClaims, tokens: LoginTokens) {
            self.outcomes
                .lock()
                .unwrap()
                .insert(presented.to_string(), (claims, tokens));
        }

        fn presented(&self) -> Vec<String> {
            self.presented.lock().unwrap().clone()
        }
    }

    #[async_trait]
    impl SessionRefresher for FakeRefresher {
        async fn refresh_login(
            &self,
            _provider_id: &ProviderId,
            refresh_token: &SecretText,
        ) -> Result<LoginOutcome, AuthnError> {
            self.presented
                .lock()
                .unwrap()
                .push(refresh_token.expose().to_string());
            match self.outcomes.lock().unwrap().get(refresh_token.expose()) {
                Some((claims, tokens)) => Ok(LoginOutcome {
                    claims: claims.clone(),
                    tokens: tokens.clone(),
                }),
                None => Err(AuthnError::CodeExchangeFailed),
            }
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

    fn alice_subject() -> PrincipalId {
        PrincipalId::new("hrn:hodei:iam::acme:User/alice").unwrap()
    }

    fn bob_subject() -> PrincipalId {
        PrincipalId::new("hrn:hodei:iam::acme:User/bob").unwrap()
    }

    fn external_for(external_subject: &str) -> ExternalIdentity {
        ExternalIdentity::new(ISSUER, PrincipalId::new(external_subject).unwrap()).unwrap()
    }

    fn linked(
        external_subject: &str,
        subject: PrincipalId,
        account: &str,
        groups: &[&str],
    ) -> LinkedIdentity {
        let _ = external_subject;
        LinkedIdentity {
            subject,
            account: AccountId::new(account).unwrap(),
            groups: groups
                .iter()
                .map(|group| GroupId::new(*group).unwrap())
                .collect(),
            attributes: Attributes::new(),
        }
    }

    fn claims_for(
        external_subject: &str,
        subject: PrincipalId,
        account: &str,
        groups: &[&str],
    ) -> PrincipalClaims {
        PrincipalClaims::new(subject, AccountId::new(account).unwrap())
            .with_groups(groups.iter().map(|group| GroupId::new(*group).unwrap()))
            .with_external_identity(external_for(external_subject))
    }

    fn alice_claims() -> PrincipalClaims {
        claims_for("user-42", alice_subject(), "acme", &["acme-users"])
    }

    async fn verify(claims: PrincipalClaims) -> VerifiedPrincipal {
        verify_principal(&ClaimsAuth(claims), &Credentials::bearer("test"))
            .await
            .expect("verified principal")
    }

    fn tokens() -> LoginTokens {
        LoginTokens {
            id_token: SecretText::new("id-token-1").unwrap(),
            access_token: Some(SecretText::new("access-1").unwrap()),
            refresh_token: Some(SecretText::new("refresh-1").unwrap()),
            expires_in: Some(3600),
        }
    }

    fn provider() -> ProviderId {
        ProviderId::new("oidc").unwrap()
    }

    struct Harness {
        clock: Arc<FakeClock>,
        resolver: Arc<FakeResolver>,
        store: Arc<InMemorySessionStore>,
        service: SessionService,
    }

    fn harness(policy: SessionPolicy) -> Harness {
        let clock = FakeClock::new(T0);
        let resolver = FakeResolver::with_alice();
        let store = Arc::new(InMemorySessionStore::new(clock.clone(), policy));
        let service = SessionService::new(store.clone(), resolver.clone(), clock.clone(), policy)
            .expect("valid policy");
        Harness {
            clock,
            resolver,
            store,
            service,
        }
    }

    async fn alice_session(harness: &Harness, tokens: &LoginTokens) -> StartedSession {
        let principal = verify(alice_claims()).await;
        harness
            .service
            .start(&principal, &external_for("user-42"), &provider(), tokens)
            .await
            .expect("session started")
    }

    #[test]
    fn policy_bounds_are_finite_and_validated() {
        assert!(SessionPolicy::default().validate().is_ok());
        let zero_idle = SessionPolicy {
            idle_ttl_secs: 0,
            ..SessionPolicy::default()
        };
        assert!(zero_idle.validate().is_err());
        let huge_idle = SessionPolicy {
            idle_ttl_secs: MAX_IDLE_TTL_SECS + 1,
            absolute_ttl_secs: MAX_ABSOLUTE_TTL_SECS,
            ..SessionPolicy::default()
        };
        assert!(huge_idle.validate().is_err());
        let short_absolute = SessionPolicy {
            absolute_ttl_secs: SessionPolicy::default().idle_ttl_secs - 1,
            ..SessionPolicy::default()
        };
        assert!(short_absolute.validate().is_err());
        let wild_skew = SessionPolicy {
            refresh_skew_secs: SessionPolicy::default().idle_ttl_secs + 1,
            ..SessionPolicy::default()
        };
        assert!(wild_skew.validate().is_err());
        let bounded = SessionPolicy {
            freshness: FreshnessPolicy::bounded(FreshnessProfile::CentralService, 30).unwrap(),
            ..SessionPolicy::default()
        };
        assert!(bounded.validate().is_ok());
        // The service refuses an invalid policy at construction.
        let clock = FakeClock::new(T0);
        let store = Arc::new(InMemorySessionStore::new(clock.clone(), zero_idle));
        assert!(SessionService::new(store, FakeResolver::with_alice(), clock, zero_idle).is_err());
    }

    #[tokio::test]
    async fn authoritative_rechecks_every_request_even_in_the_same_second() {
        let harness = harness(SessionPolicy::default());
        let started = alice_session(&harness, &tokens()).await;
        assert_eq!(harness.resolver.calls(), 0, "start does not resolve");
        let validated = harness
            .service
            .validate(started.session_id())
            .await
            .expect("valid");
        assert_eq!(validated.subject(), &alice_subject());
        assert_eq!(validated.account().as_str(), "acme");
        assert_eq!(harness.resolver.calls(), 1);
        harness
            .service
            .validate(started.session_id())
            .await
            .expect("still valid");
        assert_eq!(
            harness.resolver.calls(),
            2,
            "authoritative freshness re-resolves per request"
        );
    }

    #[tokio::test]
    async fn idle_bound_slides_but_expiry_deletes_the_record() {
        let policy = SessionPolicy {
            idle_ttl_secs: 100,
            absolute_ttl_secs: 1000,
            refresh_skew_secs: 10,
            ..SessionPolicy::default()
        };
        let harness = harness(policy);
        let started = alice_session(&harness, &tokens()).await;
        harness.clock.advance(50);
        harness
            .service
            .validate(started.session_id())
            .await
            .expect("inside idle bound");
        harness.clock.advance(60); // 110 since login, 60 since slide
        harness
            .service
            .validate(started.session_id())
            .await
            .expect("slide kept it alive");
        harness.clock.advance(101);
        assert_eq!(
            harness.service.validate(started.session_id()).await,
            Err(SessionError::Expired)
        );
        assert_eq!(
            harness.service.validate(started.session_id()).await,
            Err(SessionError::Unknown),
            "expired record is deleted, not tombstoned"
        );
    }

    #[tokio::test]
    async fn absolute_bound_is_never_extended_by_activity() {
        let policy = SessionPolicy {
            idle_ttl_secs: 100,
            absolute_ttl_secs: 150,
            refresh_skew_secs: 10,
            ..SessionPolicy::default()
        };
        let harness = harness(policy);
        let started = alice_session(&harness, &tokens()).await;
        harness.clock.advance(90);
        harness
            .service
            .validate(started.session_id())
            .await
            .expect("active inside absolute bound");
        harness.clock.advance(90); // 180 > 150 absolute, idle slid at 90
        assert_eq!(
            harness.service.validate(started.session_id()).await,
            Err(SessionError::Expired)
        );
    }

    #[tokio::test]
    async fn withdrawn_link_revokes_immediately_under_authoritative() {
        let harness = harness(SessionPolicy::default());
        let started = alice_session(&harness, &tokens()).await;
        harness
            .service
            .validate(started.session_id())
            .await
            .expect("valid before withdrawal");
        harness.resolver.remove();
        assert_eq!(
            harness.service.validate(started.session_id()).await,
            Err(SessionError::Revoked)
        );
        assert_eq!(
            harness.service.validate(started.session_id()).await,
            Err(SessionError::Unknown)
        );
    }

    #[tokio::test]
    async fn changed_evidence_invalidates_the_session() {
        let harness = harness(SessionPolicy::default());
        let started = alice_session(&harness, &tokens()).await;
        harness.resolver.set_link(linked(
            "user-42",
            alice_subject(),
            "acme",
            &["acme-users", "acme-admins"],
        ));
        assert_eq!(
            harness.service.validate(started.session_id()).await,
            Err(SessionError::EvidenceChanged)
        );
        assert_eq!(
            harness.service.validate(started.session_id()).await,
            Err(SessionError::Unknown)
        );
    }

    #[tokio::test]
    async fn bounded_freshness_serves_snapshot_inside_its_window_only() {
        let policy = SessionPolicy {
            freshness: FreshnessPolicy::bounded(FreshnessProfile::CentralService, 60).unwrap(),
            ..SessionPolicy::default()
        };
        let harness = harness(policy);
        let started = alice_session(&harness, &tokens()).await;
        harness
            .service
            .validate(started.session_id())
            .await
            .expect("valid at issue");
        assert_eq!(harness.resolver.calls(), 0, "inside the bound: no re-check");
        harness.resolver.remove();
        harness.clock.advance(30);
        harness
            .service
            .validate(started.session_id())
            .await
            .expect("inside the declared bound the snapshot still serves");
        assert_eq!(harness.resolver.calls(), 0);
        harness.clock.advance(31); // 61s after the last check
        assert_eq!(
            harness.service.validate(started.session_id()).await,
            Err(SessionError::Revoked),
            "past the bound the withdrawal is honoured"
        );
        assert_eq!(harness.resolver.calls(), 1);
    }

    #[tokio::test]
    async fn resolver_outage_denies_without_deleting_the_session() {
        let harness = harness(SessionPolicy::default());
        let started = alice_session(&harness, &tokens()).await;
        harness.resolver.set_fail(true);
        assert!(matches!(
            harness.service.validate(started.session_id()).await,
            Err(SessionError::Unavailable(_))
        ));
        harness.resolver.set_fail(false);
        harness
            .service
            .validate(started.session_id())
            .await
            .expect("session survived the outage");
    }

    fn refreshed_tokens() -> LoginTokens {
        LoginTokens {
            id_token: SecretText::new("id-token-2").unwrap(),
            access_token: None,
            refresh_token: Some(SecretText::new("refresh-2").unwrap()),
            expires_in: Some(120),
        }
    }

    #[tokio::test]
    async fn due_refresh_rotates_the_token_and_keeps_the_absolute_bound() {
        let policy = SessionPolicy {
            idle_ttl_secs: 3600,
            absolute_ttl_secs: 7200,
            refresh_skew_secs: 60,
            ..SessionPolicy::default()
        };
        let harness = harness(policy);
        let refresher = FakeRefresher::new();
        refresher.grant("refresh-1", alice_claims(), refreshed_tokens());
        refresher.grant("refresh-2", alice_claims(), refreshed_tokens());
        let service = SessionService::new(
            harness.store.clone(),
            harness.resolver.clone(),
            harness.clock.clone(),
            policy,
        )
        .expect("valid policy")
        .with_refresher(refresher.clone());
        let short_lived = LoginTokens {
            expires_in: Some(120),
            ..tokens()
        };
        let principal = verify(alice_claims()).await;
        let started = service
            .start(
                &principal,
                &external_for("user-42"),
                &provider(),
                &short_lived,
            )
            .await
            .expect("started");
        // Due at T0+60 (120 - 60 skew).
        harness.clock.advance(59);
        service
            .validate(started.session_id())
            .await
            .expect("not yet due");
        assert!(refresher.presented().is_empty());
        harness.clock.advance(1); // T0+60: due
        service
            .validate(started.session_id())
            .await
            .expect("refresh extends the session");
        assert_eq!(refresher.presented(), vec!["refresh-1".to_string()]);
        harness.clock.advance(61); // second rotation due (refreshed at +60, due +120)
        service
            .validate(started.session_id())
            .await
            .expect("second refresh");
        assert_eq!(
            refresher.presented(),
            vec!["refresh-1".to_string(), "refresh-2".to_string()],
            "the rotated token is what gets presented next"
        );
        // Absolute bound (T0+7200) still caps everything.
        harness.clock.advance(7200);
        assert_eq!(
            service.validate(started.session_id()).await,
            Err(SessionError::Expired)
        );
    }

    #[tokio::test]
    async fn failed_refresh_deletes_the_session_fail_closed() {
        let policy = SessionPolicy {
            idle_ttl_secs: 3600,
            absolute_ttl_secs: 7200,
            refresh_skew_secs: 60,
            ..SessionPolicy::default()
        };
        let harness = harness(policy);
        let refresher = FakeRefresher::new(); // grants nothing
        let service = SessionService::new(
            harness.store.clone(),
            harness.resolver.clone(),
            harness.clock.clone(),
            policy,
        )
        .expect("valid policy")
        .with_refresher(refresher);
        let short_lived = LoginTokens {
            expires_in: Some(120),
            ..tokens()
        };
        let principal = verify(alice_claims()).await;
        let started = service
            .start(
                &principal,
                &external_for("user-42"),
                &provider(),
                &short_lived,
            )
            .await
            .expect("started");
        harness.clock.advance(61);
        assert_eq!(
            service.validate(started.session_id()).await,
            Err(SessionError::RefreshFailed)
        );
        assert_eq!(
            service.validate(started.session_id()).await,
            Err(SessionError::Unknown)
        );
    }

    #[tokio::test]
    async fn refresh_with_changed_evidence_denies() {
        let policy = SessionPolicy {
            refresh_skew_secs: 60,
            ..SessionPolicy::default()
        };
        let harness = harness(policy);
        let refresher = FakeRefresher::new();
        refresher.grant(
            "refresh-1",
            claims_for("user-42", alice_subject(), "acme", &["other-group"]),
            refreshed_tokens(),
        );
        let service = SessionService::new(
            harness.store.clone(),
            harness.resolver.clone(),
            harness.clock.clone(),
            policy,
        )
        .expect("valid policy")
        .with_refresher(refresher);
        let short_lived = LoginTokens {
            expires_in: Some(120),
            ..tokens()
        };
        let principal = verify(alice_claims()).await;
        let started = service
            .start(
                &principal,
                &external_for("user-42"),
                &provider(),
                &short_lived,
            )
            .await
            .expect("started");
        harness.clock.advance(61);
        assert_eq!(
            service.validate(started.session_id()).await,
            Err(SessionError::EvidenceChanged)
        );
    }

    #[tokio::test]
    async fn without_a_refresh_token_nothing_is_refreshed() {
        let harness = harness(SessionPolicy::default());
        let refresher = FakeRefresher::new();
        let service = SessionService::new(
            harness.store.clone(),
            harness.resolver.clone(),
            harness.clock.clone(),
            SessionPolicy::default(),
        )
        .expect("valid policy")
        .with_refresher(refresher.clone());
        let no_refresh = LoginTokens {
            refresh_token: None,
            expires_in: Some(10),
            ..tokens()
        };
        let principal = verify(alice_claims()).await;
        let started = service
            .start(
                &principal,
                &external_for("user-42"),
                &provider(),
                &no_refresh,
            )
            .await
            .expect("started");
        harness.clock.advance(30); // past token expiry, inside idle bound
        service
            .validate(started.session_id())
            .await
            .expect("session outlives token expiry on its idle bound");
        assert!(
            refresher.presented().is_empty(),
            "no refresh token was ever granted or presented"
        );
    }

    #[tokio::test]
    async fn csrf_gate_protects_mutations_and_spares_the_session() {
        let harness = harness(SessionPolicy::default());
        let started = alice_session(&harness, &tokens()).await;
        assert_eq!(
            harness
                .service
                .authenticate_mutation(started.session_id(), None)
                .await,
            Err(SessionError::CsrfMismatch)
        );
        assert_eq!(
            harness
                .service
                .authenticate_mutation(started.session_id(), Some("wrong-token"))
                .await,
            Err(SessionError::CsrfMismatch)
        );
        harness
            .service
            .validate(started.session_id())
            .await
            .expect("the session survived both CSRF failures");
        harness
            .service
            .authenticate_mutation(started.session_id(), Some(started.csrf_token().expose()))
            .await
            .expect("correct token passes");
    }

    #[tokio::test]
    async fn logout_deletes_and_replay_finds_nothing() {
        let harness = harness(SessionPolicy::default());
        let started = alice_session(&harness, &tokens()).await;
        assert!(
            harness
                .service
                .logout(started.session_id())
                .await
                .expect("logout")
        );
        assert_eq!(
            harness.service.validate(started.session_id()).await,
            Err(SessionError::Unknown)
        );
        assert!(
            !harness
                .service
                .logout(started.session_id())
                .await
                .expect("second logout"),
            "replayed logout finds no record"
        );
    }

    #[tokio::test]
    async fn revoke_all_for_subject_only_touches_that_subject() {
        let harness = harness(SessionPolicy::default());
        let first = alice_session(&harness, &tokens()).await;
        let second = alice_session(&harness, &tokens()).await;
        harness
            .resolver
            .set_link(linked("user-7", bob_subject(), "acme", &["acme-users"]));
        let bob_principal =
            verify(claims_for("user-7", bob_subject(), "acme", &["acme-users"])).await;
        let bob = harness
            .service
            .start(
                &bob_principal,
                &external_for("user-7"),
                &provider(),
                &tokens(),
            )
            .await
            .expect("bob started");
        assert_eq!(
            harness
                .service
                .revoke_all_for_subject(&alice_subject())
                .await
                .expect("revoke all"),
            2
        );
        assert_eq!(
            harness.service.validate(first.session_id()).await,
            Err(SessionError::Unknown)
        );
        assert_eq!(
            harness.service.validate(second.session_id()).await,
            Err(SessionError::Unknown)
        );
        harness
            .service
            .validate(bob.session_id())
            .await
            .expect("bob is untouched");
    }

    #[tokio::test]
    async fn start_refuses_a_principal_external_mismatch() {
        let harness = harness(SessionPolicy::default());
        let principal = verify(alice_claims()).await;
        let error = harness
            .service
            .start(&principal, &external_for("user-7"), &provider(), &tokens())
            .await
            .expect_err("mismatched pair must not be stored");
        assert_eq!(error, AuthnError::LinkedIdentityMismatch);
    }

    #[tokio::test]
    async fn federated_url_carries_hint_and_return_params_only() {
        let harness = harness(SessionPolicy::default());
        let started = alice_session(&harness, &tokens()).await;
        let url = harness
            .service
            .federated_logout_url(
                started.session_id(),
                "https://idp.example.test/endsession",
                "https://app.example.test/",
                Some("hodei-web"),
            )
            .await
            .expect("url builds")
            .expect("endpoint given");
        assert!(
            url.starts_with("https://idp.example.test/endsession?"),
            "{url}"
        );
        assert!(url.contains("id_token_hint=id-token-1"), "{url}");
        assert!(url.contains("client_id=hodei-web"), "{url}");
        assert!(url.contains("post_logout_redirect_uri="), "{url}");
        assert!(url.contains("state="), "{url}");
        assert!(
            !url.contains("refresh-1"),
            "refresh material never travels: {url}"
        );
    }

    #[tokio::test]
    async fn secrets_never_reach_debug_output() {
        let harness = harness(SessionPolicy::default());
        let started = alice_session(&harness, &tokens()).await;
        let raw_id = started.session_id().expose().to_string();
        let raw_csrf = started.csrf_token().expose().to_string();
        let record = harness
            .store
            .get(&hash_state(&raw_id))
            .await
            .expect("store read")
            .expect("record stored under the hash");
        assert_eq!(record.session_id_hash(), hash_state(&raw_id));
        assert_ne!(record.session_id_hash(), raw_id);
        for rendered in [
            format!("{record:?}"),
            format!("{started:?}"),
            format!("{:?}", tokens()),
        ] {
            assert!(!rendered.contains(&raw_id), "{rendered}");
            assert!(!rendered.contains(&raw_csrf), "{rendered}");
            assert!(!rendered.contains("refresh-1"), "{rendered}");
            assert!(!rendered.contains("id-token-1"), "{rendered}");
        }
    }

    #[tokio::test]
    async fn a_full_store_refuses_new_sessions() {
        let clock = FakeClock::new(T0);
        let store = Arc::new(InMemorySessionStore::with_max_entries(
            clock.clone(),
            SessionPolicy::default(),
            1,
        ));
        let service = SessionService::new(
            store,
            FakeResolver::with_alice(),
            clock,
            SessionPolicy::default(),
        )
        .expect("valid policy");
        let principal = verify(alice_claims()).await;
        service
            .start(&principal, &external_for("user-42"), &provider(), &tokens())
            .await
            .expect("first fits");
        let error = service
            .start(&principal, &external_for("user-42"), &provider(), &tokens())
            .await
            .expect_err("second exceeds the bound");
        assert_eq!(
            error,
            AuthnError::ProviderUnavailable("login session store is full")
        );
    }
}
