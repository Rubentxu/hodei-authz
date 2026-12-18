//! Unified vocabulary: who is authoritative for each datum, and the pure
//! types that name account, resource generation, external identity, caller,
//! actor, subject, effective role, sessions and policy bindings.
//!
//! Changing who hosts a capability (embedded library vs remote service)
//! must not change what these names mean or who may assert each datum. The
//! authority table below is the contract: every datum in an authorization
//! context has exactly one authorized source, and data supplied by the
//! invoking client is never an authority for itself.

use std::fmt;
use std::num::NonZeroU64;

use hodei_hrn::Hrn;
use serde::{Deserialize, Deserializer, Serialize, de};

use crate::decision::IndeterminateReason;
use crate::model::{ModelError, PrincipalId, ResourceRef};

/// The only module allowed to assert a datum. A datum whose source is the
/// invoking client has no variant here by design.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DataAuthority {
    /// Login evidence and external identity links, verified against a
    /// configured issuer/audience by the authentication module.
    AuthenticationProvider,
    /// People/workloads, issuer-subject links, memberships, groups, roles,
    /// assignments and temporary grants.
    Iam,
    /// The service that owns the resource: its account, type, tags and
    /// generation counter.
    ResourceOwner,
    /// Policy documents, schemas, revisions and resource policy bindings.
    Policies,
    /// The calling workload's own credential (channel/call credentials),
    /// which identifies the caller, never the subject.
    WorkloadCredential,
    /// The business result, asserted only by the use case that ran.
    ProductUseCase,
    /// Construction of the verified context itself, through
    /// `crate::ports::verify_principal`.
    Authorization,
}

/// One datum that can appear in or around a verified context.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ContextDatum {
    ExternalIdentity,
    Subject,
    Account,
    Groups,
    Attributes,
    Caller,
    Actor,
    EffectiveRole,
    LoginSession,
    RoleSession,
    ResourceAccount,
    ResourceAttributes,
    ResourceGeneration,
    PolicyRevision,
    PolicyBinding,
    BusinessResult,
}

/// The authorized source for each datum of the context.
///
/// This table is part of the versioned contract: moving a capability from
/// an embedded library to a remote service changes the transport, never
/// this mapping. In particular, attributes are never trusted because a
/// client sent them; they are resolved from their owner's port.
#[must_use]
pub fn authority_for(datum: ContextDatum) -> DataAuthority {
    use ContextDatum as D;
    use DataAuthority as A;
    match datum {
        D::ExternalIdentity | D::LoginSession => A::AuthenticationProvider,
        D::Subject | D::Account | D::Groups | D::Actor | D::EffectiveRole | D::RoleSession => {
            A::Iam
        }
        D::ResourceAccount | D::ResourceAttributes | D::ResourceGeneration => A::ResourceOwner,
        D::PolicyRevision | D::PolicyBinding => A::Policies,
        D::Caller => A::WorkloadCredential,
        D::Attributes => A::Iam,
        D::BusinessResult => A::ProductUseCase,
    }
}

/// An external identity: the `(issuer, subject)` pair an identity provider
/// asserts and IAM links to an internal principal.
///
/// The issuer is part of the identity: the same subject string from two
/// issuers is two external identities, never one.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ExternalIdentity {
    issuer: String,
    subject: PrincipalId,
}

impl ExternalIdentity {
    pub fn new(issuer: impl Into<String>, subject: PrincipalId) -> Result<Self, ModelError> {
        let issuer = issuer.into();
        if issuer.is_empty()
            || issuer.len() > 512
            || !issuer.is_ascii()
            || issuer.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(ModelError::InvalidIdentifier("issuer"));
        }
        Ok(Self { issuer, subject })
    }

    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    pub fn subject(&self) -> &PrincipalId {
        &self.subject
    }
}

fn identifier_newtype(
    name: &'static str,
    value: String,
    max_len: usize,
) -> Result<String, ModelError> {
    if value.is_empty()
        || value.len() > max_len
        || !value.is_ascii()
        || value.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(ModelError::InvalidIdentifier(name));
    }
    Ok(value)
}

/// Identity of the calling workload (the caller), asserted by its own
/// credential. The caller is not the subject and cannot choose the subject,
/// account or store it asks about.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CallerId(String);

impl CallerId {
    pub fn new(value: impl Into<String>) -> Result<Self, ModelError> {
        Ok(Self(identifier_newtype("caller", value.into(), 512)?))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for CallerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A role as actually assumed for this request, after trust and session
/// limits were applied by IAM. It is not "any role ever assigned".
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RoleId(String);

impl RoleId {
    pub fn new(value: impl Into<String>) -> Result<Self, ModelError> {
        Ok(Self(identifier_newtype("role", value.into(), 128)?))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for RoleId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Identifier of an authentication session. Owned by the authentication
/// module, which also owns its evidence and renewal.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct LoginSessionId(String);

impl LoginSessionId {
    pub fn new(value: impl Into<String>) -> Result<Self, ModelError> {
        Ok(Self(identifier_newtype(
            "login session",
            value.into(),
            128,
        )?))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Identifier of a temporary role-assumption session. Owned by IAM, which
/// owns its trust, limits, validity and revocation.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RoleSessionId(String);

impl RoleSessionId {
    pub fn new(value: impl Into<String>) -> Result<Self, ModelError> {
        Ok(Self(identifier_newtype("role session", value.into(), 128)?))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Whether a session or grant is still usable. Revocation is independent
/// of expiry: a revoked session is dead even inside its validity window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RevocationState {
    Active,
    Revoked,
}

/// An authentication session: who logged in, through which external
/// identity, and since when. It proves the subject; it grants nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginSession {
    id: LoginSessionId,
    external_identity: ExternalIdentity,
    issued_at_secs: i64,
    state: RevocationState,
}

impl LoginSession {
    pub fn new(
        id: LoginSessionId,
        external_identity: ExternalIdentity,
        issued_at_secs: i64,
    ) -> Self {
        Self {
            id,
            external_identity,
            issued_at_secs,
            state: RevocationState::Active,
        }
    }

    /// Revoke this session. Irreversible: a fresh login is a new session.
    #[must_use]
    pub fn revoke(mut self) -> Self {
        self.state = RevocationState::Revoked;
        self
    }

    pub fn id(&self) -> &LoginSessionId {
        &self.id
    }

    pub fn external_identity(&self) -> &ExternalIdentity {
        &self.external_identity
    }

    pub fn issued_at_secs(&self) -> i64 {
        self.issued_at_secs
    }

    pub fn state(&self) -> RevocationState {
        self.state
    }

    /// Whether this session can be relied on at `now_secs` under `policy`.
    pub fn check(
        &self,
        now_secs: i64,
        policy: &FreshnessPolicy,
    ) -> Result<(), IndeterminateReason> {
        check_usable(self.state, self.issued_at_secs, now_secs, policy)
    }
}

/// A role session: a temporary, revocable grant to act with an effective
/// role. Distinct from the login session that proved the subject.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleSession {
    id: RoleSessionId,
    subject: PrincipalId,
    effective_role: RoleId,
    issued_at_secs: i64,
    state: RevocationState,
}

impl RoleSession {
    pub fn new(
        id: RoleSessionId,
        subject: PrincipalId,
        effective_role: RoleId,
        issued_at_secs: i64,
    ) -> Self {
        Self {
            id,
            subject,
            effective_role,
            issued_at_secs,
            state: RevocationState::Active,
        }
    }

    /// Revoke this grant. Irreversible: assuming the role again is a new
    /// role session with new limits.
    #[must_use]
    pub fn revoke(mut self) -> Self {
        self.state = RevocationState::Revoked;
        self
    }

    pub fn id(&self) -> &RoleSessionId {
        &self.id
    }

    pub fn subject(&self) -> &PrincipalId {
        &self.subject
    }

    pub fn effective_role(&self) -> &RoleId {
        &self.effective_role
    }

    pub fn issued_at_secs(&self) -> i64 {
        self.issued_at_secs
    }

    pub fn state(&self) -> RevocationState {
        self.state
    }

    /// Whether this grant can be relied on at `now_secs` under `policy`.
    pub fn check(
        &self,
        now_secs: i64,
        policy: &FreshnessPolicy,
    ) -> Result<(), IndeterminateReason> {
        check_usable(self.state, self.issued_at_secs, now_secs, policy)
    }
}

/// Freshness/revocation guarantee a deployment profile can actually make.
///
/// A signature proves provenance, not recency: each profile declares how
/// old the facts behind a decision may be, and stale facts block access
/// (as `Indeterminate`) instead of silently authorizing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum FreshnessProfile {
    /// Standalone authoritative: decisions evaluate current local state.
    /// Facts must be current (maximum age zero at decision time).
    AuthoritativeLocal,
    /// Central service: the service checks current revisions and bounds
    /// consumer caches. A positive, finite bound is required.
    CentralService,
    /// Disconnected local projection: only the declared staleness margin
    /// is accepted. The projection cannot promise to know revocations that
    /// have not arrived, and must say so through this bound.
    DisconnectedProjection,
}

/// A declared freshness bound for one profile. Times are caller-supplied
/// unix seconds so the core stays clock-free and tests can control time.
///
/// Deserialization applies the same rule as the constructors: the
/// authoritative profile carries no staleness margin, and every other
/// profile requires a positive bound. A serialized shape that
/// [`Self::bounded`] would reject is rejected here too, so persisted or
/// received configuration cannot smuggle an unbounded or contradictory
/// freshness policy past validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct FreshnessPolicy {
    profile: FreshnessProfile,
    max_age_secs: i64,
}

impl FreshnessPolicy {
    /// Authoritative local evaluation: no staleness is accepted.
    #[must_use]
    pub fn authoritative() -> Self {
        Self {
            profile: FreshnessProfile::AuthoritativeLocal,
            max_age_secs: 0,
        }
    }

    /// A named profile with an explicit positive bound.
    pub fn bounded(profile: FreshnessProfile, max_age_secs: i64) -> Result<Self, ModelError> {
        if profile == FreshnessProfile::AuthoritativeLocal || max_age_secs <= 0 {
            return Err(ModelError::InvalidIdentifier("freshness bound"));
        }
        Ok(Self {
            profile,
            max_age_secs,
        })
    }

    /// Build from parts already in hand (deserialization), applying the
    /// profile rule: authoritative means exactly zero margin; any other
    /// profile must declare a positive bound.
    fn from_parts(profile: FreshnessProfile, max_age_secs: i64) -> Result<Self, ModelError> {
        let valid = match profile {
            FreshnessProfile::AuthoritativeLocal => max_age_secs == 0,
            _ => max_age_secs > 0,
        };
        if !valid {
            return Err(ModelError::InvalidIdentifier("freshness bound"));
        }
        Ok(Self {
            profile,
            max_age_secs,
        })
    }

    pub fn profile(&self) -> FreshnessProfile {
        self.profile
    }

    pub fn max_age_secs(&self) -> i64 {
        self.max_age_secs
    }

    /// Whether facts issued at `issued_at_secs` may be relied on at
    /// `now_secs`. Future timestamps are not fresh: a clock that claims
    /// the future has not produced trustworthy evidence.
    #[must_use]
    pub fn is_fresh(&self, issued_at_secs: i64, now_secs: i64) -> bool {
        let age = now_secs.saturating_sub(issued_at_secs);
        (0..=self.max_age_secs).contains(&age)
    }

    /// `Ok` when fresh, otherwise the indeterminate cause that blocks.
    pub fn check(&self, issued_at_secs: i64, now_secs: i64) -> Result<(), IndeterminateReason> {
        if self.is_fresh(issued_at_secs, now_secs) {
            Ok(())
        } else {
            Err(IndeterminateReason::StaleFacts)
        }
    }
}

impl<'de> Deserialize<'de> for FreshnessPolicy {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Raw {
            profile: FreshnessProfile,
            max_age_secs: i64,
        }

        let raw = Raw::deserialize(deserializer)?;
        Self::from_parts(raw.profile, raw.max_age_secs).map_err(de::Error::custom)
    }
}

/// Shared usability rule for sessions and grants: revoked is dead at any
/// age; otherwise the freshness bound decides.
fn check_usable(
    state: RevocationState,
    issued_at_secs: i64,
    now_secs: i64,
    policy: &FreshnessPolicy,
) -> Result<(), IndeterminateReason> {
    if state == RevocationState::Revoked {
        return Err(IndeterminateReason::Revoked);
    }
    policy.check(issued_at_secs, now_secs)
}

/// Monotonic generation of one resource HRN, assigned by its owner.
///
/// Retiring and recreating the same HRN produces a new generation. Zero is
/// reserved and never assigned, so "no generation recorded" cannot be
/// confused with a real generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ResourceGeneration(NonZeroU64);

impl ResourceGeneration {
    pub fn new(value: u64) -> Result<Self, ModelError> {
        NonZeroU64::new(value)
            .map(Self)
            .ok_or(ModelError::InvalidIdentifier("resource generation"))
    }

    pub fn get(&self) -> u64 {
        self.0.get()
    }

    /// The next generation after this one, or `None` on overflow (the
    /// resource must not be recreated under a wrapped counter).
    #[must_use]
    pub fn successor(&self) -> Option<Self> {
        self.0
            .get()
            .checked_add(1)
            .and_then(|next| Self::new(next).ok())
    }
}

/// Identifier of the authority instance that owns a binding or datum.
/// The kind of authority is [`DataAuthority`]; this names the instance
/// (for example which policies store) so ownership is auditable.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AuthorityId(String);

impl AuthorityId {
    pub fn new(value: impl Into<String>) -> Result<Self, ModelError> {
        Ok(Self(identifier_newtype("authority", value.into(), 128)?))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for AuthorityId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Identifier of a policy document, owned by the policies module.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PolicyId(String);

impl PolicyId {
    pub fn new(value: impl Into<String>) -> Result<Self, ModelError> {
        Ok(Self(identifier_newtype("policy", value.into(), 256)?))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Published revision of a policy document. Zero is reserved: an
/// unpublished draft has no revision and grants nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PolicyRevision(NonZeroU64);

impl PolicyRevision {
    pub fn new(value: u64) -> Result<Self, ModelError> {
        NonZeroU64::new(value)
            .map(Self)
            .ok_or(ModelError::InvalidIdentifier("policy revision"))
    }

    pub fn get(&self) -> u64 {
        self.0.get()
    }
}

/// Lifecycle state of a [`PolicyBinding`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PolicyBindingState {
    Active,
    /// Retired bindings never apply again. Recreating the resource or the
    /// binding is a new binding object with explicit ownership.
    Retired,
}

/// Association between one policy revision and one resource generation.
///
/// Owned by the policies module ([`authority_for`]`(PolicyBinding)`): it
/// records which authority bound the policy, to which HRN, at which
/// generation, and at which published revision. Lifecycle rules:
///
/// - Retiring the resource invalidates the association for that
///   generation: [`applies_to_resource`](Self::applies_to_resource) is
///   false for any later generation of the same HRN.
/// - Recreating the same HRN does not resurrect it: a new generation
///   needs a new binding decision.
/// - A retired binding never applies, even to its own generation.
///
/// Resource bindings are not IAM memberships: they never, by themselves,
/// make someone a member of anything.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyBinding {
    owner: AuthorityId,
    resource: Hrn,
    generation: ResourceGeneration,
    policy: PolicyId,
    policy_revision: PolicyRevision,
    state: PolicyBindingState,
}

impl PolicyBinding {
    pub fn new(
        owner: AuthorityId,
        resource: Hrn,
        generation: ResourceGeneration,
        policy: PolicyId,
        policy_revision: PolicyRevision,
    ) -> Self {
        Self {
            owner,
            resource,
            generation,
            policy,
            policy_revision,
            state: PolicyBindingState::Active,
        }
    }

    /// Retire this binding. Irreversible for this object.
    #[must_use]
    pub fn retire(mut self) -> Self {
        self.state = PolicyBindingState::Retired;
        self
    }

    pub fn owner(&self) -> &AuthorityId {
        &self.owner
    }

    pub fn resource(&self) -> &Hrn {
        &self.resource
    }

    pub fn generation(&self) -> ResourceGeneration {
        self.generation
    }

    pub fn policy(&self) -> &PolicyId {
        &self.policy
    }

    pub fn policy_revision(&self) -> PolicyRevision {
        self.policy_revision
    }

    pub fn state(&self) -> PolicyBindingState {
        self.state
    }

    pub fn is_active(&self) -> bool {
        self.state == PolicyBindingState::Active
    }

    /// Whether this binding may apply to `hrn` at `generation`.
    ///
    /// `None` generation means the caller recorded none (legacy resources):
    /// the binding applies by HRN only, and consumers that need recreation
    /// protection must record the generation. A recorded generation that
    /// differs never matches.
    #[must_use]
    pub fn applies_to(&self, hrn: &Hrn, generation: Option<ResourceGeneration>) -> bool {
        self.is_active()
            && &self.resource == hrn
            && generation.is_none_or(|recorded| recorded == self.generation)
    }

    /// Whether this binding may apply to `resource`, using the generation
    /// the resource owner recorded on it when present.
    #[must_use]
    pub fn applies_to_resource(&self, resource: &ResourceRef) -> bool {
        self.applies_to(resource.hrn(), resource.generation())
    }
}
