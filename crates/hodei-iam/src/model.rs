//! IAM domain types: identities, links, groups, memberships and
//! assignments, plus the mutation ledger shapes (idempotency key,
//! stored result, audit event) every administration carries.

use std::collections::BTreeSet;
use std::fmt;

use hodei_authz::{
    AccountId, Attributes, AuthorityBoundary, DecisionId, GroupId, PrincipalId, RoleId,
};
use thiserror::Error;

/// Idempotency key of a retriable administration mutation. The
/// service binds it to the acting principal, the account and the
/// payload fingerprint, so a key cannot be replayed by another
/// caller or for another change.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct IdempotencyKey(String);

impl IdempotencyKey {
    pub fn new(value: impl Into<String>) -> Result<Self, AdminError> {
        let value = value.into();
        if value.is_empty() || value.len() > 256 {
            return Err(AdminError::InvalidKey);
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for IdempotencyKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Lifecycle of an IAM identity. Only `Active` identities resolve
/// through a link; `Invited` identities exist before their first
/// link and `Suspended` identities resolve to nothing (which is also
/// what invalidates their login sessions on the next validation).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum IdentityStatus {
    Invited,
    Active,
    Suspended,
}

/// Read view of one identity as IAM holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityView {
    pub subject: PrincipalId,
    pub account: AccountId,
    pub status: IdentityStatus,
    pub attributes: Attributes,
}

/// Whom a policy assignment attaches a policy document to. The
/// document itself stays with `hodei-policies`; IAM owns only this
/// attachment (CTR-07).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
#[non_exhaustive]
pub enum AssignmentTarget {
    Principal(PrincipalId),
    Group(GroupId),
}

impl AssignmentTarget {
    pub fn storage_key(&self) -> String {
        match self {
            AssignmentTarget::Principal(subject) => format!("principal:{subject}"),
            AssignmentTarget::Group(group) => format!("group:{}", group.as_str()),
        }
    }
}

/// Read view of one assignment: a policy document id attached to a
/// principal or a group in an account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssignmentView {
    pub account: AccountId,
    pub target: AssignmentTarget,
    pub policy_id: String,
}

/// Result of one applied mutation, returned again verbatim when its
/// idempotency key is replayed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredMutation {
    pub key: IdempotencyKey,
    pub result_revision: u64,
    pub result: String,
}

/// How one audit event ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AuditOutcome {
    Applied,
    Refused,
}

/// One audit record. Applied mutations append theirs under the same
/// lock as the change (in-process atomicity); refused attempts (gate
/// did not permit) append theirs without a revision change, so the
/// trail distinguishes "never allowed" from "allowed once".
///
/// `decision_id` and `event_id` are distinct facts (PROP-I-12): the
/// decision is the gate's answer to one administration request; the
/// event is this store's record that the mutation (or refusal) landed.
/// A later confirmation references the decision; it never reuses the
/// event id as if it were the decision, nor the reverse.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEvent {
    pub sequence: u64,
    /// Stable in-process identity of this audit fact, minted by the
    /// store from the sequence (`iam-event-{sequence}`). Idempotency
    /// key for a delivery receiver; never equal to `decision_id`.
    pub event_id: String,
    /// The gate decision this fact follows, when composition bound one
    /// (every gate-checked administration; the one-shot bootstrap has
    /// no preceding decision and records `None`).
    pub decision_id: Option<DecisionId>,
    pub key: Option<IdempotencyKey>,
    pub event: String,
    pub actor: Option<PrincipalId>,
    pub account: Option<AccountId>,
    pub result_revision: u64,
    pub outcome: AuditOutcome,
}

/// Who may assume a role, and from which origins (PROP-I-08 trust).
///
/// All three sets are fail-closed at definition time: a trust naming
/// no principal or group, or no origin, is refused rather than read
/// as "anyone". An origin is the verified issuer of the login
/// identity when the assuming context carries one, otherwise the
/// verified workload caller id — never a client-asserted string.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RoleTrust {
    pub principals: BTreeSet<PrincipalId>,
    pub groups: BTreeSet<GroupId>,
    pub origins: BTreeSet<String>,
}

/// Read view of one role definition as IAM holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleDefinitionView {
    pub account: AccountId,
    pub role: RoleId,
    pub trust: RoleTrust,
    /// The role's own authority ceiling. A session boundary is the
    /// intersection of this ceiling with the boundary requested at
    /// assumption time; it can never exceed either side.
    pub ceiling: AuthorityBoundary,
    pub max_duration_secs: i64,
    pub active: bool,
}

/// Identifier of one OBO delegation grant (PROP-I-10). Minted
/// opaque-random by the store (`del-{uuid}`), never sequential: a
/// delegation id is a lookup key presented only together with the
/// recorded actor's own verified credential, never a bare bearer
/// accepted at an edge (see `delegation` module docs).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DelegationId(String);

impl DelegationId {
    pub fn new(value: impl Into<String>) -> Result<Self, AdminError> {
        let value = value.into();
        if value.is_empty()
            || value.len() > 128
            || !value.is_ascii()
            || value.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(AdminError::InvalidInput(format!(
                "invalid delegation id: {value}"
            )));
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for DelegationId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Why an OBO delegation validation failed. Deliberately distinct
/// from [`RoleSessionError`]: a delegation is not a role session
/// (CTR-13/14 vs CTR-15), and conflating their failures would blur
/// exactly the provenance audit exists to keep.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum DelegationError {
    #[error("unknown delegation")]
    Unknown,
    #[error("delegation expired")]
    Expired,
    #[error("delegation revoked: {0}")]
    Revoked(String),
    #[error("delegation was not granted to this actor")]
    WrongActor,
    #[error("delegation does not cover this audience")]
    WrongAudience,
}

/// Why a role-session validation failed. Distinct here so audit and
/// tests can tell expiry from revocation causes; at the credential
/// edge every variant answers the same authentication failure.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum RoleSessionError {
    #[error("unknown role session")]
    Unknown,
    #[error("role session expired")]
    Expired,
    #[error("role session revoked: {0}")]
    Revoked(String),
}

/// Why an administration operation was refused without side effects.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum AdminError {
    #[error("idempotency key is empty or too long")]
    InvalidKey,
    #[error("expected revision {expected} but IAM is at {current}")]
    RevisionConflict { expected: u64, current: u64 },
    #[error("idempotency key was already used with a different payload")]
    KeyReuseWithDifferentPayload,
    #[error("the authorization gate did not permit this administration ({action} on {resource})")]
    NotAuthorized { action: String, resource: String },
    #[error("target belongs to another account than the administrator's")]
    WrongAccount,
    #[error("invalid identity subject: {0}")]
    InvalidSubject(String),
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("identity not found: {0}")]
    IdentityNotFound(String),
    #[error("identity already exists: {0}")]
    IdentityAlreadyExists(String),
    #[error("group not found: {0}")]
    GroupNotFound(String),
    #[error("group already exists: {0}")]
    GroupAlreadyExists(String),
    #[error("membership not found: {group} for {subject}")]
    MembershipNotFound { group: String, subject: String },
    #[error("assignment not found: policy {policy_id} for {target}")]
    AssignmentNotFound { policy_id: String, target: String },
    #[error("invalid identity state: {0}")]
    InvalidState(String),
    #[error("the bootstrap administrator already exists")]
    AlreadyBootstrapped,
    #[error("role not found: {0}")]
    RoleNotFound(String),
    #[error("role already exists: {0}")]
    RoleAlreadyExists(String),
    #[error("role {role} is not assigned to {subject}")]
    RoleAssignmentNotFound { role: String, subject: String },
    #[error("principal is not trusted to assume role {0}")]
    RoleUntrustedPrincipal(String),
    #[error("origin is not trusted to assume role {0}")]
    RoleUntrustedOrigin(String),
    #[error("origin has been deactivated: {0}")]
    OriginDeactivated(String),
    #[error("role is not active: {0}")]
    RoleInactive(String),
    #[error("role session not found: {0}")]
    RoleSessionNotFound(String),
    #[error("delegation not found: {0}")]
    DelegationNotFound(String),
    #[error("a delegated (on-behalf-of) context cannot administer: {0}")]
    DelegatedContextCannotAdminister(String),
    #[error("required capability is not available: {0}")]
    CapabilityUnavailable(String),
}
