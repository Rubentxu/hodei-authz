//! The IAM-owned store port and its in-memory implementation.
//!
//! The port is the seam where physical durability will live: the
//! shipped [`InMemoryIamStore`] keeps one writer's state in process
//! memory, applies each idempotency key exactly once at an expected
//! revision, and appends the audit event under the same lock as the
//! mutation. It does not survive a restart and replicas do not share
//! it. A proprietary-store (Dgraph) adapter behind this same trait is
//! the pending durability step; nothing here pretends otherwise.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Mutex;

use hodei_authz::{
    AccountId, Attributes, AuthorityBoundary, ExternalIdentity, GroupId, LoginSessionId,
    PrincipalId, RevocationState, RoleId, RoleSession, RoleSessionId,
};

use crate::model::{
    AdminError, AssignmentTarget, AssignmentView, AuditEvent, AuditOutcome, DelegationId,
    IdempotencyKey, IdentityStatus, IdentityView, RoleTrust, StoredMutation,
};

/// One stored identity record (IAM-owned state behind the port).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityRecord {
    pub account: AccountId,
    pub status: IdentityStatus,
    pub attributes: Attributes,
}

/// One stored assignment (IAM-owned attachment; the policy document
/// it names stays with `hodei-policies`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct AssignmentRecord {
    pub account: AccountId,
    pub target: AssignmentTarget,
    pub policy_id: String,
}

/// One stored role definition (IAM-owned trust, ceiling and bounds).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleDefinitionRecord {
    pub account: AccountId,
    pub role: RoleId,
    pub trust: RoleTrust,
    pub ceiling: AuthorityBoundary,
    pub max_duration_secs: i64,
    pub active: bool,
}

/// One stored temporary role grant. The vocabulary
/// [`RoleSession`] is composed inside (id, subject, effective role,
/// issuance, revocation state); the record adds the evidence the
/// assumption conserved (actor, origin, login evidence, effective
/// boundary), the expiry instant, and the groups/attributes snapshot
/// the freshness commitment was last checked against.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleSessionRecord {
    pub vocabulary: RoleSession,
    pub account: AccountId,
    /// Who performed the assumption (the original caller), preserved
    /// even when it differs from the subject the session acts as.
    pub actor: PrincipalId,
    /// Verified origin of the assumption (login issuer or workload
    /// caller), never a client-asserted string.
    pub origin: String,
    pub external_identity: Option<ExternalIdentity>,
    pub login_session_id: Option<LoginSessionId>,
    /// Effective boundary: role ceiling ∩ requested boundary, fixed
    /// at issuance. It never widens afterwards.
    pub boundary: AuthorityBoundary,
    /// Session is dead at and after this instant (unix seconds).
    pub expires_at_secs: i64,
    pub groups_snapshot: BTreeSet<GroupId>,
    pub attributes_snapshot: Attributes,
    /// Last instant the revocation re-check ran against current IAM
    /// facts. Bounded freshness profiles may rely on the snapshot
    /// until their declared bound past this instant.
    pub last_revocation_check_at_secs: i64,
}

impl RoleSessionRecord {
    pub fn id(&self) -> &RoleSessionId {
        self.vocabulary.id()
    }

    pub fn subject(&self) -> &PrincipalId {
        self.vocabulary.subject()
    }

    pub fn effective_role(&self) -> &RoleId {
        self.vocabulary.effective_role()
    }

    pub fn is_revoked(&self) -> bool {
        self.vocabulary.state() == RevocationState::Revoked
    }
}

/// One stored OBO delegation grant (PROP-I-10, CTR-15). Unlike a
/// role session there is no effective role here: the subject keeps
/// their own identity and groups, the actor is conserved beside
/// them, and the grant is exactly `boundary` for exactly
/// `audience`, fixed at issuance and never widened afterwards —
/// there is deliberately no widen/edit operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelegationRecord {
    pub id: DelegationId,
    pub account: AccountId,
    /// The service/workload that may act (the delegate).
    pub actor: PrincipalId,
    /// The user the actor acts for; never rewritten to the actor.
    pub subject: PrincipalId,
    /// Who granted the delegation: the subject's own authenticated
    /// session context (`delegate_obo` requires subject == grantor,
    /// so an administrator cannot grant on a user's behalf here).
    pub grantor: PrincipalId,
    /// Exact audience the grant is valid for (one service identity).
    pub audience: String,
    /// Granted actions × resource prefixes; immutable after issuance.
    pub boundary: AuthorityBoundary,
    /// Subject authentication evidence at issuance: the verified
    /// external identity and login session it was granted under.
    /// Evidence belongs to the subject, never to the actor (AC#3).
    pub subject_external_identity: ExternalIdentity,
    pub login_session_id: LoginSessionId,
    /// Subject groups/attributes snapshot at issuance (provenance;
    /// validation re-resolves current facts authoritatively).
    pub groups_snapshot: BTreeSet<GroupId>,
    pub attributes_snapshot: Attributes,
    pub issued_at_secs: i64,
    /// Grant is dead at and after this instant (unix seconds).
    pub expires_at_secs: i64,
    pub revoked: bool,
}

/// The IAM aggregate state a mutation closure operates on. Only the
/// store implementation may hand this out, and only under its lock.
#[derive(Debug, Default)]
pub struct IamData {
    pub identities: BTreeMap<PrincipalId, IdentityRecord>,
    /// `(issuer, external subject) -> internal subject`. The only
    /// link authority: nothing is ever derived from an email claim.
    pub links: BTreeMap<(String, PrincipalId), PrincipalId>,
    pub groups: BTreeSet<(AccountId, GroupId)>,
    /// `(account, group, subject)` memberships.
    pub memberships: BTreeSet<(AccountId, GroupId, PrincipalId)>,
    pub assignments: BTreeSet<AssignmentRecord>,
    pub bootstrapped: bool,
    /// `(account, role)` definitions: trust, authority ceiling, bounds.
    pub roles: BTreeMap<(AccountId, RoleId), RoleDefinitionRecord>,
    /// Issued role sessions by id. Revocation flips the vocabulary
    /// state inside the record; trust/origin/assignment withdrawal is
    /// honoured at validation under the freshness commitment, not by
    /// rewriting history here.
    pub role_sessions: BTreeMap<RoleSessionId, RoleSessionRecord>,
    /// Administrative origin kill-switch: no new assumption from a
    /// deactivated origin, and issued sessions from it deny at their
    /// next due validation.
    pub deactivated_origins: BTreeSet<String>,
    /// Issued OBO delegation grants by id (PROP-I-10). Revocation
    /// flips `revoked` inside the record; withdrawal of the subject
    /// link/identity is honoured at validation (authoritative
    /// re-check on every presentation), not by rewriting history.
    pub delegations: BTreeMap<DelegationId, DelegationRecord>,
}

/// One mutation application request: idempotency key, payload
/// fingerprint, expected revision, audit event and the acting
/// principal/account the audit record names.
pub struct ApplyRequest<'a> {
    pub key: IdempotencyKey,
    pub payload_fingerprint: &'a str,
    pub expected_revision: u64,
    pub audit_event: &'a str,
    pub actor: PrincipalId,
    pub account: AccountId,
}

/// The boxed mutation closure executed under the store lock.
pub type MutationClosure<'a> =
    Box<dyn FnOnce(&mut IamData) -> Result<String, AdminError> + Send + 'a>;

/// IAM-owned persistence port. Reads are snapshots; `apply` is the
/// single mutation path, so revision, idempotency and audit commit
/// together however the data is stored.
pub trait IamStore: Send + Sync {
    fn revision(&self) -> u64;

    fn identity(&self, subject: &PrincipalId) -> Option<IdentityView>;

    fn linked_subject(&self, issuer: &str, external_subject: &PrincipalId) -> Option<PrincipalId>;

    fn groups_of(&self, account: &AccountId, subject: &PrincipalId) -> BTreeSet<GroupId>;

    fn assignments_for(
        &self,
        account: &AccountId,
        target: &AssignmentTarget,
    ) -> Vec<AssignmentView>;

    fn audit_trail(&self) -> Vec<AuditEvent>;

    /// Stored result for a replayed key, or an error when the key was
    /// already used with a different payload fingerprint.
    fn idempotent_result(
        &self,
        key: &IdempotencyKey,
        payload_fingerprint: &str,
    ) -> Result<Option<StoredMutation>, AdminError>;

    /// Apply `mutate` exactly once for `key` at `expected_revision`:
    /// replay returns the stored result, a stale revision conflicts,
    /// and a failed closure stores and audits nothing. Boxed so the
    /// trait stays dyn-compatible (the service is erased to
    /// `Arc<dyn IamStore>`); executed synchronously under the lock.
    fn apply_boxed(
        &self,
        request: ApplyRequest<'_>,
        mutate: MutationClosure<'_>,
    ) -> Result<StoredMutation, AdminError>;

    /// Append a refused-attempt audit event without changing state.
    fn record_refused(&self, event: &str, actor: PrincipalId, account: AccountId);

    fn role_definition(&self, account: &AccountId, role: &RoleId) -> Option<RoleDefinitionRecord>;

    fn role_session(&self, session_id: &RoleSessionId) -> Option<RoleSessionRecord>;

    /// Every session acting as `subject` (admin inspection/counts).
    fn role_sessions_for(&self, subject: &PrincipalId) -> Vec<RoleSessionRecord>;

    fn is_origin_deactivated(&self, origin: &str) -> bool;

    /// Stamp a passed revocation re-check: refreshes the check
    /// instant and the groups/attributes snapshot. Not an IAM
    /// mutation: no revision bump, no audit event.
    fn record_role_session_recheck(
        &self,
        session_id: &RoleSessionId,
        checked_at_secs: i64,
        groups_snapshot: BTreeSet<GroupId>,
        attributes_snapshot: Attributes,
    ) -> bool;

    fn delegation(&self, id: &DelegationId) -> Option<DelegationRecord>;

    /// Every delegation acting for `subject`, in issuance order
    /// (id order; ids are opaque, so this is audit/count use only).
    fn delegations_for(&self, subject: &PrincipalId) -> Vec<DelegationRecord>;
}

#[derive(Default)]
struct StoreState {
    data: IamData,
    revision: u64,
    entries: HashMap<String, (String, StoredMutation)>,
    audit: Vec<AuditEvent>,
}

/// In-memory [`IamStore`]: one writer, process-local. See the module
/// docs for what this does not promise (restart durability).
#[derive(Default)]
pub struct InMemoryIamStore {
    state: Mutex<StoreState>,
}

impl InMemoryIamStore {
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, StoreState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn push_audit(
        state: &mut StoreState,
        key: Option<IdempotencyKey>,
        event: &str,
        actor: Option<PrincipalId>,
        account: Option<AccountId>,
        outcome: AuditOutcome,
    ) {
        let sequence = state.audit.len() as u64;
        let result_revision = state.revision;
        state.audit.push(AuditEvent {
            sequence,
            key,
            event: event.to_string(),
            actor,
            account,
            result_revision,
            outcome,
        });
    }
}

impl IamStore for InMemoryIamStore {
    fn revision(&self) -> u64 {
        self.lock().revision
    }

    fn identity(&self, subject: &PrincipalId) -> Option<IdentityView> {
        self.lock()
            .data
            .identities
            .get(subject)
            .map(|record| IdentityView {
                subject: subject.clone(),
                account: record.account.clone(),
                status: record.status,
                attributes: record.attributes.clone(),
            })
    }

    fn linked_subject(&self, issuer: &str, external_subject: &PrincipalId) -> Option<PrincipalId> {
        self.lock()
            .data
            .links
            .get(&(issuer.to_string(), external_subject.clone()))
            .cloned()
    }

    fn groups_of(&self, account: &AccountId, subject: &PrincipalId) -> BTreeSet<GroupId> {
        self.lock()
            .data
            .memberships
            .iter()
            .filter(|(member_account, _, member_subject)| {
                member_account == account && member_subject == subject
            })
            .map(|(_, group, _)| group.clone())
            .collect()
    }

    fn assignments_for(
        &self,
        account: &AccountId,
        target: &AssignmentTarget,
    ) -> Vec<AssignmentView> {
        self.lock()
            .data
            .assignments
            .iter()
            .filter(|record| &record.account == account && &record.target == target)
            .map(|record| AssignmentView {
                account: record.account.clone(),
                target: record.target.clone(),
                policy_id: record.policy_id.clone(),
            })
            .collect()
    }

    fn audit_trail(&self) -> Vec<AuditEvent> {
        self.lock().audit.clone()
    }

    fn idempotent_result(
        &self,
        key: &IdempotencyKey,
        payload_fingerprint: &str,
    ) -> Result<Option<StoredMutation>, AdminError> {
        let state = self.lock();
        match state.entries.get(key.as_str()) {
            None => Ok(None),
            Some((fingerprint, stored)) if fingerprint == payload_fingerprint => {
                Ok(Some(stored.clone()))
            }
            Some(_) => Err(AdminError::KeyReuseWithDifferentPayload),
        }
    }

    fn apply_boxed(
        &self,
        request: ApplyRequest<'_>,
        mutate: MutationClosure<'_>,
    ) -> Result<StoredMutation, AdminError> {
        let ApplyRequest {
            key,
            payload_fingerprint,
            expected_revision,
            audit_event,
            actor,
            account,
        } = request;
        let mut state = self.lock();
        if let Some((fingerprint, stored)) = state.entries.get(key.as_str()) {
            if fingerprint == payload_fingerprint {
                return Ok(stored.clone());
            }
            return Err(AdminError::KeyReuseWithDifferentPayload);
        }
        if expected_revision != state.revision {
            return Err(AdminError::RevisionConflict {
                expected: expected_revision,
                current: state.revision,
            });
        }
        let result = mutate(&mut state.data)?;
        state.revision += 1;
        let stored = StoredMutation {
            key: key.clone(),
            result_revision: state.revision,
            result,
        };
        state.entries.insert(
            key.as_str().to_string(),
            (payload_fingerprint.to_string(), stored.clone()),
        );
        Self::push_audit(
            &mut state,
            Some(key),
            audit_event,
            Some(actor),
            Some(account),
            AuditOutcome::Applied,
        );
        Ok(stored)
    }

    fn record_refused(&self, event: &str, actor: PrincipalId, account: AccountId) {
        let mut state = self.lock();
        Self::push_audit(
            &mut state,
            None,
            event,
            Some(actor),
            Some(account),
            AuditOutcome::Refused,
        );
    }

    fn role_definition(&self, account: &AccountId, role: &RoleId) -> Option<RoleDefinitionRecord> {
        self.lock()
            .data
            .roles
            .get(&(account.clone(), role.clone()))
            .cloned()
    }

    fn role_session(&self, session_id: &RoleSessionId) -> Option<RoleSessionRecord> {
        self.lock().data.role_sessions.get(session_id).cloned()
    }

    fn role_sessions_for(&self, subject: &PrincipalId) -> Vec<RoleSessionRecord> {
        self.lock()
            .data
            .role_sessions
            .values()
            .filter(|record| record.subject() == subject)
            .cloned()
            .collect()
    }

    fn is_origin_deactivated(&self, origin: &str) -> bool {
        self.lock().data.deactivated_origins.contains(origin)
    }

    fn record_role_session_recheck(
        &self,
        session_id: &RoleSessionId,
        checked_at_secs: i64,
        groups_snapshot: BTreeSet<GroupId>,
        attributes_snapshot: Attributes,
    ) -> bool {
        let mut state = self.lock();
        match state.data.role_sessions.get_mut(session_id) {
            Some(record) => {
                record.last_revocation_check_at_secs = checked_at_secs;
                record.groups_snapshot = groups_snapshot;
                record.attributes_snapshot = attributes_snapshot;
                true
            }
            None => false,
        }
    }

    fn delegation(&self, id: &DelegationId) -> Option<DelegationRecord> {
        self.lock().data.delegations.get(id).cloned()
    }

    fn delegations_for(&self, subject: &PrincipalId) -> Vec<DelegationRecord> {
        self.lock()
            .data
            .delegations
            .values()
            .filter(|record| record.subject == *subject)
            .cloned()
            .collect()
    }
}
