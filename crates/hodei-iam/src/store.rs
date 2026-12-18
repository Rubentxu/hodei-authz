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
    AccountId, Attributes, AuthorityBoundary, DecisionId, ExternalIdentity, GroupId,
    LoginSessionId, PrincipalId, RevocationState, RoleId, RoleSession, RoleSessionId,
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
#[derive(Debug, Default, Clone)]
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
    /// The gate decision preceding this mutation, when one was taken.
    /// Recorded on the audit event beside (never instead of) the
    /// event's own id.
    pub decision_id: Option<DecisionId>,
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

    /// Append a refused-attempt audit event without changing state,
    /// linked to the gate decision that refused it when there is one.
    fn record_refused(
        &self,
        event: &str,
        actor: PrincipalId,
        account: AccountId,
        decision_id: Option<DecisionId>,
    );

    /// The audit event that followed `decision_id`, if this store
    /// recorded one. Default: stores that do not link decisions to
    /// their trail answer nothing rather than guessing.
    fn audit_event_for_decision(&self, _decision_id: &DecisionId) -> Option<AuditEvent> {
        None
    }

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
        decision_id: Option<DecisionId>,
    ) {
        let sequence = state.audit.len() as u64;
        let result_revision = state.revision;
        state.audit.push(AuditEvent {
            sequence,
            event_id: format!("iam-event-{sequence}"),
            decision_id,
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
            decision_id,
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
            decision_id,
        );
        Ok(stored)
    }

    fn record_refused(
        &self,
        event: &str,
        actor: PrincipalId,
        account: AccountId,
        decision_id: Option<DecisionId>,
    ) {
        let mut state = self.lock();
        Self::push_audit(
            &mut state,
            None,
            event,
            Some(actor),
            Some(account),
            AuditOutcome::Refused,
            decision_id,
        );
    }

    fn audit_event_for_decision(&self, decision_id: &DecisionId) -> Option<AuditEvent> {
        self.lock()
            .audit
            .iter()
            .find(|event| event.decision_id.as_ref() == Some(decision_id))
            .cloned()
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

/// Revocations in force in the *current* authoritative state, captured
/// by whoever performs a restore outside this process (a backup
/// restore, a re-provisioned store). Restoring old data must revalidate
/// against this set: a grant revoked since the snapshot was taken stays
/// revoked, never silently resurrected (HSP-577, AC#7). The set covers
/// every concession kind a restore could resurrect: role sessions,
/// delegations, deactivated origins, suspended identities, deactivated
/// roles, withdrawn role assignments and withdrawn policy assignments.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CurrentRevocations {
    pub role_sessions: BTreeSet<RoleSessionId>,
    pub delegations: BTreeSet<DelegationId>,
    pub deactivated_origins: BTreeSet<String>,
    pub suspended_subjects: BTreeSet<PrincipalId>,
    /// `(account, role)` definitions deactivated in the current state.
    pub deactivated_roles: BTreeSet<(AccountId, RoleId)>,
    /// `(account, role, principal)` role assignments withdrawn from a
    /// role's trust in the current state.
    pub removed_role_assignments: BTreeSet<(AccountId, RoleId, PrincipalId)>,
    /// Policy attachments withdrawn in the current state.
    pub removed_policy_assignments: BTreeSet<AssignmentRecord>,
}

/// What a guarded restore refused to resurrect. Every count is a fact
/// the caller can alarm on; a restore that prevented nothing reports
/// zeroes rather than staying silent about whether it checked.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RestorationReport {
    pub role_sessions_kept_revoked: usize,
    pub delegations_kept_revoked: usize,
    pub origins_kept_deactivated: usize,
    pub identities_kept_suspended: usize,
    pub roles_kept_deactivated: usize,
    pub role_assignments_kept_removed: usize,
    pub policy_assignments_kept_removed: usize,
    /// Whether the snapshot revision was below the current revision
    /// and had to be clamped up to it (`max`), so the restore's
    /// history discontinuity is visible in the report itself and not
    /// only in the audit event.
    pub revision_clamped: bool,
}

/// Force every currently-revoked grant in `data` back to revoked.
/// Idempotent and counted: records already revoked in the snapshot are
/// not counted as prevented resurrections.
pub fn apply_current_revocations(
    data: &mut IamData,
    current: &CurrentRevocations,
) -> RestorationReport {
    let mut report = RestorationReport::default();
    for session_id in &current.role_sessions {
        if let Some(record) = data.role_sessions.get_mut(session_id)
            && !record.is_revoked()
        {
            record.vocabulary = record.vocabulary.clone().revoke();
            report.role_sessions_kept_revoked += 1;
        }
    }
    for delegation_id in &current.delegations {
        if let Some(record) = data.delegations.get_mut(delegation_id)
            && !record.revoked
        {
            record.revoked = true;
            report.delegations_kept_revoked += 1;
        }
    }
    for origin in &current.deactivated_origins {
        if data.deactivated_origins.insert(origin.clone()) {
            report.origins_kept_deactivated += 1;
        }
    }
    for subject in &current.suspended_subjects {
        if let Some(record) = data.identities.get_mut(subject)
            && record.status != IdentityStatus::Suspended
        {
            record.status = IdentityStatus::Suspended;
            report.identities_kept_suspended += 1;
        }
    }
    for (account, role) in &current.deactivated_roles {
        if let Some(definition) = data.roles.get_mut(&(account.clone(), role.clone()))
            && definition.active
        {
            definition.active = false;
            report.roles_kept_deactivated += 1;
        }
    }
    for (account, role, subject) in &current.removed_role_assignments {
        if let Some(definition) = data.roles.get_mut(&(account.clone(), role.clone()))
            && definition.trust.principals.remove(subject)
        {
            report.role_assignments_kept_removed += 1;
        }
    }
    for record in &current.removed_policy_assignments {
        if data.assignments.remove(record) {
            report.policy_assignments_kept_removed += 1;
        }
    }
    report
}

/// A point-in-time copy of the IAM aggregate plus its revision.
/// Restoring one goes through
/// [`InMemoryIamStore::restore_snapshot`], never by writing the fields
/// directly: the guard and the audit discontinuity are part of the
/// operation, not optional extras.
#[derive(Debug, Clone)]
pub struct IamSnapshot {
    data: IamData,
    revision: u64,
}

impl IamSnapshot {
    #[must_use]
    pub fn new(data: IamData, revision: u64) -> Self {
        Self { data, revision }
    }

    #[must_use]
    pub fn data(&self) -> &IamData {
        &self.data
    }

    #[must_use]
    pub fn revision(&self) -> u64 {
        self.revision
    }
}

impl InMemoryIamStore {
    /// Snapshot the current aggregate and revision.
    #[must_use]
    pub fn snapshot(&self) -> IamSnapshot {
        let state = self.lock();
        IamSnapshot {
            data: state.data.clone(),
            revision: state.revision,
        }
    }

    /// Restore a snapshot under the current revocations.
    ///
    /// Semantics, stated plainly:
    /// - grants revoked, origins deactivated, identities suspended,
    ///   roles deactivated or assignments withdrawn in `current` are
    ///   forced back in `snapshot` (counted in the returned
    ///   [`RestorationReport`]); nothing revoked comes back merely
    ///   because the snapshot predates the revocation;
    /// - the revision never moves backwards (`max` of both, shouted
    ///   in `RestorationReport::revision_clamped` when the snapshot
    ///   was the older one), so an expected-revision writer cannot
    ///   replay pre-restore writes;
    /// - idempotency entries are dropped: their stored results belong
    ///   to the pre-restore history and replaying them after a restore
    ///   would report outcomes that may no longer hold;
    /// - the audit trail is *not* replaced: prior events stay, and a
    ///   `Iam.RestoredSnapshot` event records the discontinuity.
    pub fn restore_snapshot(
        &self,
        mut snapshot: IamSnapshot,
        current: &CurrentRevocations,
    ) -> RestorationReport {
        let mut report = apply_current_revocations(&mut snapshot.data, current);
        let mut state = self.lock();
        report.revision_clamped = snapshot.revision < state.revision;
        state.data = snapshot.data;
        state.revision = state.revision.max(snapshot.revision);
        state.entries.clear();
        Self::push_audit(
            &mut state,
            None,
            "Iam.RestoredSnapshot",
            None,
            None,
            AuditOutcome::Applied,
            None,
        );
        report
    }
}
