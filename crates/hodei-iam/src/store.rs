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

use hodei_authz::{AccountId, Attributes, GroupId, PrincipalId};

use crate::model::{
    AdminError, AssignmentTarget, AssignmentView, AuditEvent, AuditOutcome, IdempotencyKey,
    IdentityStatus, IdentityView, StoredMutation,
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
}
