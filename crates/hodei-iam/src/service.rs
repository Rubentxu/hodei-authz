//! Gate-checked IAM administration service.
//!
//! Every mutation follows the same order of guards: an idempotent
//! replay returns its stored result; the target must belong to the
//! administrator's verified account; the common
//! [`AuthorizationPort`] must permit the `iam` action on the target
//! resource for the administrator's verified context; only then does
//! the store apply the change at the expected revision with its
//! audit event. A non-admin therefore mutates nothing, and a lost
//! response after a commit replays to the same stored result
//! instead of duplicating a grant.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use hodei_authn::{AuthnError, IdentityLinkResolver, LinkedIdentity};
use hodei_authz::hodei_hrn::Hrn;
use hodei_authz::{
    AccountId, ActionId, Attributes, AuthorizationPort, AuthorizationRequest, DecisionId,
    ExternalIdentity, GroupId, PrincipalId, ResourceRef, VerifiedContext,
};

use crate::model::{
    AdminError, AssignmentTarget, AssignmentView, AuditEvent, IdempotencyKey, IdentityStatus,
    IdentityView, StoredMutation,
};
use crate::store::{AssignmentRecord, IamData, IamStore, InMemoryIamStore};

/// IAM administration over an [`IamStore`], authorized through the
/// common [`AuthorizationPort`] (embedded local adapter or remote
/// adapter behind the same port; the service cannot tell which).
pub struct IamAdminService {
    pub(crate) store: Arc<dyn IamStore>,
    pub(crate) gate: Arc<dyn AuthorizationPort>,
    /// Process-local decision-id mint for gate-checked administration
    /// (HSP-577). Ids are unique per service instance and never reused;
    /// a deployment that needs globally unique decision ids supplies
    /// its own composition instead — the link semantics (decision id
    /// recorded beside the event id, consultable afterwards) are the
    /// same either way.
    decision_seq: AtomicU64,
}

impl IamAdminService {
    pub fn new(store: Arc<dyn IamStore>, gate: Arc<dyn AuthorizationPort>) -> Self {
        Self {
            store,
            gate,
            decision_seq: AtomicU64::new(1),
        }
    }

    /// Mint the decision id for one gate-checked administration attempt.
    /// Minting happens before the gate answers so refusals link to
    /// their decision exactly like applied mutations do.
    fn mint_decision_id(&self) -> DecisionId {
        let sequence = self.decision_seq.fetch_add(1, Ordering::SeqCst);
        // The counter only grows and the prefix is fixed, so this
        // cannot fail validation; fall back to the bare counter rather
        // than panicking the administration path.
        DecisionId::new(format!("iam-decision-{sequence}"))
            .unwrap_or_else(|_| DecisionId::new(sequence.to_string()).expect("digits are valid"))
    }

    /// Service over the shipped in-memory store.
    pub fn with_in_memory_store(gate: Arc<dyn AuthorizationPort>) -> Self {
        Self::new(Arc::new(InMemoryIamStore::new()), gate)
    }

    pub fn store(&self) -> &dyn IamStore {
        self.store.as_ref()
    }

    pub fn current_revision(&self) -> u64 {
        self.store.revision()
    }

    /// The raw in-process trail. Trusted composition/diagnostics
    /// accessor (same trust level as [`Self::store`]): it answers
    /// without asking the gate because the caller already holds the
    /// service inside the trust boundary. Anything reachable from a
    /// request path must use [`Self::query_audit`] instead (HSP-577,
    /// AC#6).
    pub fn audit_trail(&self) -> Vec<crate::model::AuditEvent> {
        self.store.audit_trail()
    }

    /// Gate-checked audit query for the caller's own account
    /// (`iam/QueryAudit` on the account audit resource). A delegated
    /// context is refused inside `authorize` like every other
    /// administration; a refused query appends its own refused audit
    /// event linked to its decision. Events of other accounts are
    /// never returned, and their absence is indistinguishable from
    /// "nothing recorded".
    pub async fn query_audit(
        &self,
        context: &VerifiedContext,
    ) -> Result<Vec<AuditEvent>, AdminError> {
        let resource = iam_resource(context.account(), "audit", context.account().as_str())?;
        let _decision_id = self.authorize(context, "QueryAudit", &resource).await?;
        Ok(self
            .store
            .audit_trail()
            .into_iter()
            .filter(|event| event.account.as_ref() == Some(context.account()))
            .collect())
    }

    /// Gate-checked lookup of the audit event that followed one
    /// decision, for the caller's own account. This is the consultable
    /// end of the decision-to-result link (PROP-I-12): the decision id
    /// finds its confirmation event without the two ids ever being
    /// conflated.
    pub async fn audit_event_for_decision(
        &self,
        context: &VerifiedContext,
        decision_id: &DecisionId,
    ) -> Result<Option<AuditEvent>, AdminError> {
        let resource = iam_resource(context.account(), "audit", context.account().as_str())?;
        let _query_decision_id = self.authorize(context, "QueryAudit", &resource).await?;
        Ok(self
            .store
            .audit_event_for_decision(decision_id)
            .filter(|event| event.account.as_ref() == Some(context.account())))
    }

    pub fn identity(&self, subject: &PrincipalId) -> Option<IdentityView> {
        self.store.identity(subject)
    }

    pub fn groups_of(&self, subject: &PrincipalId) -> BTreeSet<GroupId> {
        match self.store.identity(subject) {
            Some(view) => self.store.groups_of(&view.account, subject),
            None => BTreeSet::new(),
        }
    }

    pub fn assignments_for(&self, target: &AssignmentTarget) -> Vec<AssignmentView> {
        let account = match target {
            AssignmentTarget::Principal(subject) => {
                self.store.identity(subject).map(|view| view.account)
            }
            AssignmentTarget::Group(_) => None,
        };
        match account {
            Some(account) => self.store.assignments_for(&account, target),
            None => Vec::new(),
        }
    }

    /// Resolve one verified external identity the way the login flow
    /// and every session validation see it: link, then active
    /// identity, then IAM-owned groups and attributes. Suspended or
    /// merely invited identities resolve to nothing.
    pub fn resolve_external(&self, external: &ExternalIdentity) -> Option<LinkedIdentity> {
        resolve_from_store(self.store.as_ref(), external)
    }

    /// The `hodei-authn` link-resolution port over this service's
    /// store: the same instance the login flow resolves with and the
    /// session layer re-resolves on every validation, so suspending
    /// an identity or removing its membership invalidates live
    /// sessions under the session's freshness commitment.
    pub fn link_resolver(&self) -> IamLinkResolver {
        IamLinkResolver {
            store: self.store.clone(),
        }
    }

    pub(crate) async fn authorize(
        &self,
        context: &VerifiedContext,
        action: &str,
        resource: &ResourceRef,
    ) -> Result<DecisionId, AdminError> {
        let decision_id = self.mint_decision_id();
        // Administration limitation (PROP-I-10, AC#4): a delegated
        // context — one whose verified principal acts for another
        // (`actor != subject`, as OBO delegation and role-session
        // validation produce) — never administers, whatever the
        // gate policy permits the subject. The delegated actor must
        // not widen its grant, drop its boundary, assume a role,
        // chain a further delegation or revoke the limits tying it;
        // the attempt is refused and audited here, before the gate.
        if let Some(actor) = context.principal().actor()
            && actor != context.principal().subject()
        {
            self.store.record_refused(
                &format!("Iam.{action}"),
                context.principal().subject().clone(),
                context.account().clone(),
                Some(decision_id),
            );
            return Err(AdminError::DelegatedContextCannotAdminister(
                action.to_string(),
            ));
        }
        let action_id = ActionId::new("iam", action)
            .map_err(|error| AdminError::InvalidInput(error.to_string()))?;
        let request = AuthorizationRequest::new(context.clone(), action_id, resource.clone());
        let outcome = self.gate.decide(&request).await;
        if outcome.allows_access() {
            Ok(decision_id)
        } else {
            self.store.record_refused(
                &format!("Iam.{action}"),
                context.principal().subject().clone(),
                context.account().clone(),
                Some(decision_id),
            );
            Err(AdminError::NotAuthorized {
                action: format!("iam/{action}"),
                resource: resource.hrn().to_string(),
            })
        }
    }

    pub(crate) fn replay(
        &self,
        key: &IdempotencyKey,
        fingerprint: &str,
    ) -> Result<Option<StoredMutation>, AdminError> {
        self.store.idempotent_result(key, fingerprint)
    }

    #[allow(clippy::too_many_arguments)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn apply_store(
        &self,
        key: IdempotencyKey,
        payload_fingerprint: &str,
        expected_revision: u64,
        audit_event: &str,
        actor: PrincipalId,
        account: AccountId,
        decision_id: Option<DecisionId>,
        mutate: impl FnOnce(&mut IamData) -> Result<String, AdminError> + Send + 'static,
    ) -> Result<StoredMutation, AdminError> {
        self.store.apply_boxed(
            crate::store::ApplyRequest {
                key,
                payload_fingerprint,
                expected_revision,
                audit_event,
                actor,
                account,
                decision_id,
            },
            Box::new(mutate),
        )
    }

    /// Explicit, auditable one-shot creation of the first
    /// administrator: identity, link, admin group and membership in
    /// a single audited mutation. This is the only path that does
    /// not ask the gate — by construction there is nobody for the
    /// gate to permit yet — and it can never be repeated or reached
    /// through an administration endpoint: a second bootstrap is
    /// refused and every later change goes through the gate.
    pub fn bootstrap_admin(
        &self,
        account: AccountId,
        subject: PrincipalId,
        issuer: impl Into<String>,
        external_subject: PrincipalId,
        admin_group: GroupId,
    ) -> Result<StoredMutation, AdminError> {
        let issuer = issuer.into();
        ExternalIdentity::new(issuer.clone(), external_subject.clone())
            .map_err(|error| AdminError::InvalidInput(error.to_string()))?;
        validate_subject_account(&subject, &account)?;
        let key = IdempotencyKey::new(format!(
            "bootstrap:{}:{}:{issuer}",
            account.as_str(),
            subject.as_str()
        ))?;
        let fingerprint = format!(
            "bootstrap|{}|{}|{issuer}|{}|{}",
            account.as_str(),
            subject.as_str(),
            external_subject.as_str(),
            admin_group.as_str()
        );
        let link = (issuer, external_subject);
        self.apply_store(
            key,
            &fingerprint,
            self.store.revision(),
            "BootstrapAdmin",
            subject.clone(),
            account.clone(),
            None,
            move |data: &mut IamData| {
                if data.bootstrapped {
                    return Err(AdminError::AlreadyBootstrapped);
                }
                if data.identities.contains_key(&subject) {
                    return Err(AdminError::IdentityAlreadyExists(subject.to_string()));
                }
                if data.links.contains_key(&link) {
                    return Err(AdminError::InvalidState(
                        "external identity is already linked".to_string(),
                    ));
                }
                data.identities.insert(
                    subject.clone(),
                    crate::store::IdentityRecord {
                        account: account.clone(),
                        status: IdentityStatus::Active,
                        attributes: Attributes::new(),
                    },
                );
                data.links.insert(link, subject.clone());
                data.groups.insert((account.clone(), admin_group.clone()));
                data.memberships
                    .insert((account, admin_group, subject.clone()));
                data.bootstrapped = true;
                Ok(subject.to_string())
            },
        )
    }

    /// Create an identity in the administrator's account, either
    /// invited (resolves to nothing until linked) or active.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_identity(
        &self,
        context: &VerifiedContext,
        key: IdempotencyKey,
        expected_revision: u64,
        subject: PrincipalId,
        initial: IdentityStatus,
        attributes: Attributes,
    ) -> Result<StoredMutation, AdminError> {
        let fingerprint = format!(
            "create_identity|{}|{}|{}|{initial:?}|{attributes:?}",
            context.principal().subject().as_str(),
            context.account().as_str(),
            subject.as_str()
        );
        if let Some(stored) = self.replay(&key, &fingerprint)? {
            return Ok(stored);
        }
        validate_subject_account(&subject, context.account())?;
        if initial == IdentityStatus::Suspended {
            return Err(AdminError::InvalidState(
                "an identity cannot be created suspended".to_string(),
            ));
        }
        let resource = iam_resource(context.account(), "User", subject_path(&subject))?;
        let decision_id = self.authorize(context, "CreateIdentity", &resource).await?;
        let account = context.account().clone();
        self.apply_store(
            key,
            &fingerprint,
            expected_revision,
            "Iam.CreateIdentity",
            context.principal().subject().clone(),
            account.clone(),
            Some(decision_id),
            move |data: &mut IamData| {
                if data.identities.contains_key(&subject) {
                    return Err(AdminError::IdentityAlreadyExists(subject.to_string()));
                }
                data.identities.insert(
                    subject.clone(),
                    crate::store::IdentityRecord {
                        account,
                        status: initial,
                        attributes,
                    },
                );
                Ok(subject.to_string())
            },
        )
    }

    /// Link a verified `(issuer, subject)` pair to an identity.
    /// Linking an invited identity activates it; linking is the
    /// only way an external identity gains an internal principal —
    /// never by email or any other claim.
    pub async fn link_identity(
        &self,
        context: &VerifiedContext,
        key: IdempotencyKey,
        expected_revision: u64,
        issuer: impl Into<String>,
        external_subject: PrincipalId,
        subject: PrincipalId,
    ) -> Result<StoredMutation, AdminError> {
        let issuer = issuer.into();
        let fingerprint = format!(
            "link_identity|{}|{}|{issuer}|{}|{}",
            context.principal().subject().as_str(),
            context.account().as_str(),
            external_subject.as_str(),
            subject.as_str()
        );
        if let Some(stored) = self.replay(&key, &fingerprint)? {
            return Ok(stored);
        }
        ExternalIdentity::new(issuer.clone(), external_subject.clone())
            .map_err(|error| AdminError::InvalidInput(error.to_string()))?;
        validate_subject_account(&subject, context.account())?;
        let resource = iam_resource(context.account(), "User", subject_path(&subject))?;
        let decision_id = self.authorize(context, "LinkIdentity", &resource).await?;
        let link = (issuer.clone(), external_subject);
        self.apply_store(
            key,
            &fingerprint,
            expected_revision,
            "Iam.LinkIdentity",
            context.principal().subject().clone(),
            context.account().clone(),
            Some(decision_id),
            move |data: &mut IamData| {
                let record = data
                    .identities
                    .get_mut(&subject)
                    .ok_or_else(|| AdminError::IdentityNotFound(subject.to_string()))?;
                if record.status == IdentityStatus::Suspended {
                    return Err(AdminError::InvalidState(
                        "cannot link a suspended identity".to_string(),
                    ));
                }
                if data.links.contains_key(&link) {
                    return Err(AdminError::InvalidState(
                        "external identity is already linked".to_string(),
                    ));
                }
                record.status = IdentityStatus::Active;
                data.links.insert(link, subject.clone());
                Ok(subject.to_string())
            },
        )
    }

    /// Suspend an identity: it stops resolving immediately in
    /// contexts resolved through IAM (login/session resolution and
    /// test resolvers), so its next gate decision and session
    /// validation there see no linked principal. The production
    /// JWT bearer principal reads no groups or links, so suspension
    /// changes no bearer decision until reissue or IAM resolution
    /// (fail-closed).
    pub async fn suspend_identity(
        &self,
        context: &VerifiedContext,
        key: IdempotencyKey,
        expected_revision: u64,
        subject: PrincipalId,
    ) -> Result<StoredMutation, AdminError> {
        self.set_identity_status(
            context,
            key,
            expected_revision,
            subject,
            IdentityStatus::Suspended,
            "suspend_identity",
            "SuspendIdentity",
            "Iam.SuspendIdentity",
        )
        .await
    }

    /// Reinstate a suspended identity to active.
    pub async fn reinstate_identity(
        &self,
        context: &VerifiedContext,
        key: IdempotencyKey,
        expected_revision: u64,
        subject: PrincipalId,
    ) -> Result<StoredMutation, AdminError> {
        self.set_identity_status(
            context,
            key,
            expected_revision,
            subject,
            IdentityStatus::Active,
            "reinstate_identity",
            "ReinstateIdentity",
            "Iam.ReinstateIdentity",
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn set_identity_status(
        &self,
        context: &VerifiedContext,
        key: IdempotencyKey,
        expected_revision: u64,
        subject: PrincipalId,
        next: IdentityStatus,
        operation: &str,
        action: &str,
        audit_event: &str,
    ) -> Result<StoredMutation, AdminError> {
        let fingerprint = format!(
            "{operation}|{}|{}|{}",
            context.principal().subject().as_str(),
            context.account().as_str(),
            subject.as_str()
        );
        if let Some(stored) = self.replay(&key, &fingerprint)? {
            return Ok(stored);
        }
        validate_subject_account(&subject, context.account())?;
        let resource = iam_resource(context.account(), "User", subject_path(&subject))?;
        let decision_id = self.authorize(context, action, &resource).await?;
        self.apply_store(
            key,
            &fingerprint,
            expected_revision,
            audit_event,
            context.principal().subject().clone(),
            context.account().clone(),
            Some(decision_id),
            move |data: &mut IamData| {
                let record = data
                    .identities
                    .get_mut(&subject)
                    .ok_or_else(|| AdminError::IdentityNotFound(subject.to_string()))?;
                if record.status == next {
                    return Err(AdminError::InvalidState(format!(
                        "identity is already {next:?}"
                    )));
                }
                if next == IdentityStatus::Active && record.status != IdentityStatus::Suspended {
                    return Err(AdminError::InvalidState(
                        "only a suspended identity can be reinstated".to_string(),
                    ));
                }
                record.status = next;
                Ok(subject.to_string())
            },
        )
    }

    /// Create a group in the administrator's account.
    pub async fn create_group(
        &self,
        context: &VerifiedContext,
        key: IdempotencyKey,
        expected_revision: u64,
        group: GroupId,
    ) -> Result<StoredMutation, AdminError> {
        let fingerprint = format!(
            "create_group|{}|{}|{}",
            context.principal().subject().as_str(),
            context.account().as_str(),
            group.as_str()
        );
        if let Some(stored) = self.replay(&key, &fingerprint)? {
            return Ok(stored);
        }
        let resource = iam_resource(context.account(), "Group", group.as_str())?;
        let decision_id = self.authorize(context, "CreateGroup", &resource).await?;
        let account = context.account().clone();
        self.apply_store(
            key,
            &fingerprint,
            expected_revision,
            "Iam.CreateGroup",
            context.principal().subject().clone(),
            account.clone(),
            Some(decision_id),
            move |data: &mut IamData| {
                if !data.groups.insert((account, group.clone())) {
                    return Err(AdminError::GroupAlreadyExists(group.as_str().to_string()));
                }
                Ok(group.as_str().to_string())
            },
        )
    }

    /// Add a membership. This is the change that alters real
    /// decisions: the resolver starts reporting the group, so the
    /// principal the gate evaluates carries it as a Cedar parent.
    pub async fn add_membership(
        &self,
        context: &VerifiedContext,
        key: IdempotencyKey,
        expected_revision: u64,
        group: GroupId,
        subject: PrincipalId,
    ) -> Result<StoredMutation, AdminError> {
        self.membership(context, key, expected_revision, group, subject, true)
            .await
    }

    /// Remove a membership, withdrawing the group from subsequent
    /// IAM-resolved contexts (login/session resolution and test
    /// resolvers). The production JWT bearer principal carries no
    /// IAM groups, so removal changes no bearer decision until
    /// reissue or IAM resolution (fail-closed).
    pub async fn remove_membership(
        &self,
        context: &VerifiedContext,
        key: IdempotencyKey,
        expected_revision: u64,
        group: GroupId,
        subject: PrincipalId,
    ) -> Result<StoredMutation, AdminError> {
        self.membership(context, key, expected_revision, group, subject, false)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn membership(
        &self,
        context: &VerifiedContext,
        key: IdempotencyKey,
        expected_revision: u64,
        group: GroupId,
        subject: PrincipalId,
        add: bool,
    ) -> Result<StoredMutation, AdminError> {
        let operation = if add {
            "add_membership"
        } else {
            "remove_membership"
        };
        let audit_event = if add {
            "Iam.AddMembership"
        } else {
            "Iam.RemoveMembership"
        };
        let fingerprint = format!(
            "{operation}|{}|{}|{}|{}",
            context.principal().subject().as_str(),
            context.account().as_str(),
            group.as_str(),
            subject.as_str()
        );
        if let Some(stored) = self.replay(&key, &fingerprint)? {
            return Ok(stored);
        }
        validate_subject_account(&subject, context.account())?;
        let resource = iam_resource(context.account(), "Group", group.as_str())?;
        let decision_id = self
            .authorize(context, "ManageMembership", &resource)
            .await?;
        let account = context.account().clone();
        self.apply_store(
            key,
            &fingerprint,
            expected_revision,
            audit_event,
            context.principal().subject().clone(),
            account.clone(),
            Some(decision_id),
            move |data: &mut IamData| {
                if !data.groups.contains(&(account.clone(), group.clone())) {
                    return Err(AdminError::GroupNotFound(group.as_str().to_string()));
                }
                if !data.identities.contains_key(&subject) {
                    return Err(AdminError::IdentityNotFound(subject.to_string()));
                }
                let membership = (account, group.clone(), subject.clone());
                if add {
                    if !data.memberships.insert(membership) {
                        return Err(AdminError::InvalidState(format!(
                            "{} is already a member of {}",
                            subject.as_str(),
                            group.as_str()
                        )));
                    }
                } else if !data.memberships.remove(&membership) {
                    return Err(AdminError::MembershipNotFound {
                        group: group.as_str().to_string(),
                        subject: subject.to_string(),
                    });
                }
                Ok(format!("{}|{}", group.as_str(), subject.as_str()))
            },
        )
    }

    /// Attach a policy document (owned by `hodei-policies`) to a
    /// principal or a group. IAM writes only the attachment; the
    /// document and its resource bindings are never copied here, so
    /// an assignment naming an unpublished document grants nothing.
    pub async fn assign_policy(
        &self,
        context: &VerifiedContext,
        key: IdempotencyKey,
        expected_revision: u64,
        target: AssignmentTarget,
        policy_id: impl Into<String>,
    ) -> Result<StoredMutation, AdminError> {
        self.assignment(
            context,
            key,
            expected_revision,
            target,
            policy_id.into(),
            true,
        )
        .await
    }

    /// Detach a policy document from a principal or a group.
    pub async fn unassign_policy(
        &self,
        context: &VerifiedContext,
        key: IdempotencyKey,
        expected_revision: u64,
        target: AssignmentTarget,
        policy_id: impl Into<String>,
    ) -> Result<StoredMutation, AdminError> {
        self.assignment(
            context,
            key,
            expected_revision,
            target,
            policy_id.into(),
            false,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn assignment(
        &self,
        context: &VerifiedContext,
        key: IdempotencyKey,
        expected_revision: u64,
        target: AssignmentTarget,
        policy_id: String,
        attach: bool,
    ) -> Result<StoredMutation, AdminError> {
        if policy_id.is_empty() || policy_id.len() > 128 {
            return Err(AdminError::InvalidInput(
                "policy_id must be non-empty and at most 128 bytes".to_string(),
            ));
        }
        let operation = if attach {
            "assign_policy"
        } else {
            "unassign_policy"
        };
        let action = if attach {
            "AssignPolicy"
        } else {
            "UnassignPolicy"
        };
        let audit_event = if attach {
            "Iam.AssignPolicy"
        } else {
            "Iam.UnassignPolicy"
        };
        let account = context.account().clone();
        if let AssignmentTarget::Principal(subject) = &target {
            validate_subject_account(subject, &account)?;
        }
        let fingerprint = format!(
            "{operation}|{}|{}|{}|{policy_id}",
            context.principal().subject().as_str(),
            account.as_str(),
            target.storage_key()
        );
        if let Some(stored) = self.replay(&key, &fingerprint)? {
            return Ok(stored);
        }
        let resource = iam_resource(&account, "Policy", &policy_id)?;
        let decision_id = self.authorize(context, action, &resource).await?;
        self.apply_store(
            key,
            &fingerprint,
            expected_revision,
            audit_event,
            context.principal().subject().clone(),
            account.clone(),
            Some(decision_id),
            move |data: &mut IamData| {
                match &target {
                    AssignmentTarget::Principal(subject) => {
                        if !data.identities.contains_key(subject) {
                            return Err(AdminError::IdentityNotFound(subject.to_string()));
                        }
                    }
                    AssignmentTarget::Group(group) => {
                        if !data.groups.contains(&(account.clone(), group.clone())) {
                            return Err(AdminError::GroupNotFound(group.as_str().to_string()));
                        }
                    }
                }
                let record = AssignmentRecord {
                    account,
                    target: target.clone(),
                    policy_id: policy_id.clone(),
                };
                if attach {
                    if !data.assignments.insert(record) {
                        return Err(AdminError::InvalidState(format!(
                            "policy {policy_id} is already assigned to {}",
                            target.storage_key()
                        )));
                    }
                } else if !data.assignments.remove(&record) {
                    return Err(AdminError::AssignmentNotFound {
                        policy_id,
                        target: target.storage_key(),
                    });
                }
                Ok(format!("{}|{policy_id}", target.storage_key()))
            },
        )
    }
}

/// Resolve one verified external identity against a store: the
/// single read path shared by the service and the authn port.
pub fn resolve_from_store(
    store: &dyn IamStore,
    external: &ExternalIdentity,
) -> Option<LinkedIdentity> {
    let subject = store.linked_subject(external.issuer(), external.subject())?;
    let view = store.identity(&subject)?;
    if view.status != IdentityStatus::Active {
        return None;
    }
    let groups = store.groups_of(&view.account, &subject);
    Some(LinkedIdentity {
        subject: view.subject,
        account: view.account,
        groups,
        attributes: view.attributes,
    })
}

/// `hodei-authn`'s link-resolution port over an [`IamStore`].
pub struct IamLinkResolver {
    store: Arc<dyn IamStore>,
}

#[async_trait]
impl IdentityLinkResolver for IamLinkResolver {
    async fn resolve(
        &self,
        external: &ExternalIdentity,
    ) -> Result<Option<LinkedIdentity>, AuthnError> {
        Ok(resolve_from_store(self.store.as_ref(), external))
    }
}

pub(crate) fn validate_subject_account(
    subject: &PrincipalId,
    account: &AccountId,
) -> Result<(), AdminError> {
    let hrn: Hrn = subject
        .as_str()
        .parse()
        .map_err(|error| AdminError::InvalidSubject(format!("{error}")))?;
    if hrn.service() != "iam" || !matches!(hrn.resource_type(), "User" | "ServiceAccount") {
        return Err(AdminError::InvalidSubject(
            "subject must be an IAM User or ServiceAccount HRN".to_string(),
        ));
    }
    if hrn.account() != account.as_str() {
        return Err(AdminError::WrongAccount);
    }
    Ok(())
}

pub(crate) fn subject_path(subject: &PrincipalId) -> &str {
    subject
        .as_str()
        .rsplit(':')
        .next()
        .unwrap_or(subject.as_str())
        .rsplit('/')
        .next()
        .unwrap_or(subject.as_str())
}

pub(crate) fn iam_resource(
    account: &AccountId,
    resource_type: &str,
    resource_id: &str,
) -> Result<ResourceRef, AdminError> {
    let hrn = Hrn::new(
        "hodei",
        "iam",
        "",
        account.as_str(),
        resource_type,
        resource_id,
    )
    .map_err(|error| AdminError::InvalidInput(error.to_string()))?;
    ResourceRef::new(hrn).map_err(|error| AdminError::InvalidInput(error.to_string()))
}
