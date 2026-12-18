//! Effective authorization: revisions, bound permits and mandatory guarantees.
//!
//! The pure decision table ([`crate::decision::apply_mandatory_guarantees`])
//! only means something when the failures are actually computed and applied
//! on the real path. This module wires that computation in: a
//! [`GuaranteeContext`] is built by the *trusted* composition from
//! authoritative sources (workload credential for the caller, resource
//! owner for generation, policies store for the binding and revision, IAM
//! for revocation), never from client-supplied attributes, and
//! [`mandatory_failures`] turns it into the indeterminate causes that block.
//!
//! A [`Permit`] binds one authorization outcome to the account, resource
//! HRN and generation, action and effective policy revision it was issued
//! for. The use case that acts re-verifies that binding
//! ([`Permit::verify_at_use`]) instead of treating a past `Permit` as a
//! transferable bearer.

use std::sync::Arc;

use hodei_hrn::Hrn;
use thiserror::Error;

use crate::decision::{
    AuthorizationOutcome, IndeterminateReason, MandatoryGuarantee, apply_mandatory_guarantees,
};
use crate::explain::DecisionId;
use crate::model::{AccountId, ActionId, AuthorizationRequest, ResourceRef};
use crate::ports::Authorizer;
use crate::vocabulary::{
    CallerId, FreshnessPolicy, PolicyBinding, PolicyRevision, ResourceGeneration,
};

/// The three revisions of one policy change, in lifecycle order.
///
/// `written` is persisted (a draft grants nothing), `published` is the
/// validated set activated for evaluation, and `effective` is the revision
/// consumers have actually converged on for the declared scope. They are
/// monotonic: `effective <= published <= written`. A change is only
/// announced effective for a scope when `effective` reaches it; until then
/// consumers that require a minimum revision must not authorize from it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EffectiveRevision {
    written: PolicyRevision,
    published: PolicyRevision,
    effective: PolicyRevision,
}

impl EffectiveRevision {
    /// Build from the three lifecycle revisions, rejecting a set whose
    /// ordering would announce an unpublished or unwritten revision as live.
    pub fn new(
        written: PolicyRevision,
        published: PolicyRevision,
        effective: PolicyRevision,
    ) -> Result<Self, EffectiveRevisionError> {
        if published > written || effective > published {
            return Err(EffectiveRevisionError::OutOfOrder);
        }
        Ok(Self {
            written,
            published,
            effective,
        })
    }

    /// A single revision that is written, published and effective at once
    /// (the standalone authoritative profile converges immediately).
    #[must_use]
    pub fn converged(revision: PolicyRevision) -> Self {
        Self {
            written: revision,
            published: revision,
            effective: revision,
        }
    }

    pub fn written(&self) -> PolicyRevision {
        self.written
    }

    pub fn published(&self) -> PolicyRevision {
        self.published
    }

    /// The revision a decision may claim to have evaluated.
    pub fn effective(&self) -> PolicyRevision {
        self.effective
    }

    /// Whether `minimum` has converged: consumers requiring it authorize
    /// only when this holds.
    #[must_use]
    pub fn reaches(&self, minimum: PolicyRevision) -> bool {
        self.effective >= minimum
    }
}

/// Why three revisions are not a lifecycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum EffectiveRevisionError {
    #[error(
        "policy revisions out of order: effective must not exceed published, nor published written"
    )]
    OutOfOrder,
}

/// One bound permission: the outcome of one evaluation, tied to exactly
/// the account, resource (HRN and generation), action and effective policy
/// revision it was decided for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Permit {
    account: AccountId,
    resource: Hrn,
    generation: Option<ResourceGeneration>,
    action: ActionId,
    revision: EffectiveRevision,
    decision_id: Option<DecisionId>,
}

impl Permit {
    /// Issue a permit from a completed evaluation. `resource` is the
    /// owner-resolved reference (HRN, account derived from it, generation
    /// when the owner recorded one).
    pub fn issue(
        account: AccountId,
        resource: &ResourceRef,
        action: ActionId,
        revision: EffectiveRevision,
    ) -> Self {
        Self {
            account,
            resource: resource.hrn().clone(),
            generation: resource.generation(),
            action,
            revision,
            decision_id: None,
        }
    }

    pub fn account(&self) -> &AccountId {
        &self.account
    }

    pub fn resource(&self) -> &Hrn {
        &self.resource
    }

    pub fn generation(&self) -> Option<ResourceGeneration> {
        self.generation
    }

    pub fn action(&self) -> &ActionId {
        &self.action
    }

    pub fn revision(&self) -> EffectiveRevision {
        self.revision
    }

    /// Bind this permit to the decision that issued it. The business
    /// result confirmed later references the same decision id under its
    /// own event id; the permit alone never proves the result happened
    /// (PROP-I-12, CTR-18).
    #[must_use]
    pub fn with_decision_id(mut self, decision_id: DecisionId) -> Self {
        self.decision_id = Some(decision_id);
        self
    }

    /// The decision that issued this permit, when composition bound one.
    #[must_use]
    pub fn decision_id(&self) -> Option<&DecisionId> {
        self.decision_id.as_ref()
    }

    /// Re-verify the binding at the moment of acting.
    ///
    /// The use case calls this with the *current* account, resource,
    /// action and effective revision: any drift (another account, another
    /// resource or generation, another action, a policy revision that has
    /// moved on) rejects the permit instead of acting on a stale decision.
    /// A permit recorded without a generation (legacy resource) matches
    /// only a resource that also records none, and vice versa: silence is
    /// not equality.
    pub fn verify_at_use(
        &self,
        account: &AccountId,
        resource: &ResourceRef,
        action: &ActionId,
        current_effective: EffectiveRevision,
    ) -> Result<(), PermitError> {
        if &self.account != account {
            return Err(PermitError::AccountMismatch);
        }
        if &self.resource != resource.hrn() {
            return Err(PermitError::ResourceMismatch);
        }
        if self.generation != resource.generation() {
            return Err(PermitError::GenerationMismatch);
        }
        if &self.action != action {
            return Err(PermitError::ActionMismatch);
        }
        if self.revision.effective() != current_effective.effective() {
            return Err(PermitError::RevisionMismatch);
        }
        Ok(())
    }
}

/// Why a permit no longer binds to the operation it is presented for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum PermitError {
    #[error("permit was issued for another account")]
    AccountMismatch,
    #[error("permit was issued for another resource")]
    ResourceMismatch,
    #[error("permit was issued for another resource generation")]
    GenerationMismatch,
    #[error("permit was issued for another action")]
    ActionMismatch,
    #[error("permit was issued at another effective policy revision")]
    RevisionMismatch,
}

/// Trusted facts the mandatory guarantees are computed from.
///
/// Every field comes from its authorized source (see
/// [`crate::vocabulary::authority_for`]); the invoking client contributes
/// none of them. `now_secs` and `facts_at_secs` are caller-supplied unix
/// seconds so the core stays clock-free and tests control time.
#[derive(Debug, Clone)]
pub struct GuaranteeContext {
    /// Caller identities admitted for this operation, from workload
    /// credentials. Empty means the profile does not authenticate the
    /// caller separately (the subject authentication has already run).
    expected_callers: Vec<CallerId>,
    /// The policies-owned binding of the resource, when the profile binds
    /// decisions to one. `None` is the legacy path: no generation or
    /// revision guarantee is claimed.
    binding: Option<PolicyBinding>,
    /// Effective revision the evaluation ran (or runs) against.
    effective_revision: Option<EffectiveRevision>,
    /// Freshness bound of the configured profile.
    freshness: FreshnessPolicy,
    /// When the facts behind the request were issued/authoritative.
    facts_at_secs: i64,
    /// Decision instant.
    now_secs: i64,
    /// Whether any session or grant behind the request is revoked, per IAM.
    revoked: bool,
}

impl GuaranteeContext {
    pub fn new(freshness: FreshnessPolicy, facts_at_secs: i64, now_secs: i64) -> Self {
        Self {
            expected_callers: Vec::new(),
            binding: None,
            effective_revision: None,
            freshness,
            facts_at_secs,
            now_secs,
            revoked: false,
        }
    }

    /// Admit only these workload callers for the operation.
    #[must_use]
    pub fn with_expected_callers(mut self, callers: Vec<CallerId>) -> Self {
        self.expected_callers = callers;
        self
    }

    /// Bind decisions to this policies-owned resource binding.
    #[must_use]
    pub fn with_binding(
        mut self,
        binding: PolicyBinding,
        effective_revision: EffectiveRevision,
    ) -> Self {
        self.binding = Some(binding);
        self.effective_revision = Some(effective_revision);
        self
    }

    /// Record that the session/grant behind the request was revoked.
    #[must_use]
    pub fn with_revoked(mut self, revoked: bool) -> Self {
        self.revoked = revoked;
        self
    }

    /// The bindings decisions are tied to, when the profile binds them.
    #[must_use]
    pub fn binding(&self) -> Option<&PolicyBinding> {
        self.binding.as_ref()
    }

    /// The effective revision decisions are evaluated at, when bound.
    #[must_use]
    pub fn effective_revision(&self) -> Option<EffectiveRevision> {
        self.effective_revision
    }

    /// The freshness bound of the configured profile.
    #[must_use]
    pub fn freshness(&self) -> FreshnessPolicy {
        self.freshness
    }

    /// Whether any session or grant behind the request is revoked.
    #[must_use]
    pub fn is_revoked(&self) -> bool {
        self.revoked
    }

    /// When the facts behind the request were issued (unix seconds).
    #[must_use]
    pub fn facts_at_secs(&self) -> i64 {
        self.facts_at_secs
    }

    /// The decision instant (unix seconds).
    #[must_use]
    pub fn now_secs(&self) -> i64 {
        self.now_secs
    }
}

/// Compute the mandatory-guarantee failures for one request, each
/// labelled with the guarantee that failed.
///
/// The verified identity guarantee needs no computation here: a request
/// already carries a `VerifiedContext`, constructible only through
/// `verify_principal`. The workload-caller admission check is labelled
/// [`MandatoryGuarantee::VerifiedIdentity`]: an absent or foreign caller
/// is an identity-context failure (`MissingContext`), reported under
/// the identity guarantee so explanations keep one row per guarantee.
/// Every other guarantee is checked against [`GuaranteeContext`]; order
/// is contract order and the first failure dominates, matching
/// [`apply_mandatory_guarantees`].
#[must_use]
pub fn mandatory_failures_labeled(
    request: &AuthorizationRequest,
    guarantees: &GuaranteeContext,
) -> Vec<(MandatoryGuarantee, IndeterminateReason)> {
    let mut failures = Vec::new();

    // Caller: identified by its own workload credential, never chosen by
    // the invoking client. When the profile admits named callers, an
    // absent or foreign caller blocks before any policy is consulted.
    if !guarantees.expected_callers.is_empty() {
        let caller_ok = request
            .context()
            .caller()
            .is_some_and(|caller| guarantees.expected_callers.contains(caller));
        if !caller_ok {
            failures.push((
                MandatoryGuarantee::VerifiedIdentity,
                IndeterminateReason::MissingContext,
            ));
        }
    }

    // Account scope: principal and resource must share an account. The
    // resource owner derives the resource account from the HRN; the
    // principal account came through verified claims.
    if !request.is_same_account() {
        failures.push((
            MandatoryGuarantee::AccountScope,
            IndeterminateReason::Other("account scope mismatch".to_string()),
        ));
    }

    // Resource generation and policy revision, from the policies-owned
    // binding: a retired binding, a recreated resource generation or a
    // superseded effective revision never authorize.
    if let Some(binding) = &guarantees.binding {
        if !binding.applies_to_resource(request.resource()) {
            failures.push((
                MandatoryGuarantee::ResourceGeneration,
                IndeterminateReason::Other(
                    "policy binding does not apply to this resource generation".to_string(),
                ),
            ));
        }
        if let Some(revision) = guarantees.effective_revision
            && revision.effective() != binding.policy_revision()
        {
            failures.push((
                MandatoryGuarantee::PolicyRevision,
                IndeterminateReason::Other(
                    "effective policy revision is not the bound revision".to_string(),
                ),
            ));
        }
    }

    // Freshness and revocation, from the profile bound and IAM state.
    if let Err(reason) = guarantees
        .freshness
        .check(guarantees.facts_at_secs, guarantees.now_secs)
    {
        failures.push((MandatoryGuarantee::Freshness, reason));
    }
    if guarantees.revoked {
        failures.push((MandatoryGuarantee::NotRevoked, IndeterminateReason::Revoked));
    }

    failures
}

/// Compute the mandatory-guarantee failures for one request.
///
/// The verified identity guarantee needs no computation here: a request
/// already carries a `VerifiedContext`, constructible only through
/// `verify_principal`. Every other guarantee is checked against
/// [`GuaranteeContext`]; the first failure wins, matching
/// [`apply_mandatory_guarantees`].
#[must_use]
pub fn mandatory_failures(
    request: &AuthorizationRequest,
    guarantees: &GuaranteeContext,
) -> Vec<IndeterminateReason> {
    mandatory_failures_labeled(request, guarantees)
        .into_iter()
        .map(|(_, reason)| reason)
        .collect()
}

/// Synchronous [`Authorizer`] wrapper that applies the mandatory
/// guarantees around an inner evaluator.
///
/// The guarantee context is produced per request by a trusted provider
/// (composition code reading authoritative sources), so time and facts are
/// never frozen at construction. A failure dominates any engine outcome,
/// including `Deny`, exactly as the decision table requires.
pub struct GuaranteedAuthorizer<A> {
    inner: Arc<A>,
    guarantees: Arc<dyn Fn(&AuthorizationRequest) -> GuaranteeContext + Send + Sync>,
}

impl<A: Authorizer> GuaranteedAuthorizer<A> {
    pub fn new(
        inner: Arc<A>,
        guarantees: impl Fn(&AuthorizationRequest) -> GuaranteeContext + Send + Sync + 'static,
    ) -> Self {
        Self {
            inner,
            guarantees: Arc::new(guarantees),
        }
    }
}

impl<A: Authorizer> Authorizer for GuaranteedAuthorizer<A> {
    fn decide(&self, request: &AuthorizationRequest) -> AuthorizationOutcome {
        let failures = mandatory_failures(request, &(self.guarantees)(request));
        apply_mandatory_guarantees(self.inner.decide(request), &failures)
    }
}
