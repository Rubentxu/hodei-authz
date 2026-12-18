//! Explicit authorization outcomes.
//!
//! An outcome is not a `bool`: `Deny` and `Indeterminate` are different
//! failures and both deny access.

/// Why a policy explicitly denied the request.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DenyReason {
    ExplicitForbid,
    NoMatchingPolicy,
    ScopeMismatch,
    Other(String),
}

/// Why the evaluator could not reach a decision.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum IndeterminateReason {
    MissingPolicy,
    MissingContext,
    EvaluationError,
    /// Facts exceed the freshness bound of the configured profile.
    StaleFacts,
    /// The session or grant behind the request was revoked.
    Revoked,
    /// The transport carried a decision value this build does not
    /// recognize. Unknown critical outcomes never permit.
    UnrecognizedDecision,
    Other(String),
}

/// A guarantee the versioned contract requires to be verified before
/// access. These are contract obligations, not consumer preferences: the
/// classification lives here so every profile (embedded, remote,
/// projection) applies the same table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum MandatoryGuarantee {
    /// The principal came through `verify_principal`.
    VerifiedIdentity,
    /// Principal account and resource account bind as the contract requires.
    AccountScope,
    /// Resource generation recorded by its owner matches the binding.
    ResourceGeneration,
    /// Mandatory facts are inside the profile freshness bound.
    Freshness,
    /// No session/grant behind the request is revoked.
    NotRevoked,
    /// The policy revision evaluated is published and bound to the resource.
    PolicyRevision,
}

/// Apply mandatory-guarantee failures to an engine outcome.
///
/// Decision table (identical in every execution profile):
///
/// | Engine outcome | Mandatory failures | Final outcome |
/// | --- | --- | --- |
/// | Permit | none | Permit |
/// | Deny | none | Deny |
/// | Permit / Deny / Indeterminate | any | Indeterminate (first failure) |
///
/// A failure dominates even a `Deny`: if a mandatory guarantee could not
/// be verified, neither answer from the engine is a contract decision.
/// Access is blocked in every non-Permit row; the distinction matters for
/// audit and retry, not for permission.
#[must_use]
pub fn apply_mandatory_guarantees(
    outcome: AuthorizationOutcome,
    failures: &[IndeterminateReason],
) -> AuthorizationOutcome {
    match failures.first() {
        Some(reason) => AuthorizationOutcome::Indeterminate(reason.clone()),
        None => outcome,
    }
}

/// Result of an authorization decision.
///
/// The variants are closed: adding one is a breaking change, and the default
/// behavior of `allows_access` is fail-closed.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthorizationOutcome {
    Permit,
    Deny(DenyReason),
    Indeterminate(IndeterminateReason),
}

impl AuthorizationOutcome {
    pub fn allow() -> Self {
        Self::Permit
    }

    pub fn deny(reason: DenyReason) -> Self {
        Self::Deny(reason)
    }

    pub fn indeterminate(reason: IndeterminateReason) -> Self {
        Self::Indeterminate(reason)
    }

    /// Only `Permit` allows access; `Deny` and `Indeterminate` do not.
    #[must_use]
    pub fn allows_access(&self) -> bool {
        matches!(self, Self::Permit)
    }

    #[must_use]
    pub fn is_permit(&self) -> bool {
        self.allows_access()
    }
}
