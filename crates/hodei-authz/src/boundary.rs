//! Authority boundaries: session limits that only reduce authority
//! (PROP-I-08, CTR-14).
//!
//! A boundary is an explicit ceiling over actions and resource HRNs.
//! The only composition defined here is intersection: the effective
//! boundary of a role session is the role ceiling intersected with the
//! boundary requested at assumption time, so neither side can widen
//! the other. There is no "unbounded" boundary value: an empty action
//! or resource set allows nothing (fail-closed), and a role ceiling
//! that wants breadth must enumerate it.

use std::collections::BTreeSet;
use std::sync::Arc;

use hodei_hrn::Hrn;

use crate::decision::{AuthorizationOutcome, DenyReason};
use crate::model::{ActionId, AuthorizationRequest};
use crate::ports::Authorizer;

/// Why a request fell outside its authority boundary. Surfaced as the
/// [`DenyReason`] of a boundary denial so audit can tell "policy said
/// no" apart from "the session never carried this authority".
pub const BOUNDARY_DENY_REASON: &str = "outside authority boundary";

/// An explicit ceiling over (action, resource) pairs.
///
/// Actions are held as canonical Cedar action UIDs
/// ([`ActionId::to_cedar_uid`]); resources as HRN string prefixes: a
/// resource is inside when its canonical HRN string starts with one of
/// the prefixes. Prefixes are the whole scope language at this layer;
/// narrower matching belongs to the policies that evaluate inside the
/// boundary, never to widening it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AuthorityBoundary {
    actions: BTreeSet<String>,
    resource_prefixes: BTreeSet<String>,
}

impl AuthorityBoundary {
    /// Build from typed actions and HRN prefixes. Prefixes must be
    /// non-empty; an empty prefix would match every resource, which is
    /// exactly the silent widening this type exists to prevent.
    pub fn new(
        actions: impl IntoIterator<Item = ActionId>,
        resource_prefixes: impl IntoIterator<Item = impl Into<String>>,
    ) -> Result<Self, BoundaryError> {
        let actions: BTreeSet<String> = actions
            .into_iter()
            .map(|action| action.to_cedar_uid())
            .collect();
        let mut prefixes = BTreeSet::new();
        for prefix in resource_prefixes {
            let prefix = prefix.into();
            if prefix.is_empty() {
                return Err(BoundaryError::EmptyResourcePrefix);
            }
            prefixes.insert(prefix);
        }
        Ok(Self {
            actions,
            resource_prefixes: prefixes,
        })
    }

    /// The bounded-nothing boundary: permits no action on no resource.
    #[must_use]
    pub fn empty() -> Self {
        Self::default()
    }

    /// Canonical Cedar UIDs of the actions inside this boundary.
    pub fn actions(&self) -> &BTreeSet<String> {
        &self.actions
    }

    /// HRN prefixes inside this boundary.
    pub fn resource_prefixes(&self) -> &BTreeSet<String> {
        &self.resource_prefixes
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.actions.is_empty() || self.resource_prefixes.is_empty()
    }

    /// Intersection: actions both sides allow, and the narrower of
    /// every pair of prefixes that overlap. The result never allows a
    /// pair either operand forbids, so composing a role ceiling with a
    /// session boundary can only ever reduce authority.
    #[must_use]
    pub fn intersect(&self, other: &Self) -> Self {
        let actions: BTreeSet<String> =
            self.actions.intersection(&other.actions).cloned().collect();
        let mut resource_prefixes = BTreeSet::new();
        for prefix in &self.resource_prefixes {
            for other_prefix in &other.resource_prefixes {
                if prefix.starts_with(other_prefix.as_str()) {
                    resource_prefixes.insert(prefix.clone());
                } else if other_prefix.starts_with(prefix.as_str()) {
                    resource_prefixes.insert(other_prefix.clone());
                }
            }
        }
        Self {
            actions,
            resource_prefixes,
        }
    }

    /// Whether this boundary carries the pair at all, before any
    /// policy evaluation: action enumerated and resource under a
    /// declared prefix.
    #[must_use]
    pub fn allows(&self, action: &ActionId, resource: &Hrn) -> bool {
        if !self.actions.contains(&action.to_cedar_uid()) {
            return false;
        }
        let resource = resource.to_string();
        self.resource_prefixes
            .iter()
            .any(|prefix| resource.starts_with(prefix.as_str()))
    }
}

/// Why a boundary could not be built as declared.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum BoundaryError {
    #[error("resource prefix must not be empty (an empty prefix would match every resource)")]
    EmptyResourcePrefix,
}

/// [`Authorizer`] wrapper that intersects every request with one
/// authority boundary before the inner evaluator runs.
///
/// A request outside the boundary is an explicit boundary [`Deny`]:
/// the inner evaluator is never consulted, so no policy document —
/// however permissive — can widen authority the session does not
/// carry. Inside the boundary, the inner outcome passes through
/// unchanged (including its own `Deny` and `Indeterminate`), and the
/// mandatory guarantees of the surrounding profile still apply on top
/// when this wrapper sits under `GuaranteedAuthorizer`.
pub struct BoundedAuthorizer<A> {
    inner: Arc<A>,
    boundary: AuthorityBoundary,
}

impl<A> BoundedAuthorizer<A> {
    pub fn new(inner: Arc<A>, boundary: AuthorityBoundary) -> Self {
        Self { inner, boundary }
    }

    pub fn boundary(&self) -> &AuthorityBoundary {
        &self.boundary
    }
}

impl<A: Authorizer> Authorizer for BoundedAuthorizer<A> {
    fn decide(&self, request: &AuthorizationRequest) -> AuthorizationOutcome {
        if !self
            .boundary
            .allows(request.action(), request.resource().hrn())
        {
            return AuthorizationOutcome::Deny(DenyReason::Other(BOUNDARY_DENY_REASON.to_string()));
        }
        self.inner.decide(request)
    }
}
