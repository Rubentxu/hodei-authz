//! Reusable IAM administration for Hodei (PROP-I-07).
//!
//! IAM owns people/workloads, `(issuer, subject)` links, groups,
//! memberships and identity assignments; `hodei-policies` keeps
//! policy documents and resource bindings, and `hodei-authz` keeps
//! the single decision semantics. Administration here never decides
//! on its own: every mutation presents the administrator's verified
//! context to the common `AuthorizationPort` and only a `Permit`
//! reaches the store, at an expected revision, under an idempotency
//! key bound to caller/account/payload, with its audit event
//! appended under the same lock as the change.
//!
//! Temporary role grants (PROP-I-08) live in [`roles`]: trusted,
//! gated assumption into bounded, revocable role sessions whose
//! effective boundary is the intersection of the role ceiling with
//! the requested boundary, validated under a declared freshness
//! commitment. Delegation on behalf of a user (PROP-I-10) lives in
//! [`delegation`]: a distinct, audience-bound grant conserving
//! actor, subject and the subject's authentication evidence, whose
//! delegated contexts can never administer (AC#4).
//!
//! The shipped [`InMemoryIamStore`] is process-local: physical
//! durability across restarts belongs to a proprietary-store adapter
//! behind the [`IamStore`] port and is declared pending, not
//! simulated. The remote profile is the same service behind a
//! remote `AuthorizationPort` adapter; this crate claims no real
//! remote deployment.

pub mod delegation;
pub mod model;
pub mod roles;
pub mod service;
pub mod store;

pub use delegation::{DelegatedObo, MAX_DELEGATION_SECS, ValidatedDelegation};
pub use model::{
    AdminError, AssignmentTarget, AssignmentView, AuditEvent, AuditOutcome, DelegationError,
    DelegationId, IdempotencyKey, IdentityStatus, IdentityView, RoleDefinitionView,
    RoleSessionError, RoleTrust, StoredMutation,
};
pub use roles::{
    AssumedRoleSession, MAX_ROLE_SESSION_SECS, RoleSessionAuthenticator, ValidatedRoleSession,
    role_group_id,
};
pub use service::{IamAdminService, IamLinkResolver, resolve_from_store};
pub use store::{
    ApplyRequest, AssignmentRecord, CurrentRevocations, DelegationRecord, IamData, IamSnapshot,
    IamStore, IdentityRecord, InMemoryIamStore, MutationClosure, RestorationReport,
    RoleDefinitionRecord, RoleSessionRecord, apply_current_revocations,
};
