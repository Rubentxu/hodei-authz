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
//! The shipped [`InMemoryIamStore`] is process-local: physical
//! durability across restarts belongs to a proprietary-store adapter
//! behind the [`IamStore`] port and is declared pending, not
//! simulated. The remote profile is the same service behind a
//! remote `AuthorizationPort` adapter; this crate claims no real
//! remote deployment.

pub mod model;
pub mod service;
pub mod store;

pub use model::{
    AdminError, AssignmentTarget, AssignmentView, AuditEvent, AuditOutcome, IdempotencyKey,
    IdentityStatus, IdentityView, StoredMutation,
};
pub use service::{IamAdminService, IamLinkResolver, resolve_from_store};
pub use store::{
    ApplyRequest, AssignmentRecord, IamData, IamStore, IdentityRecord, InMemoryIamStore,
    MutationClosure,
};
