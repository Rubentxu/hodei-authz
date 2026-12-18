# hodei-iam

Reusable IAM administration for Hodei products: identities,
`(issuer, subject)` links, groups, memberships and policy
assignments — administered through the existing authorization gate,
so adding or removing a membership changes a real decision instead
of editing an isolated registry.

Ownership (base-reusable contract): IAM owns people/workloads,
issuer–subject links, memberships, groups and identity assignments.
`hodei-policies` owns policy documents and resource bindings; this
crate stores only the assignment (who a policy is attached to), never
a copy of a document. `hodei-authn` asks for links through its
`IdentityLinkResolver` port; this crate implements that port, so the
resolver is also the session layer's revocation source: a suspended
identity or withdrawn membership is visible on the next resolution.

## Administration contract

- Every mutation is decided by the gate first: the acting
  administrator's verified context is presented to the common
  `AuthorizationPort` with an `iam` action on the target resource.
  Only `Permit` mutates; `Deny`/`Indeterminate` refuse without side
  effects (and leave a refused audit event).
- Mutations carry an expected revision and an idempotency key bound
  to caller, account and payload: a replayed key returns the stored
  result without re-applying, the same key with a different payload
  is refused, and a stale expected revision conflicts.
- The audit event of an applied mutation is appended under the same
  lock as the mutation itself (in-process atomicity). The shipped
  store is in-memory: it does not survive a restart. Physical
  durability is the proprietary-store adapter's job behind the
  `IamStore` port and is declared, not simulated.
- The first administrator is created by an explicit, auditable
  one-shot bootstrap (`bootstrap_admin`), never by an open endpoint:
  a second bootstrap is refused, and without a granted gate decision
  no administration happens.

Remote profile: the gate port is the same `AuthorizationPort` used
embedded or behind a remote transport; the traversal is exercised
against a simulated transport in tests. A real remote deployment
(HVP) is not claimed by this crate.
