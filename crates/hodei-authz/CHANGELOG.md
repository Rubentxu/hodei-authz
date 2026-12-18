# Changelog

## 0.1.4 — autorizacion efectiva: garantias cableadas, permiso vinculado y adaptador remoto

- Added `effective`: `EffectiveRevision` (written/published/effective in
  lifecycle order), `Permit` bound to account, resource HRN/generation,
  action and effective revision with `verify_at_use`, `GuaranteeContext`
  from trusted sources only, `mandatory_failures` computing the failures
  of the decision table per request, and `GuaranteedAuthorizer` applying
  them around any synchronous authorizer (the wiring the table lacked).
- Added `remote` (feature `hvp`): `AuthorizationTransport` seam and
  `RemoteAuthorizationPort` enforcing the deadline with a timer, mapping
  every transport failure and unrecognized decision value to a blocking
  `Indeterminate`, applying the same mandatory guarantees as the local
  adapter, and never falling back to a local or stale decision. The gRPC
  client itself stays with the service SDKs.

## 0.1.3 — vocabulario unificado, garantias y configuracion versionada

- Added `vocabulary`: `authority_for` data-authority table, `ExternalIdentity`
  (issuer-subject), `CallerId`, `RoleId`, `LoginSession`/`RoleSession` with
  revocation, `FreshnessPolicy` per profile, `ResourceGeneration`, and
  `PolicyBinding` (owner, generation, retire/recreate lifecycle).
- Added `config`: `SecurityConfig` with separated execution / data-authority /
  deployment axes, explicit precedence and `CONFIG_SCHEMA_VERSION` (1).
- Added the decision table: `MandatoryGuarantee`, `apply_mandatory_guarantees`,
  and `IndeterminateReason::{StaleFacts, Revoked, UnrecognizedDecision}`.
- Added `UnverifiedPrincipalInput`: decoded transport input downgrades only to
  unverified claims; no path builds `VerifiedContext` from it.
- `PrincipalClaims`/`VerifiedPrincipal` carry external identity, actor and
  effective role; `VerifiedContext` carries the caller; `ResourceRef` records
  the resource generation. All additive over 0.1.2.
- Deserialization of `SecurityConfig` and `FreshnessPolicy` now applies
  the same validation as the constructors (`validate()` / profile bound
  rule): unknown schema versions, forbidden freshness bounds and
  contradictory axis combinations are rejected at the serde boundary.
- Bounded profiles: feature `local` (default) adds in-process Cedar
  evaluation; feature `hvp` declares the remote-service capability
  without linking Cedar. `SecurityConfig::validate_for_startup`
  rejects a binary compiled without the capability its profile
  requires. The async application port `AuthorizationPort` and its
  local adapter sit beside the synchronous `Authorizer`, whose
  signature is unchanged; `PolicyStore::load_all_policies` (the only
  method exposing a Cedar `PolicySet`) is local-only.


## 0.1.1 — typed authorization core

- Added the typed authorization contract (`PrincipalClaims`, `VerifiedPrincipal`,
  `VerifiedContext`, `ResourceRef`, `ActionId`, `AuthorizationRequest`,
  `Permit`/`Deny`/`Indeterminate`) and the authentication/authorization ports.
- Added the fail-closed `CedarAuthorizer` with schema validation, action groups,
  request attributes and diagnostics.
- Added `HrnCedarMapper` with canonical HRN scope and group/resource parents.
- These APIs are additive; `hodei-authz 0.1.0` does not contain them.
