# Changelog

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


## 0.1.1 — typed authorization core

- Added the typed authorization contract (`PrincipalClaims`, `VerifiedPrincipal`,
  `VerifiedContext`, `ResourceRef`, `ActionId`, `AuthorizationRequest`,
  `Permit`/`Deny`/`Indeterminate`) and the authentication/authorization ports.
- Added the fail-closed `CedarAuthorizer` with schema validation, action groups,
  request attributes and diagnostics.
- Added `HrnCedarMapper` with canonical HRN scope and group/resource parents.
- These APIs are additive; `hodei-authz 0.1.0` does not contain them.
