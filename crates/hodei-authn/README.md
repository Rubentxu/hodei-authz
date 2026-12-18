# hodei-authn

Reusable human authentication (OIDC authorization code + PKCE) for
Hodei products: trusted provider selection, verified
`(issuer, subject)` linking through IAM's port, and bounded,
per-provider JWKS rotation — with no Axum or tonic in the core.

Ownership (base-reusable contract): `hodei-authn` owns credential
verification, login flows and login evidence. IAM owns people,
issuer–subject links and memberships; this crate only asks through
`IdentityLinkResolver` and never invents a link — in particular it
never links by email. Authorization stays in `hodei-authz`: the
verified outcome is a `PrincipalClaims` that the consumer wraps with
`hodei_authz::verify_principal`.

## Layers and features

| Feature | Contents |
| --- | --- |
| (none, default) | Core: `ProviderConfig`, `ProviderRegistry`, `OidcLoginFlow`, JWKS cache, `OidcBearerAuthenticator`, transaction store, login sessions (`SessionService`: start/validate/logout, refresh, revocation re-checks). No HTTP client, no web framework. |
| `http` | Reqwest adapters: discovery (`fetch_discovery`, issuer must match byte-for-byte), token endpoint (code exchange and refresh), JWKS fetcher. |
| `axum` | Browser handlers `GET /auth/login`, `GET /auth/callback`, `GET /me`, `POST /auth/logout` for the embedded profile. |

Features are additive. Browser login is HTTP/OIDC only; there is no
gRPC login surface. After the callback, a product `CallbackSink`
still decides the redirect; with sessions wired the handlers mint
the login session (opaque httpOnly cookie + double-submit CSRF
cookie) and serve `/me` and logout from it.

## Guarantees exercised by the fixture tests

- Code + PKCE (S256), state and nonce round-trip against a loopback
  reference IdP; callback consumes the transaction exactly once.
- Selection is by configured provider id only. An invalid credential
  under the selected provider fails without consulting any other
  provider (counting-spy tests, including a valid-for-the-weak-provider
  control token).
- Linking is by verified `(issuer, subject)` only. A token whose email
  matches a linked user but whose subject is not linked is rejected.
- Wrong issuer, audience, nonce and expiry each fail closed.
- Remote JWKS keys cache per provider with a freshness bound, a
  minimum refresh interval (unknown-`kid` refresh amplification is
  capped), and a maximum key count. Rotation reloads without restart;
  local JWKS and HS256 rotation require restart, and configuration
  says so (`RotationPolicy`).
- Identity-proof material (codes, verifiers, tokens, client secrets)
  lives in redacted containers separate from the verified principal,
  is never logged, and never serializes into config dumps.
- Login sessions are server-side records keyed by the SHA-256 of the
  opaque cookie id, with declared idle/absolute bounds and a
  freshness commitment for revocation re-checks. The default
  commitment is authoritative: every validation re-resolves the
  `(issuer, subject)` link and compares the evidence snapshot, so a
  withdrawn link or changed groups/account invalidates the session
  on that request. A bounded profile honours revocation within its
  declared bound, never later. Refresh (when the provider grants a
  refresh token) requires a fresh verified `id_token`, rotates the
  refresh token, and never extends the absolute bound.
- Web and API profiles stay separate: `/me` and the session-cookie
  mutations ignore `Authorization: Bearer` entirely, mutations
  additionally require the `x-csrf-token` header (double-submit),
  and logout is local unless federated logout is explicitly
  requested *and* the provider advertised `end_session_endpoint` —
  the response says which scope actually happened.

## Configuration duties of the composition root

1. Resolve discovery at startup (`fetch_discovery`) and build
   `ProviderConfig`s from trusted values. The registry re-validates
   every provider and fails construction on any violation.
2. Declare exactly one purpose per provider: `HumanLogin` (client id
   is the id-token audience) or `ResourceServer` (bearer audience).
3. Supply secrets (`client_secret`, HS256 key) as material obtained
   from Secret references. Values files carry references, never
   inline secrets; serialization of this crate's config redacts them.
4. Inject the IAM `IdentityLinkResolver` and, for remote providers, a
   `JwksFetcher`/`TokenEndpoint` (the `http` feature provides them).
5. For browser sessions, build a `SessionService` over a
   `SessionStore` with the same resolver (its re-checks are the
   revocation source) and an explicit `SessionPolicy`; pass the
   `OidcLoginFlow` as refresher when the provider grants refresh
   tokens. The in-memory store is process-local — single replica —
   until a shared `SessionStore` implementation exists.

Non-goals: passwords, MFA, SAML/LDAP/SCIM, user administration,
device/browser CLI login flows (built only when a concrete consumer
needs one), back-channel session termination. Those belong to later
HSP-57x units.

## Tests

```sh
cargo test -p hodei-authn --features http,axum
```

The fixture IdP (`tests/oidc_flow_it.rs`) is loopback-only. Its RSA
keys under `tests/fixtures/` are test-only key pairs generated for
this suite; never use them anywhere else.
