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
| (none, default) | Core: `ProviderConfig`, `ProviderRegistry`, `OidcLoginFlow`, JWKS cache, `OidcBearerAuthenticator`, transaction store. No HTTP client, no web framework. |
| `http` | Reqwest adapters: discovery (`fetch_discovery`, issuer must match byte-for-byte), token endpoint, JWKS fetcher. |
| `axum` | Browser handlers `GET /auth/login` and `GET /auth/callback` for the embedded profile. |

Features are additive. Browser login is HTTP/OIDC only; there is no
gRPC login surface. After the callback, a product `CallbackSink`
establishes its own session — session issuance and revocation are a
later concern (HSP-571), not this crate's.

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

Non-goals: passwords, MFA, SAML/LDAP/SCIM, user administration,
session revocation UX. Those belong to later HSP-57x units.

## Tests

```sh
cargo test -p hodei-authn --features http,axum
```

The fixture IdP (`tests/oidc_flow_it.rs`) is loopback-only. Its RSA
keys under `tests/fixtures/` are test-only key pairs generated for
this suite; never use them anywhere else.
