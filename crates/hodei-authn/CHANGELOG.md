# Changelog

## 0.2.0

- HSP-571 (PROP-I-06): observable login sessions and revocation.
  `SessionService` mints server-side sessions after a verified
  login (store keyed by session-id hash; CSRF token hashed;
  refresh/`id_token` material in redacted containers), with
  declared idle/absolute bounds and a freshness commitment for
  revocation re-checks through the IAM link port — authoritative
  by default (re-resolve and compare evidence on every
  validation), bounded profiles honouring revocation within
  their declared bound. Refresh requires a fresh verified
  `id_token`, rotates the refresh token and never extends the
  absolute bound. `axum` handlers add `GET /me` and
  `POST /auth/logout` (local by default; federated only when
  explicitly requested and advertised via discovery
  `end_session_endpoint`), httpOnly session cookie plus
  double-submit CSRF cookie, and header-checked mutations.
  Web routes ignore bearer credentials by construction.
- Discovery now carries `end_session_endpoint`; token responses
  carry `refresh_token`/`expires_in`; `TokenEndpoint::refresh`
  added (default: capability absent); `OidcLoginFlow::refresh_login`
  added.

## 0.1.0

- Initial release (HSP-570, PROP-I-05): reusable human OIDC login with
  authorization code + PKCE, trusted per-provider configuration with
  startup validation, verified issuer–subject linking through an IAM
  port (never by email), no-fallback provider selection, bounded
  per-provider JWKS caching with declared reload/restart rotation, and
  redacted ephemeral proof containers.
- `http` feature: reqwest discovery/token/JWKS adapters.
- `axum` feature: `/auth/login` and `/auth/callback` browser handlers
  handing the verified principal to a product `CallbackSink`.
