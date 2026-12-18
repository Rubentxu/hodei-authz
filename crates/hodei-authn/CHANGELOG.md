# Changelog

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
