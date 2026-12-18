//! Authentication failures. Every message here is safe to log: no variant
//! carries token, code, verifier, client-secret or provider-body material
//! (CTR-19). Detailed token causes exist only as the closed
//! [`InvalidTokenReason`] vocabulary, never as echoed claim values.

use hodei_authz::AuthenticationError;
use thiserror::Error;

/// Why a configuration or registry build was rejected. Reasons are static
/// strings: a dynamic reason could echo operator-supplied values into logs.
pub type ConfigProblem = &'static str;

/// Authentication failure returned by every public operation of this crate.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum AuthnError {
    /// A provider configuration (or the registry as a whole) is invalid.
    /// Startup must fail on this, never degrade to another provider.
    #[error("invalid authentication configuration: {problem}")]
    InvalidConfig {
        /// Static description of the violated invariant.
        problem: ConfigProblem,
    },
    /// No provider is registered under the requested id.
    #[error("unknown authentication provider")]
    UnknownProvider,
    /// The selected provider is not registered for the requested purpose.
    #[error("provider is not configured for this purpose")]
    PurposeMismatch,
    /// No bearer credential was presented.
    #[error("missing credentials")]
    MissingCredentials,
    /// A capability the selected flow needs was never configured (for
    /// example the JWKS fetcher for a remote provider, or resolved
    /// discovery endpoints for a login provider).
    #[error("missing authentication capability: {0}")]
    MissingCapability(&'static str),
    /// The callback `state` does not match the login transaction.
    #[error("invalid login state")]
    InvalidState,
    /// The login transaction outlived its bound.
    #[error("login transaction expired")]
    TransactionExpired,
    /// The callback carried no authorization code.
    #[error("missing authorization code")]
    MissingCode,
    /// The token endpoint exchange failed. The provider response body is
    /// never included: it may echo request material.
    #[error("authorization code exchange failed")]
    CodeExchangeFailed,
    /// The token failed verification for a closed, log-safe reason.
    #[error("invalid token: {0}")]
    InvalidToken(InvalidTokenReason),
    /// IAM resolved no link for the verified `(issuer, subject)`. The
    /// crate never creates a link here, least of all from an email claim.
    #[error("no linked identity for the verified external identity")]
    IdentityNotLinked,
    /// The linked identity is internally inconsistent (for example its
    /// HRN account disagrees with the account IAM returned).
    #[error("linked identity is inconsistent")]
    LinkedIdentityMismatch,
    /// A provider-side fetch failed (JWKS, discovery). Sanitized: HTTP
    /// status and bodies are not forwarded into this message.
    #[error("authentication provider unavailable: {0}")]
    ProviderUnavailable(&'static str),
}

/// Closed vocabulary of token-verification causes. Safe to log and to map
/// onto transport errors; contains no token material.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum InvalidTokenReason {
    /// Structure, base64 or JSON decoding failed.
    Malformed,
    /// The `alg`/`kid`/key-type combination is outside the allowlist
    /// for the provider's key source.
    UnsupportedAlgorithm,
    /// Signature verification failed.
    BadSignature,
    /// No key with the token's `kid` exists at the provider, even after
    /// the one bounded cache refresh.
    UnknownKey,
    /// `iss` is not exactly the configured issuer.
    WrongIssuer,
    /// `aud` does not contain the audience this purpose requires.
    WrongAudience,
    /// `exp` is in the past.
    Expired,
    /// `nbf` is in the future beyond the leeway.
    Immature,
    /// `nonce` does not match the login transaction.
    WrongNonce,
    /// The configured subject claim is missing or empty.
    MissingSubject,
    /// A required spec claim (`exp`/`iss`/`aud`/`sub`) is absent.
    MissingClaim,
    /// The subject and account claims disagree (direct-HRN mode, or the
    /// final cross-check in `verify_principal`).
    AccountMismatch,
}

impl std::fmt::Display for InvalidTokenReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Malformed => "malformed",
            Self::UnsupportedAlgorithm => "unsupported algorithm",
            Self::BadSignature => "bad signature",
            Self::UnknownKey => "unknown key",
            Self::WrongIssuer => "wrong issuer",
            Self::WrongAudience => "wrong audience",
            Self::Expired => "expired",
            Self::Immature => "not yet valid",
            Self::WrongNonce => "wrong nonce",
            Self::MissingSubject => "missing subject",
            Self::MissingClaim => "missing claim",
            Self::AccountMismatch => "subject and account disagree",
        })
    }
}

impl AuthnError {
    /// Map onto the `hodei-authz` authenticator boundary. Only the two
    /// causes that boundary can express without leaking detail survive;
    /// everything else collapses to invalid credentials, so a transport
    /// adapter cannot probe why a token failed.
    #[must_use]
    pub fn to_authentication_error(&self) -> AuthenticationError {
        match self {
            Self::MissingCredentials => AuthenticationError::MissingCredentials,
            Self::InvalidToken(InvalidTokenReason::Expired) => AuthenticationError::Expired,
            Self::InvalidToken(InvalidTokenReason::WrongAudience) => {
                AuthenticationError::WrongAudience
            }
            Self::ProviderUnavailable(_) | Self::MissingCapability(_) => {
                AuthenticationError::ProviderUnavailable("identity provider unavailable".into())
            }
            _ => AuthenticationError::InvalidCredentials,
        }
    }
}

pub(crate) fn invalid_config(problem: ConfigProblem) -> AuthnError {
    AuthnError::InvalidConfig { problem }
}
