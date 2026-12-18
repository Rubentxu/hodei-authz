//! Remote authorization adapter behind [`crate::ports::AuthorizationPort`].
//!
//! The transport seam is deliberately transport-agnostic: the real gRPC
//! client (tonic, deadlines, call credentials) lives with the service SDKs
//! and implements [`AuthorizationTransport`]. This adapter owns the parts
//! that must not vary by deployment: the deadline is enforced here, every
//! transport failure becomes a blocking `Indeterminate`, an unrecognized
//! decision value never permits, and the mandatory guarantees are applied
//! on top of whatever the service answered. There is no fallback to a
//! local or stale decision: when the remote call fails, access is blocked
//! and the cause is visible in the outcome.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;

use crate::decision::{
    AuthorizationOutcome, DenyReason, IndeterminateReason, apply_mandatory_guarantees,
};
use crate::effective::{GuaranteeContext, mandatory_failures};
use crate::model::AuthorizationRequest;
use crate::ports::AuthorizationPort;

/// What the wire can say, before this crate interprets it.
///
/// `Unknown` carries the raw numeric decision value exactly as received:
/// a value this build does not define is data, not a permit.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RawDecision {
    Permit,
    Deny(DenyReason),
    Unknown(i32),
}

/// Typed transport failures. Adapters map their native errors (gRPC status
/// codes, channel errors) into these without leaking transport types into
/// the common contract.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum TransportError {
    /// The service did not answer within the deadline.
    DeadlineExceeded,
    /// The service was unreachable or unavailable.
    Unavailable(String),
    /// The calling workload credential was rejected.
    Unauthenticated,
    /// The caller may not use this operation or store.
    PermissionDenied,
    /// The answer could not be interpreted at all.
    Malformed(String),
}

impl TransportError {
    fn indeterminate_reason(&self) -> IndeterminateReason {
        match self {
            Self::DeadlineExceeded => {
                IndeterminateReason::Other("remote decision deadline exceeded".to_string())
            }
            Self::Unavailable(_) => {
                IndeterminateReason::Other("remote decision service unavailable".to_string())
            }
            Self::Unauthenticated | Self::PermissionDenied => IndeterminateReason::MissingContext,
            Self::Malformed(_) => IndeterminateReason::UnrecognizedDecision,
        }
    }
}

/// The remote decision transport: one call, one deadline.
///
/// Implementations must honor `deadline` as the budget for the whole call
/// (the adapter enforces it again with a timer, so a transport that hangs
/// past it is cut off here rather than trusted). The request reaches the
/// transport exactly as typed; encoding it for the wire is the adapter's
/// job, and no transport DTO may be turned back into a verified context
/// on the way in.
#[async_trait]
pub trait AuthorizationTransport: Send + Sync {
    async fn decide(
        &self,
        request: &AuthorizationRequest,
        deadline: Duration,
    ) -> Result<RawDecision, TransportError>;
}

/// [`AuthorizationPort`] over a remote [`AuthorizationTransport`].
///
/// The same contract as the local adapter: identical requests yield
/// identical outcomes in both modes, and the mandatory guarantees computed
/// from trusted facts apply after the remote answer, so a remote `Permit`
/// over stale or revoked facts still blocks.
/// Shared provider of per-request guarantee contexts.
pub type GuaranteeProvider = Arc<
    dyn Fn(&AuthorizationRequest) -> GuaranteeContext + Send + Sync,
>;

pub struct RemoteAuthorizationPort<T> {
    transport: Arc<T>,
    deadline: Duration,
    guarantees: Option<GuaranteeProvider>,
}

impl<T: AuthorizationTransport> RemoteAuthorizationPort<T> {
    /// Build the adapter. `deadline` must be positive: a zero deadline is
    /// a deployment error, not a fast failure. It is not clamped; the
    /// timeout expires immediately, so every decision fails closed as
    /// `Indeterminate` instead of silently disabling the bound.
    pub fn new(transport: T, deadline: Duration) -> Self {
        Self {
            transport: Arc::new(transport),
            deadline,
            guarantees: None,
        }
    }

    /// Apply mandatory guarantees from this trusted per-request provider
    /// on top of every remote answer.
    #[must_use]
    pub fn with_guarantees(
        mut self,
        guarantees: impl Fn(&AuthorizationRequest) -> GuaranteeContext + Send + Sync + 'static,
    ) -> Self {
        self.guarantees = Some(Arc::new(guarantees));
        self
    }
}

#[async_trait]
impl<T: AuthorizationTransport> AuthorizationPort for RemoteAuthorizationPort<T> {
    async fn decide(&self, request: &AuthorizationRequest) -> AuthorizationOutcome {
        let raw =
            tokio::time::timeout(self.deadline, self.transport.decide(request, self.deadline))
                .await;

        let outcome = match raw {
            Err(_elapsed) => AuthorizationOutcome::indeterminate(
                TransportError::DeadlineExceeded.indeterminate_reason(),
            ),
            Ok(Err(error)) => AuthorizationOutcome::indeterminate(error.indeterminate_reason()),
            Ok(Ok(RawDecision::Unknown(_))) => {
                AuthorizationOutcome::indeterminate(IndeterminateReason::UnrecognizedDecision)
            }
            Ok(Ok(RawDecision::Permit)) => AuthorizationOutcome::Permit,
            Ok(Ok(RawDecision::Deny(reason))) => AuthorizationOutcome::deny(reason),
        };

        match &self.guarantees {
            Some(provider) => {
                let failures = mandatory_failures(request, &provider(request));
                apply_mandatory_guarantees(outcome, &failures)
            }
            None => outcome,
        }
    }
}
