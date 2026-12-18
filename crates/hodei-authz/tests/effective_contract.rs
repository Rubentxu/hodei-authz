//! Effective-authorization contract: the mandatory guarantees wired into
//! the real decision path, permits bound to account/resource/generation/
//! action/revision, and the remote adapter applying the same contract
//! (including transport failures) as the local one.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use hodei_authz::hodei_hrn::Hrn;
use hodei_authz::{
    AccountId, ActionId, AuthenticationError, AuthorityId, AuthorizationOutcome, AuthorizationPort,
    AuthorizationRequest, Authorizer, CallerId, Credentials, DenyReason, EffectiveRevision,
    FreshnessPolicy, GuaranteeContext, GuaranteedAuthorizer, IndeterminateReason, Permit,
    PermitError, PolicyBinding, PolicyId, PolicyRevision, PrincipalAuthenticator, PrincipalClaims,
    PrincipalId, ResourceGeneration, ResourceRef, VerifiedContext, verify_principal,
};

struct FixedAuthenticator;

#[async_trait]
impl PrincipalAuthenticator for FixedAuthenticator {
    async fn authenticate(
        &self,
        _credentials: &Credentials,
    ) -> Result<PrincipalClaims, AuthenticationError> {
        Ok(PrincipalClaims::new(
            PrincipalId::new("hrn:hodei:iam::acme:User/alice").unwrap(),
            AccountId::new("acme").unwrap(),
        ))
    }
}

fn policy_revision(value: u64) -> PolicyRevision {
    PolicyRevision::new(value).unwrap()
}

fn resource_with_generation(account: &str, generation: u64) -> ResourceRef {
    let hrn: Hrn = format!("hrn:hodei:artifacts:eu:{account}:repository/releases")
        .parse()
        .unwrap();
    ResourceRef::new(hrn)
        .unwrap()
        .with_generation(ResourceGeneration::new(generation).unwrap())
}

fn action() -> ActionId {
    ActionId::new("artifacts", "ReadRepository").unwrap()
}

async fn request(caller: Option<&str>, account: &str, generation: u64) -> AuthorizationRequest {
    let principal = verify_principal(&FixedAuthenticator, &Credentials::bearer("token"))
        .await
        .unwrap();
    let mut context = VerifiedContext::from_principal(principal);
    if let Some(caller) = caller {
        context = context.with_caller(CallerId::new(caller).unwrap());
    }
    AuthorizationRequest::new(
        context,
        action(),
        resource_with_generation(account, generation),
    )
}

fn binding(generation: u64, revision: u64) -> PolicyBinding {
    let hrn: Hrn = "hrn:hodei:artifacts:eu:acme:repository/releases"
        .parse()
        .unwrap();
    PolicyBinding::new(
        AuthorityId::new("policies-store-a").unwrap(),
        hrn,
        ResourceGeneration::new(generation).unwrap(),
        PolicyId::new("repo-read").unwrap(),
        policy_revision(revision),
    )
}

fn guarantees_at(now_secs: i64) -> GuaranteeContext {
    GuaranteeContext::new(FreshnessPolicy::authoritative(), now_secs, now_secs)
        .with_expected_callers(vec![CallerId::new("artifacts-api").unwrap()])
        .with_binding(
            binding(3, 7),
            EffectiveRevision::converged(policy_revision(7)),
        )
}

#[cfg(feature = "local")]
fn cedar_authorizer(policy: &str) -> Arc<GuaranteedAuthorizer<hodei_authz::CedarAuthorizer>> {
    use cedar_policy::Entities;
    use hodei_authz::Authorizer;
    use hodei_authz::CedarAuthorizer;
    use hodei_authz::HrnCedarMapper;

    let inner = CedarAuthorizer::from_policies_unchecked(
        policy,
        Entities::empty(),
        Arc::new(HrnCedarMapper),
    )
    .unwrap();
    Arc::new(GuaranteedAuthorizer::new(Arc::new(inner), |_| {
        guarantees_at(100)
    }))
}

#[cfg(feature = "local")]
#[tokio::test]
async fn assign_then_retire_changes_the_real_decision() {
    let policy = r#"permit(
        principal == Iam::User::"hrn:hodei:iam::acme:User/alice",
        action == Artifacts::Action::"ReadRepository",
        resource
    );"#;
    let granted = cedar_authorizer(policy);
    let req = request(Some("artifacts-api"), "acme", 3).await;
    assert_eq!(granted.decide(&req), AuthorizationOutcome::Permit);

    // Retiring the permission is publishing a set without the permit: the
    // same request, caller and time now deny on the real evaluation path.
    let retired = cedar_authorizer("");
    assert_eq!(
        retired.decide(&req),
        AuthorizationOutcome::deny(DenyReason::NoMatchingPolicy)
    );
}

#[tokio::test]
async fn caller_and_binding_failures_block_a_permitting_engine() {
    // A permitting stub engine behind the guarantees: every failure below
    // must dominate its Permit as Indeterminate (M2 wiring).
    struct PermitAll;
    impl hodei_authz::Authorizer for PermitAll {
        fn decide(&self, _request: &AuthorizationRequest) -> AuthorizationOutcome {
            AuthorizationOutcome::Permit
        }
    }

    let authorizer = GuaranteedAuthorizer::new(Arc::new(PermitAll), |_| guarantees_at(100));

    // Happy path: admitted caller, same account, bound generation/revision.
    let ok = request(Some("artifacts-api"), "acme", 3).await;
    assert_eq!(authorizer.decide(&ok), AuthorizationOutcome::Permit);

    // No caller credential, or a caller outside the admitted set: the
    // invoking client never chooses who calls.
    let anonymous = request(None, "acme", 3).await;
    assert_eq!(
        authorizer.decide(&anonymous),
        AuthorizationOutcome::indeterminate(IndeterminateReason::MissingContext)
    );
    let foreign = request(Some("someone-else"), "acme", 3).await;
    assert!(!authorizer.decide(&foreign).allows_access());

    // Another generation of the same HRN: the binding does not apply.
    let recreated = request(Some("artifacts-api"), "acme", 4).await;
    assert!(!authorizer.decide(&recreated).allows_access());

    // Cross-account resource.
    let cross = request(Some("artifacts-api"), "victim", 3).await;
    assert!(!authorizer.decide(&cross).allows_access());
}

#[tokio::test]
async fn stale_and_revoked_facts_block_even_a_permit() {
    struct PermitAll;
    impl hodei_authz::Authorizer for PermitAll {
        fn decide(&self, _request: &AuthorizationRequest) -> AuthorizationOutcome {
            AuthorizationOutcome::Permit
        }
    }

    let ok = request(Some("artifacts-api"), "acme", 3).await;

    let stale = GuaranteedAuthorizer::new(Arc::new(PermitAll), |_| {
        GuaranteeContext::new(
            FreshnessPolicy::bounded(hodei_authz::FreshnessProfile::CentralService, 30).unwrap(),
            0,
            10_000,
        )
    });
    assert_eq!(
        stale.decide(&ok),
        AuthorizationOutcome::indeterminate(IndeterminateReason::StaleFacts)
    );

    let revoked = GuaranteedAuthorizer::new(Arc::new(PermitAll), |_| {
        guarantees_at(100).with_revoked(true)
    });
    assert_eq!(
        revoked.decide(&ok),
        AuthorizationOutcome::indeterminate(IndeterminateReason::Revoked)
    );
}

#[tokio::test]
async fn permit_binds_account_resource_generation_action_and_revision() {
    let resource = resource_with_generation("acme", 3);
    let revision =
        EffectiveRevision::new(policy_revision(9), policy_revision(7), policy_revision(7)).unwrap();
    let permit = Permit::issue(
        AccountId::new("acme").unwrap(),
        &resource,
        action(),
        revision,
    );

    let other_action = ActionId::new("artifacts", "PublishRepository").unwrap();
    let other_resource = {
        let hrn: Hrn = "hrn:hodei:artifacts:eu:acme:repository/other"
            .parse()
            .unwrap();
        ResourceRef::new(hrn)
            .unwrap()
            .with_generation(ResourceGeneration::new(3).unwrap())
    };
    let newer_generation = resource_with_generation("acme", 4);

    assert!(
        permit
            .verify_at_use(
                &AccountId::new("acme").unwrap(),
                &resource,
                &action(),
                revision,
            )
            .is_ok()
    );
    assert_eq!(
        permit.verify_at_use(
            &AccountId::new("victim").unwrap(),
            &resource,
            &action(),
            revision,
        ),
        Err(PermitError::AccountMismatch)
    );
    assert_eq!(
        permit.verify_at_use(
            &AccountId::new("acme").unwrap(),
            &other_resource,
            &action(),
            revision,
        ),
        Err(PermitError::ResourceMismatch)
    );
    assert_eq!(
        permit.verify_at_use(
            &AccountId::new("acme").unwrap(),
            &newer_generation,
            &action(),
            revision,
        ),
        Err(PermitError::GenerationMismatch)
    );
    assert_eq!(
        permit.verify_at_use(
            &AccountId::new("acme").unwrap(),
            &resource,
            &other_action,
            revision,
        ),
        Err(PermitError::ActionMismatch)
    );
    assert_eq!(
        permit.verify_at_use(
            &AccountId::new("acme").unwrap(),
            &resource,
            &action(),
            EffectiveRevision::converged(policy_revision(8)),
        ),
        Err(PermitError::RevisionMismatch)
    );
}

#[test]
fn effective_revision_rejects_out_of_order_lifecycle() {
    assert!(
        EffectiveRevision::new(policy_revision(7), policy_revision(9), policy_revision(7),)
            .is_err()
    );
    assert!(
        EffectiveRevision::new(policy_revision(9), policy_revision(9), policy_revision(10),)
            .is_err()
    );
    let revision =
        EffectiveRevision::new(policy_revision(9), policy_revision(7), policy_revision(5)).unwrap();
    assert!(!revision.reaches(policy_revision(7)));
    assert!(revision.reaches(policy_revision(5)));
}

#[cfg(feature = "hvp")]
mod remote {
    use super::*;
    use hodei_authz::{
        AuthorizationTransport, RawDecision, RemoteAuthorizationPort, TransportError,
    };

    struct ScriptedTransport;

    #[async_trait]
    impl AuthorizationTransport for ScriptedTransport {
        async fn decide(
            &self,
            _request: &AuthorizationRequest,
            _deadline: Duration,
        ) -> Result<RawDecision, TransportError> {
            Ok(RawDecision::Permit)
        }
    }

    struct FailingTransport;

    #[async_trait]
    impl AuthorizationTransport for FailingTransport {
        async fn decide(
            &self,
            _request: &AuthorizationRequest,
            _deadline: Duration,
        ) -> Result<RawDecision, TransportError> {
            Err(TransportError::Unavailable(
                "connection refused".to_string(),
            ))
        }
    }

    struct SlowTransport;

    #[async_trait]
    impl AuthorizationTransport for SlowTransport {
        async fn decide(
            &self,
            _request: &AuthorizationRequest,
            _deadline: Duration,
        ) -> Result<RawDecision, TransportError> {
            tokio::time::sleep(Duration::from_secs(5)).await;
            Ok(RawDecision::Permit)
        }
    }

    struct UnknownTransport;

    #[async_trait]
    impl AuthorizationTransport for UnknownTransport {
        async fn decide(
            &self,
            _request: &AuthorizationRequest,
            _deadline: Duration,
        ) -> Result<RawDecision, TransportError> {
            Ok(RawDecision::Unknown(42))
        }
    }

    #[tokio::test]
    async fn remote_applies_the_same_guarantees_as_local() {
        let port = RemoteAuthorizationPort::new(ScriptedTransport, Duration::from_secs(1))
            .with_guarantees(|_| guarantees_at(100));

        let ok = request(Some("artifacts-api"), "acme", 3).await;
        assert_eq!(port.decide(&ok).await, AuthorizationOutcome::Permit);

        let anonymous = request(None, "acme", 3).await;
        assert_eq!(
            port.decide(&anonymous).await,
            AuthorizationOutcome::indeterminate(IndeterminateReason::MissingContext)
        );

        let recreated = request(Some("artifacts-api"), "acme", 4).await;
        assert!(!port.decide(&recreated).await.allows_access());
    }

    #[tokio::test]
    async fn transport_failure_timeout_and_unknown_block_without_fallback() {
        let req = request(Some("artifacts-api"), "acme", 3).await;

        let failing = RemoteAuthorizationPort::new(FailingTransport, Duration::from_secs(1))
            .with_guarantees(|_| guarantees_at(100));
        let outcome = failing.decide(&req).await;
        assert!(
            matches!(outcome, AuthorizationOutcome::Indeterminate(_)),
            "unavailable must be indeterminate, got {outcome:?}"
        );

        let slow = RemoteAuthorizationPort::new(SlowTransport, Duration::from_millis(50));
        let outcome = slow.decide(&req).await;
        assert!(
            matches!(outcome, AuthorizationOutcome::Indeterminate(_)),
            "deadline exceeded must be indeterminate, got {outcome:?}"
        );

        let unknown = RemoteAuthorizationPort::new(UnknownTransport, Duration::from_secs(1));
        assert_eq!(
            unknown.decide(&req).await,
            AuthorizationOutcome::indeterminate(IndeterminateReason::UnrecognizedDecision)
        );
    }
}
