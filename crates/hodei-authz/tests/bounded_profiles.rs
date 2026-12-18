//! Bounded-profile contract: which capabilities a configuration
//! requires, which capabilities this binary was compiled with, and
//! that startup fails when the two do not match. The cfg-gated cases
//! run under each feature combination (`--features local`,
//! `--no-default-features --features hvp`, both together).

use async_trait::async_trait;
#[cfg(feature = "local")]
use hodei_authz::LocalAuthorizationPort;
use hodei_authz::hodei_hrn::Hrn;
use hodei_authz::{
    AccountId, ActionId, AuthenticationError, AuthorizationOutcome, AuthorizationRequest,
    Authorizer, CapabilityError, Credentials, DataAuthorityPlacement, DeploymentManager,
    ExecutionProfile, FreshnessPolicy, FreshnessProfile, PrincipalAuthenticator, PrincipalClaims,
    PrincipalId, RequiredCapability, ResourceRef, SecurityConfig, StartupValidationError,
    VerifiedContext, compiled_capabilities, required_capability, verify_principal,
};
#[cfg(feature = "local")]
use hodei_authz::{AuthorizationPort, DenyReason};

fn embedded_config() -> SecurityConfig {
    SecurityConfig::new(
        ExecutionProfile::Embedded,
        DataAuthorityPlacement::LocalStore,
        DeploymentManager::Direct,
        FreshnessPolicy::authoritative(),
    )
    .unwrap()
}

fn remote_config() -> SecurityConfig {
    SecurityConfig::new(
        ExecutionProfile::RemoteService,
        DataAuthorityPlacement::CentralService,
        DeploymentManager::HelmOrGitOps,
        FreshnessPolicy::bounded(FreshnessProfile::CentralService, 30).unwrap(),
    )
    .unwrap()
}

fn projection_config() -> SecurityConfig {
    SecurityConfig::new(
        ExecutionProfile::LocalWithCentralProjection,
        DataAuthorityPlacement::CentralService,
        DeploymentManager::Operator,
        FreshnessPolicy::bounded(FreshnessProfile::DisconnectedProjection, 300).unwrap(),
    )
    .unwrap()
}

#[test]
fn each_profile_requires_exactly_its_own_capability() {
    assert_eq!(
        required_capability(ExecutionProfile::Embedded),
        RequiredCapability::LocalEvaluator
    );
    assert_eq!(
        required_capability(ExecutionProfile::LocalWithCentralProjection),
        RequiredCapability::LocalEvaluator
    );
    assert_eq!(
        required_capability(ExecutionProfile::RemoteService),
        RequiredCapability::RemoteClient
    );
}

#[test]
fn compiled_capabilities_match_the_enabled_features() {
    let compiled = compiled_capabilities();
    assert_eq!(
        compiled.contains(&RequiredCapability::LocalEvaluator),
        cfg!(feature = "local")
    );
    assert_eq!(
        compiled.contains(&RequiredCapability::RemoteClient),
        cfg!(feature = "hvp")
    );
}

#[cfg(feature = "hvp")]
#[test]
fn remote_profile_starts_when_the_hvp_capability_is_compiled() {
    assert!(remote_config().validate_for_startup().is_ok());
}

#[cfg(not(feature = "hvp"))]
#[test]
fn remote_profile_fails_at_startup_without_the_hvp_capability() {
    let error = remote_config().validate_for_startup().unwrap_err();
    assert_eq!(
        error,
        StartupValidationError::MissingCapability(CapabilityError::MissingRemoteClient)
    );
}

#[cfg(feature = "local")]
#[test]
fn local_profiles_start_when_the_local_capability_is_compiled() {
    assert!(embedded_config().validate_for_startup().is_ok());
    assert!(projection_config().validate_for_startup().is_ok());
}

#[cfg(not(feature = "local"))]
#[test]
fn local_profiles_fail_at_startup_without_the_local_capability() {
    for config in [embedded_config(), projection_config()] {
        let error = config.validate_for_startup().unwrap_err();
        assert_eq!(
            error,
            StartupValidationError::MissingCapability(CapabilityError::MissingLocalEvaluator)
        );
    }
}

#[cfg(feature = "local")]
struct FixedAuthenticator;

#[cfg(feature = "local")]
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

#[cfg(feature = "local")]
struct FixedAuthorizer(AuthorizationOutcome);

#[cfg(feature = "local")]
impl Authorizer for FixedAuthorizer {
    fn decide(&self, _request: &AuthorizationRequest) -> AuthorizationOutcome {
        self.0.clone()
    }
}

#[cfg(feature = "local")]
async fn sample_request() -> AuthorizationRequest {
    let principal = verify_principal(&FixedAuthenticator, &Credentials::bearer("token"))
        .await
        .unwrap();
    let hrn: Hrn = "hrn:hodei:artifacts:eu:acme:repository/releases"
        .parse()
        .unwrap();
    AuthorizationRequest::new(
        VerifiedContext::from_principal(principal),
        ActionId::new("artifacts", "ReadRepository").unwrap(),
        ResourceRef::new(hrn).unwrap(),
    )
}

#[cfg(feature = "local")]
#[tokio::test]
async fn the_async_port_delegates_to_the_synchronous_local_authorizer() {
    let request = sample_request().await;
    let allowing = FixedAuthorizer(AuthorizationOutcome::Permit);
    let port = LocalAuthorizationPort::new(&allowing);
    assert_eq!(port.decide(&request).await, AuthorizationOutcome::Permit);

    let denying = FixedAuthorizer(AuthorizationOutcome::deny(DenyReason::NoMatchingPolicy));
    let port = LocalAuthorizationPort::new(&denying);
    assert_eq!(
        port.decide(&request).await,
        AuthorizationOutcome::deny(DenyReason::NoMatchingPolicy)
    );
}
