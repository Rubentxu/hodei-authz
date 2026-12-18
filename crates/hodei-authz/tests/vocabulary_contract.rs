//! Contract tests for the unified vocabulary: authority per datum, the
//! verified-context trust boundary, the decision table, freshness and
//! revocation by profile, policy bindings and the configuration contract.

use async_trait::async_trait;
use hodei_authz::hodei_hrn::Hrn;
use hodei_authz::{
    AccountId, AuthenticationError, AuthorityId, AuthorizationOutcome, CONFIG_PRECEDENCE,
    CONFIG_SCHEMA_VERSION, CallerId, ConfigError, ConfigSource, ContextDatum, Credentials,
    DataAuthority, DataAuthorityPlacement, DenyReason, DeploymentManager, ExecutionProfile,
    ExternalIdentity, FreshnessPolicy, FreshnessProfile, IndeterminateReason, LoginSession,
    LoginSessionId, PolicyBinding, PolicyId, PolicyRevision, PrincipalAuthenticator,
    PrincipalClaims, PrincipalId, ResourceGeneration, ResourceRef, RoleId, RoleSession,
    RoleSessionId, SecurityConfig, UnverifiedPrincipalInput, VerifiedContext,
    apply_mandatory_guarantees, authority_for, verify_principal,
};
use std::collections::BTreeMap;

struct FixedAuthenticator {
    result: Result<PrincipalClaims, AuthenticationError>,
}

#[async_trait]
impl PrincipalAuthenticator for FixedAuthenticator {
    async fn authenticate(
        &self,
        _credentials: &Credentials,
    ) -> Result<PrincipalClaims, AuthenticationError> {
        self.result.clone()
    }
}

fn claims() -> PrincipalClaims {
    PrincipalClaims::new(
        PrincipalId::new("hrn:hodei:iam::acme:User/alice").unwrap(),
        AccountId::new("acme").unwrap(),
    )
    .with_groups([hodei_authz::GroupId::new("developers").unwrap()])
    .with_external_identity(
        ExternalIdentity::new(
            "https://issuer.example",
            PrincipalId::new("alice-123").unwrap(),
        )
        .unwrap(),
    )
    .with_actor(PrincipalId::new("hrn:hodei:iam::acme:User/bob").unwrap())
    .with_effective_role(RoleId::new("publisher").unwrap())
}

#[test]
fn every_context_datum_has_exactly_its_authorized_source() {
    use ContextDatum as D;
    use DataAuthority as A;
    let table = [
        (D::ExternalIdentity, A::AuthenticationProvider),
        (D::LoginSession, A::AuthenticationProvider),
        (D::Subject, A::Iam),
        (D::Account, A::Iam),
        (D::Groups, A::Iam),
        (D::Actor, A::Iam),
        (D::EffectiveRole, A::Iam),
        (D::RoleSession, A::Iam),
        (D::Attributes, A::Iam),
        (D::ResourceAccount, A::ResourceOwner),
        (D::ResourceAttributes, A::ResourceOwner),
        (D::ResourceGeneration, A::ResourceOwner),
        (D::PolicyRevision, A::Policies),
        (D::PolicyBinding, A::Policies),
        (D::Caller, A::WorkloadCredential),
        (D::BusinessResult, A::ProductUseCase),
    ];
    for (datum, expected) in table {
        assert_eq!(authority_for(datum), expected, "{datum:?}");
    }
    // The invoking client is never an authority for its own attributes,
    // and the caller credential never asserts the subject.
    assert_ne!(authority_for(D::Attributes), A::WorkloadCredential);
    assert_ne!(authority_for(D::Caller), authority_for(D::Subject));
}

#[test]
fn external_identity_is_the_issuer_subject_pair() {
    let a = ExternalIdentity::new(
        "https://issuer-a.example",
        PrincipalId::new("alice").unwrap(),
    )
    .unwrap();
    let b = ExternalIdentity::new(
        "https://issuer-b.example",
        PrincipalId::new("alice").unwrap(),
    )
    .unwrap();
    assert_ne!(a, b, "same subject from two issuers is two identities");
    assert!(ExternalIdentity::new("", PrincipalId::new("alice").unwrap()).is_err());
    assert!(ExternalIdentity::new("bad issuer", PrincipalId::new("alice").unwrap()).is_err());
}

#[test]
fn sender_authenticated_flag_creates_no_trusted_context() {
    let input = UnverifiedPrincipalInput::new(
        PrincipalId::new("hrn:hodei:iam::acme:User/alice").unwrap(),
        AccountId::new("acme").unwrap(),
    )
    .with_authenticated_flag(true)
    .with_groups([hodei_authz::GroupId::new("admin").unwrap()]);

    assert!(input.authenticated_flag());
    let claims = input.into_claims();
    assert_eq!(claims.subject().as_str(), "hrn:hodei:iam::acme:User/alice");
    assert_eq!(claims.groups().len(), 1);
    // Downgraded claims carry no verified link of their own.
    assert!(claims.external_identity().is_none());
    assert!(claims.actor().is_none());
}

#[tokio::test]
async fn unverified_input_still_needs_a_real_authenticator() {
    let input = UnverifiedPrincipalInput::new(
        PrincipalId::new("hrn:hodei:iam::acme:User/alice").unwrap(),
        AccountId::new("acme").unwrap(),
    )
    .with_authenticated_flag(true);
    let rejecting = FixedAuthenticator {
        result: Err(AuthenticationError::InvalidCredentials),
    };
    let error = verify_principal(&rejecting, &Credentials::bearer("token"))
        .await
        .unwrap_err();
    assert_eq!(error, AuthenticationError::InvalidCredentials);
    let _ = input.into_claims();
}

#[tokio::test]
async fn verified_principal_carries_identity_actor_role_and_caller() {
    let authenticator = FixedAuthenticator {
        result: Ok(claims()),
    };
    let principal = verify_principal(&authenticator, &Credentials::bearer("token"))
        .await
        .unwrap();
    assert_eq!(
        principal.external_identity().unwrap().issuer(),
        "https://issuer.example"
    );
    assert_eq!(
        principal.actor().unwrap().as_str(),
        "hrn:hodei:iam::acme:User/bob"
    );
    assert_eq!(principal.effective_role().unwrap().as_str(), "publisher");
    // Subject stays the subject; the actor is not rewritten into it.
    assert_eq!(
        principal.subject().as_str(),
        "hrn:hodei:iam::acme:User/alice"
    );

    let context = VerifiedContext::from_principal(principal)
        .with_caller(CallerId::new("artifacts-api").unwrap());
    assert_eq!(context.caller().unwrap().as_str(), "artifacts-api");
    assert_eq!(context.principal().account().as_str(), "acme");
}

#[test]
fn decision_table_only_permit_without_failures_allows() {
    let permit = AuthorizationOutcome::Permit;
    let deny = AuthorizationOutcome::deny(DenyReason::ExplicitForbid);
    let ind = AuthorizationOutcome::indeterminate(IndeterminateReason::EvaluationError);
    let failures = [IndeterminateReason::StaleFacts];

    for base in [permit.clone(), deny.clone(), ind.clone()] {
        assert_eq!(apply_mandatory_guarantees(base.clone(), &[]), base);
    }
    for base in [permit, deny, ind] {
        let resolved = apply_mandatory_guarantees(base, &failures);
        assert_eq!(
            resolved,
            AuthorizationOutcome::Indeterminate(IndeterminateReason::StaleFacts)
        );
        assert!(!resolved.allows_access(), "errors block access");
    }
    assert!(AuthorizationOutcome::Permit.allows_access());
}

#[test]
fn freshness_by_profile_uses_the_declared_bound() {
    let authoritative = FreshnessPolicy::authoritative();
    assert!(authoritative.is_fresh(100, 100));
    assert!(
        !authoritative.is_fresh(99, 100),
        "authoritative accepts no staleness"
    );
    assert!(
        !authoritative.is_fresh(101, 100),
        "future timestamps are not fresh"
    );

    let central = FreshnessPolicy::bounded(FreshnessProfile::CentralService, 30).unwrap();
    assert!(central.is_fresh(100, 100));
    assert!(central.is_fresh(70, 100), "age == bound is fresh");
    assert!(!central.is_fresh(69, 100), "age > bound is stale");
    assert_eq!(
        central.check(0, 10_000),
        Err(IndeterminateReason::StaleFacts)
    );

    // Bounded profiles require a positive bound; authoritative is zero-only.
    assert!(FreshnessPolicy::bounded(FreshnessProfile::CentralService, 0).is_err());
    assert!(FreshnessPolicy::bounded(FreshnessProfile::AuthoritativeLocal, 5).is_err());
}

#[test]
fn revoked_sessions_and_grants_are_dead_at_any_age() {
    let policy = FreshnessPolicy::bounded(FreshnessProfile::CentralService, 30).unwrap();
    let external = ExternalIdentity::new(
        "https://issuer.example",
        PrincipalId::new("alice-123").unwrap(),
    )
    .unwrap();
    let login = LoginSession::new(LoginSessionId::new("login-1").unwrap(), external, 100);
    assert_eq!(login.check(110, &policy), Ok(()));
    assert_eq!(
        login.clone().revoke().check(105, &policy),
        Err(IndeterminateReason::Revoked)
    );
    assert_eq!(
        login.check(10_000, &policy),
        Err(IndeterminateReason::StaleFacts)
    );

    let role = RoleSession::new(
        RoleSessionId::new("role-1").unwrap(),
        PrincipalId::new("hrn:hodei:iam::acme:User/alice").unwrap(),
        RoleId::new("publisher").unwrap(),
        100,
    );
    assert_eq!(role.check(110, &policy), Ok(()));
    assert_eq!(
        role.revoke().check(101, &policy),
        Err(IndeterminateReason::Revoked)
    );
}

fn repository_hrn() -> Hrn {
    "hrn:hodei:artifacts:eu:acme:repository/releases"
        .parse()
        .unwrap()
}

fn binding(generation: u64) -> PolicyBinding {
    PolicyBinding::new(
        AuthorityId::new("policies-store-a").unwrap(),
        repository_hrn(),
        ResourceGeneration::new(generation).unwrap(),
        PolicyId::new("repo-publish-policy").unwrap(),
        PolicyRevision::new(7).unwrap(),
    )
}

#[test]
fn policy_binding_records_owner_generation_and_revision() {
    let binding = binding(3);
    assert_eq!(binding.owner().as_str(), "policies-store-a");
    assert_eq!(binding.generation().get(), 3);
    assert_eq!(binding.policy().as_str(), "repo-publish-policy");
    assert_eq!(binding.policy_revision().get(), 7);
    assert!(binding.is_active());
    assert!(
        ResourceGeneration::new(0).is_err(),
        "generation zero is reserved"
    );
    assert!(PolicyRevision::new(0).is_err(), "drafts have no revision");
}

#[test]
fn recreated_resource_does_not_inherit_the_previous_generation_binding() {
    let binding = binding(3);
    let gen3 = ResourceGeneration::new(3).unwrap();
    let gen4 = gen3.successor().unwrap();

    assert!(binding.applies_to(&repository_hrn(), Some(gen3)));
    assert!(
        !binding.applies_to(&repository_hrn(), Some(gen4)),
        "recreating the HRN must not resurrect the old binding"
    );
    let other: Hrn = "hrn:hodei:artifacts:eu:acme:repository/other"
        .parse()
        .unwrap();
    assert!(!binding.applies_to(&other, Some(gen3)));

    // Legacy resources without a recorded generation match by HRN only.
    assert!(binding.applies_to(&repository_hrn(), None));
}

#[test]
fn retired_binding_never_applies_and_resource_generation_is_recorded() {
    let gen3 = ResourceGeneration::new(3).unwrap();
    let resource = ResourceRef::new(repository_hrn())
        .unwrap()
        .with_generation(gen3);
    assert_eq!(resource.generation(), Some(gen3));
    assert_eq!(
        ResourceRef::new(repository_hrn()).unwrap().generation(),
        None,
        "legacy construction records no generation"
    );

    let binding = binding(3);
    assert!(binding.applies_to_resource(&resource));
    assert!(
        !binding.clone().retire().applies_to_resource(&resource),
        "retirement is terminal for this binding"
    );

    let recreated = ResourceRef::new(repository_hrn())
        .unwrap()
        .with_generation(gen3.successor().unwrap());
    assert!(!binding.applies_to_resource(&recreated));
}

#[test]
fn configuration_axes_are_separate_and_contradictions_are_rejected() {
    use DataAuthorityPlacement as Authority;
    use DeploymentManager as Manager;
    use ExecutionProfile as Execution;

    let authoritative = FreshnessPolicy::authoritative();
    let bounded = FreshnessPolicy::bounded(FreshnessProfile::DisconnectedProjection, 300).unwrap();

    // The three valid profiles.
    assert!(
        SecurityConfig::new(
            Execution::Embedded,
            Authority::LocalStore,
            Manager::Direct,
            authoritative,
        )
        .is_ok()
    );
    assert!(
        SecurityConfig::new(
            Execution::RemoteService,
            Authority::CentralService,
            Manager::HelmOrGitOps,
            authoritative,
        )
        .is_ok()
    );
    assert!(
        SecurityConfig::new(
            Execution::LocalWithCentralProjection,
            Authority::CentralService,
            Manager::Operator,
            bounded,
        )
        .is_ok()
    );

    // Contradictions between execution and data authority.
    for (execution, authority) in [
        (Execution::Embedded, Authority::CentralService),
        (Execution::RemoteService, Authority::LocalStore),
        (Execution::LocalWithCentralProjection, Authority::LocalStore),
    ] {
        assert!(
            matches!(
                SecurityConfig::new(execution, authority, Manager::Direct, bounded),
                Err(ConfigError::ContradictoryCombination { .. })
            ),
            "{execution:?} + {authority:?} must be rejected"
        );
    }

    // A projection without a freshness bound would hide revocations.
    assert!(matches!(
        SecurityConfig::new(
            Execution::LocalWithCentralProjection,
            Authority::CentralService,
            Manager::Direct,
            authoritative,
        ),
        Err(ConfigError::ContradictoryCombination { .. })
    ));

    // The deployment manager never changes validity: every manager can
    // run every valid profile.
    for manager in [Manager::Direct, Manager::HelmOrGitOps, Manager::Operator] {
        assert!(
            SecurityConfig::new(
                Execution::Embedded,
                Authority::LocalStore,
                manager,
                authoritative,
            )
            .is_ok()
        );
    }
}

#[test]
fn configuration_version_and_precedence_are_explicit() {
    use DataAuthorityPlacement as Authority;
    use DeploymentManager as Manager;
    use ExecutionProfile as Execution;

    assert_eq!(CONFIG_SCHEMA_VERSION, 1);
    let error = SecurityConfig::from_parts(
        CONFIG_SCHEMA_VERSION + 1,
        Execution::Embedded,
        Authority::LocalStore,
        Manager::Direct,
        FreshnessPolicy::authoritative(),
    )
    .unwrap_err();
    assert_eq!(
        error,
        ConfigError::UnsupportedVersion {
            found: CONFIG_SCHEMA_VERSION + 1,
            expected: CONFIG_SCHEMA_VERSION,
        }
    );

    let precedence: Vec<ConfigSource> = CONFIG_PRECEDENCE.to_vec();
    assert_eq!(
        precedence,
        [
            ConfigSource::Defaults,
            ConfigSource::File,
            ConfigSource::Environment,
            ConfigSource::ExplicitOverride,
        ]
    );
    assert!(precedence.windows(2).all(|pair| pair[0] < pair[1]));

    let config = SecurityConfig::new(
        Execution::Embedded,
        Authority::LocalStore,
        Manager::Direct,
        FreshnessPolicy::authoritative(),
    )
    .unwrap();
    let json = serde_json::to_string(&config).unwrap();
    let back: SecurityConfig = serde_json::from_str(&json).unwrap();
    assert_eq!(back, config);
    assert_eq!(back.schema_version(), CONFIG_SCHEMA_VERSION);
}

#[test]
fn deserialization_rejects_an_unknown_schema_version() {
    let json = serde_json::json!({
        "schema_version": 999,
        "execution": "Embedded",
        "data_authority": "LocalStore",
        "deployment": "Direct",
        "freshness": { "profile": "AuthoritativeLocal", "max_age_secs": 0 }
    });
    assert!(serde_json::from_value::<SecurityConfig>(json).is_err());
}

#[test]
fn deserialization_rejects_a_freshness_bound_the_profile_forbids() {
    // AuthoritativeLocal with a positive bound: bounded() rejects this
    // shape, so deserialization must reject it too.
    let json = serde_json::json!({
        "schema_version": CONFIG_SCHEMA_VERSION,
        "execution": "Embedded",
        "data_authority": "LocalStore",
        "deployment": "Direct",
        "freshness": { "profile": "AuthoritativeLocal", "max_age_secs": 9999 }
    });
    assert!(serde_json::from_value::<SecurityConfig>(json).is_err());
    assert!(
        serde_json::from_value::<FreshnessPolicy>(serde_json::json!({
            "profile": "AuthoritativeLocal", "max_age_secs": 9999
        }))
        .is_err()
    );
}

#[test]
fn deserialization_rejects_unbounded_and_contradictory_shapes() {
    // Central profiles require a positive bound.
    assert!(
        serde_json::from_value::<FreshnessPolicy>(serde_json::json!({
            "profile": "CentralService", "max_age_secs": 0
        }))
        .is_err()
    );
    // Embedded execution with a central authority contradicts validate().
    let json = serde_json::json!({
        "schema_version": CONFIG_SCHEMA_VERSION,
        "execution": "Embedded",
        "data_authority": "CentralService",
        "deployment": "Direct",
        "freshness": { "profile": "CentralService", "max_age_secs": 30 }
    });
    assert!(serde_json::from_value::<SecurityConfig>(json).is_err());
}

#[test]
fn valid_configurations_still_round_trip_through_json() {
    for freshness in [
        FreshnessPolicy::authoritative(),
        FreshnessPolicy::bounded(FreshnessProfile::CentralService, 30).unwrap(),
        FreshnessPolicy::bounded(FreshnessProfile::DisconnectedProjection, 300).unwrap(),
    ] {
        let json = serde_json::to_value(&freshness).unwrap();
        let back: FreshnessPolicy = serde_json::from_value(json).unwrap();
        assert_eq!(back, freshness);
    }
    let config = SecurityConfig::new(
        ExecutionProfile::RemoteService,
        DataAuthorityPlacement::CentralService,
        DeploymentManager::HelmOrGitOps,
        FreshnessPolicy::bounded(FreshnessProfile::CentralService, 30).unwrap(),
    )
    .unwrap();
    let json = serde_json::to_string(&config).unwrap();
    let back: SecurityConfig = serde_json::from_str(&json).unwrap();
    assert_eq!(back, config);
}

#[test]
fn attributes_stay_typed_through_claims() {
    let mut attributes = BTreeMap::new();
    attributes.insert(
        "department".to_string(),
        hodei_authz::AttributeValue::String("eng".to_string()),
    );
    let input = UnverifiedPrincipalInput::new(
        PrincipalId::new("user-1").unwrap(),
        AccountId::new("acme").unwrap(),
    )
    .with_attributes(attributes.clone());
    assert_eq!(input.into_claims().attributes(), &attributes);
}
