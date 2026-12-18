//! Real-gate traversal for temporary role grants (PROP-I-08):
//! define (trust + ceiling) → assign → assume (gate + trust) →
//! operate bounded → replay/expiry/withdrawal → deny, over the real
//! embedded Cedar gate, plus the same assumption through a simulated
//! remote transport behind `AuthorizationPort` (real HVP NOT_RUN).
//! Covers CTR-11 (freshness/revocation commitment), CTR-12
//! (idempotent issuance) and CTR-13/14 (RoleSession lifecycle,
//! trust + boundaries; PassRole is PROP-I-09, not claimed here).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use cedar_policy::Entities;
use hodei_authn::Clock;
use hodei_authz::cedar::CedarAuthorizer;
use hodei_authz::hrn_mapper::HrnCedarMapper;
use hodei_authz::{
    AccountId, ActionId, AuthenticationError, AuthorityBoundary, AuthorizationOutcome,
    AuthorizationPort, AuthorizationRequest, Authorizer, BoundedAuthorizer, Credentials,
    DenyReason, ExternalIdentity, FreshnessPolicy, FreshnessProfile, GroupId, LoginSessionId,
    PrincipalAuthenticator, PrincipalClaims, PrincipalId, ResourceRef, RoleId, VerifiedContext,
    boundary::BOUNDARY_DENY_REASON, verify_principal,
};
use hodei_iam::{
    AdminError, AuditOutcome, IamAdminService, IdempotencyKey, IdentityStatus, InMemoryIamStore,
    RoleSessionAuthenticator, RoleSessionError, RoleTrust, role_group_id,
};

const ISSUER: &str = "https://idp.example.test";
const OTHER_ISSUER: &str = "https://other.example.test";

fn account() -> AccountId {
    AccountId::new("acme").unwrap()
}

fn principal(short: &str) -> PrincipalId {
    PrincipalId::new(format!("hrn:hodei:iam::acme:User/{short}")).unwrap()
}

fn group(name: &str) -> GroupId {
    GroupId::new(name).unwrap()
}

fn role(name: &str) -> RoleId {
    RoleId::new(name).unwrap()
}

fn key(value: &str) -> IdempotencyKey {
    IdempotencyKey::new(value).unwrap()
}

fn ceiling() -> AuthorityBoundary {
    AuthorityBoundary::new(
        [
            ActionId::new("artifacts", "ReadRepository").unwrap(),
            ActionId::new("artifacts", "DeleteRepository").unwrap(),
        ],
        ["hrn:hodei:artifacts:eu:acme:repository/"],
    )
    .unwrap()
}

const POLICIES: &str = r#"
permit(principal in Iam::Group::"hrn:hodei:iam::acme:Group/iam-admins", action == Iam::Action::"CreateIdentity", resource);
permit(principal in Iam::Group::"hrn:hodei:iam::acme:Group/iam-admins", action == Iam::Action::"LinkIdentity", resource);
permit(principal in Iam::Group::"hrn:hodei:iam::acme:Group/iam-admins", action == Iam::Action::"DefineRole", resource);
permit(principal in Iam::Group::"hrn:hodei:iam::acme:Group/iam-admins", action == Iam::Action::"AssignRole", resource);
permit(principal in Iam::Group::"hrn:hodei:iam::acme:Group/iam-admins", action == Iam::Action::"UnassignRole", resource);
permit(principal in Iam::Group::"hrn:hodei:iam::acme:Group/iam-admins", action == Iam::Action::"DeactivateRole", resource);
permit(principal in Iam::Group::"hrn:hodei:iam::acme:Group/iam-admins", action == Iam::Action::"DeactivateOrigin", resource);
permit(principal in Iam::Group::"hrn:hodei:iam::acme:Group/iam-admins", action == Iam::Action::"RevokeRoleSession", resource);
permit(principal == Iam::User::"hrn:hodei:iam::acme:User/bob", action == Iam::Action::"AssumeRole", resource);
permit(principal == Iam::User::"hrn:hodei:iam::acme:User/carol", action == Iam::Action::"AssumeRole", resource);
permit(principal in Iam::Group::"hrn:hodei:iam::acme:Group/role__operator", action == Artifacts::Action::"ReadRepository", resource);
permit(principal in Iam::Group::"hrn:hodei:iam::acme:Group/role__operator", action == Artifacts::Action::"DeleteRepository", resource);
"#;

fn cedar(policies: &str) -> Arc<CedarAuthorizer> {
    Arc::new(
        CedarAuthorizer::from_policies_unchecked(
            policies,
            Entities::empty(),
            Arc::new(HrnCedarMapper),
        )
        .unwrap(),
    )
}

struct CedarPort(Arc<CedarAuthorizer>);

#[async_trait]
impl AuthorizationPort for CedarPort {
    async fn decide(&self, request: &AuthorizationRequest) -> AuthorizationOutcome {
        self.0.decide(request)
    }
}

struct ResolverAuthenticator {
    service: Arc<IamAdminService>,
    issuer: String,
}

#[async_trait]
impl PrincipalAuthenticator for ResolverAuthenticator {
    async fn authenticate(
        &self,
        credentials: &Credentials,
    ) -> Result<PrincipalClaims, AuthenticationError> {
        let Credentials::Bearer(token) = credentials else {
            return Err(AuthenticationError::MissingCredentials);
        };
        let external = ExternalIdentity::new(self.issuer.clone(), PrincipalId::new(token).unwrap())
            .map_err(|_| AuthenticationError::InvalidCredentials)?;
        let linked = self
            .service
            .resolve_external(&external)
            .ok_or(AuthenticationError::InvalidCredentials)?;
        Ok(PrincipalClaims::new(linked.subject, linked.account)
            .with_groups(linked.groups)
            .with_attributes(linked.attributes)
            .with_external_identity(external))
    }
}

async fn context_for(
    service: Arc<IamAdminService>,
    issuer: &str,
    external_subject: &str,
) -> VerifiedContext {
    let authenticator = ResolverAuthenticator {
        service,
        issuer: issuer.to_string(),
    };
    VerifiedContext::from_principal(
        verify_principal(
            &authenticator,
            &Credentials::bearer(external_subject.to_string()),
        )
        .await
        .expect("linked identity must authenticate"),
    )
}

#[derive(Default)]
struct FixedClock(Mutex<i64>);

impl FixedClock {
    fn set(&self, now: i64) {
        *self.0.lock().unwrap() = now;
    }
}

impl Clock for FixedClock {
    fn now_secs(&self) -> i64 {
        *self.0.lock().unwrap()
    }
}

fn artifacts_request(context: VerifiedContext, action: &str, path: &str) -> AuthorizationRequest {
    let hrn: hodei_authz::hodei_hrn::Hrn = format!("hrn:hodei:artifacts:eu:acme:{path}")
        .parse()
        .unwrap();
    AuthorizationRequest::new(
        context,
        ActionId::new("artifacts", action).unwrap(),
        ResourceRef::new(hrn).unwrap(),
    )
}

async fn setup(service: &Arc<IamAdminService>) {
    service
        .bootstrap_admin(
            account(),
            principal("root"),
            ISSUER,
            PrincipalId::new("sub-root").unwrap(),
            group("iam-admins"),
        )
        .expect("bootstrap");
    let root = context_for(service.clone(), ISSUER, "sub-root").await;
    for short in ["bob", "carol"] {
        service
            .create_identity(
                &root,
                key(&format!("{short}-create")),
                service.current_revision(),
                principal(short),
                IdentityStatus::Invited,
                Default::default(),
            )
            .await
            .expect("create identity");
        service
            .link_identity(
                &root,
                key(&format!("{short}-link")),
                service.current_revision(),
                ISSUER,
                PrincipalId::new(format!("sub-{short}")).unwrap(),
                principal(short),
            )
            .await
            .expect("link identity");
    }
    // Bob also linked under a second issuer (wrong-origin attempts).
    service
        .link_identity(
            &root,
            key("bob-link-other"),
            service.current_revision(),
            OTHER_ISSUER,
            PrincipalId::new("sub-bob-other").unwrap(),
            principal("bob"),
        )
        .await
        .expect("link bob under other issuer");
}

fn operator_trust() -> RoleTrust {
    use std::collections::BTreeSet;
    RoleTrust {
        principals: BTreeSet::from([principal("root")]),
        groups: BTreeSet::new(),
        origins: BTreeSet::from([ISSUER.to_string()]),
    }
}

#[tokio::test]
async fn assume_bounded_operate_expire_withdraw_deny_on_the_real_gate() {
    let gate = cedar(POLICIES);
    let store = Arc::new(InMemoryIamStore::new());
    let service = Arc::new(IamAdminService::new(
        store.clone(),
        Arc::new(CedarPort(gate.clone())),
    ));
    setup(&service).await;
    let root = context_for(service.clone(), ISSUER, "sub-root").await;
    let bob = context_for(service.clone(), ISSUER, "sub-bob").await;
    let carol = context_for(service.clone(), ISSUER, "sub-carol").await;
    let bob_other_origin = context_for(service.clone(), OTHER_ISSUER, "sub-bob-other").await;

    // Fail-closed definitions: empty trust sides and absurd bounds
    // are refused before any gate consultation.
    let no_origins = RoleTrust {
        origins: Default::default(),
        ..operator_trust()
    };
    assert!(matches!(
        service
            .define_role(
                &root,
                key("def-no-origins"),
                service.current_revision(),
                role("operator"),
                no_origins,
                ceiling(),
                3600
            )
            .await,
        Err(AdminError::InvalidInput(_))
    ));
    let nobody_trusted = RoleTrust {
        principals: Default::default(),
        ..operator_trust()
    };
    assert!(matches!(
        service
            .define_role(
                &root,
                key("def-nobody"),
                service.current_revision(),
                role("operator"),
                nobody_trusted,
                ceiling(),
                3600
            )
            .await,
        Err(AdminError::InvalidInput(_))
    ));
    assert!(matches!(
        service
            .define_role(
                &root,
                key("def-long"),
                service.current_revision(),
                role("operator"),
                operator_trust(),
                ceiling(),
                999_999
            )
            .await,
        Err(AdminError::InvalidInput(_))
    ));

    // Define ≠ assign ≠ assume: root defines with trust in root only.
    service
        .define_role(
            &root,
            key("def-operator"),
            service.current_revision(),
            role("operator"),
            operator_trust(),
            ceiling(),
            3600,
        )
        .await
        .expect("admin defines operator");
    let requested = AuthorityBoundary::new(
        [
            ActionId::new("artifacts", "ReadRepository").unwrap(),
            ActionId::new("artifacts", "DeleteRepository").unwrap(),
            ActionId::new("artifacts", "PromoteRepository").unwrap(),
        ],
        ["hrn:hodei:artifacts:eu:acme:"],
    )
    .unwrap();

    // Trust refusals: defined but not assigned (bob), foreign
    // principal (carol), and right principal from a wrong origin.
    assert_eq!(
        service
            .assume_role(
                &bob,
                key("bob-assume-unassigned"),
                service.current_revision(),
                role("operator"),
                requested.clone(),
                600,
                1000,
                None
            )
            .await,
        Err(AdminError::RoleUntrustedPrincipal("operator".to_string()))
    );
    assert_eq!(
        service
            .assume_role(
                &carol,
                key("carol-assume-1"),
                service.current_revision(),
                role("operator"),
                requested.clone(),
                600,
                1000,
                None
            )
            .await,
        Err(AdminError::RoleUntrustedPrincipal("operator".to_string()))
    );

    // Assign bob, then the wrong-origin attempt reaches the origin
    // half of trust (assignment alone does not fix the origin).
    service
        .assign_role(
            &root,
            key("assign-bob-operator"),
            service.current_revision(),
            role("operator"),
            principal("bob"),
        )
        .await
        .expect("admin assigns operator to bob");
    assert_eq!(
        service
            .assume_role(
                &bob_other_origin,
                key("bob-assume-other"),
                service.current_revision(),
                role("operator"),
                requested.clone(),
                600,
                1000,
                None
            )
            .await,
        Err(AdminError::RoleUntrustedOrigin("operator".to_string()))
    );

    // Happy assumption at t=1000 for 600s, requesting a boundary
    // that tries to widen the ceiling on both dimensions.
    let assumed = service
        .assume_role(
            &bob,
            key("bob-assume-1"),
            service.current_revision(),
            role("operator"),
            requested.clone(),
            600,
            1000,
            Some(LoginSessionId::new("login-bob-1").unwrap()),
        )
        .await
        .expect("bob assumes operator");
    let session = assumed.session.clone();
    // Evidence conserved: never loses the original caller (AC#1).
    assert_eq!(session.actor, principal("bob"));
    assert_eq!(session.origin, ISSUER);
    assert_eq!(
        session.external_identity.as_ref().map(|ext| ext.issuer()),
        Some(ISSUER)
    );
    assert_eq!(
        session.login_session_id.as_ref().map(|id| id.as_str()),
        Some("login-bob-1")
    );
    assert_eq!(session.subject(), &principal("bob"));
    assert_eq!(session.effective_role(), &role("operator"));
    assert_eq!(session.expires_at_secs, 1600);
    // Effective boundary = ceiling ∩ requested: widening refused
    // by construction (AC#2).
    assert_eq!(session.boundary, ceiling().intersect(&requested));
    assert!(
        !session.boundary.actions().contains(
            &ActionId::new("artifacts", "PromoteRepository")
                .unwrap()
                .to_cedar_uid()
        )
    );
    assert_eq!(
        session.boundary.resource_prefixes(),
        ceiling().resource_prefixes()
    );
    assert_eq!(service.role_sessions_of(&principal("bob")).len(), 1);
    assert!(service.audit_trail().iter().any(|event| {
        event.event == "Iam.AssumeRole" && event.outcome == AuditOutcome::Applied
    }));
    let session_id = session.id().clone();

    // --- Operate bounded on the real gate -------------------------
    let clock = Arc::new(FixedClock::default());
    clock.set(1000);
    let authenticator = RoleSessionAuthenticator::new(
        service.clone(),
        FreshnessPolicy::authoritative(),
        clock.clone(),
    );
    let role_context = VerifiedContext::from_principal(
        verify_principal(
            &authenticator,
            &Credentials::bearer(session_id.as_str().to_string()),
        )
        .await
        .expect("valid role session authenticates"),
    );
    let verified = role_context.principal();
    assert_eq!(verified.subject(), &principal("bob"));
    assert_eq!(verified.effective_role(), Some(&role("operator")));
    assert!(
        verified
            .groups()
            .contains(&role_group_id(&role("operator")).unwrap())
    );
    assert_eq!(
        verified.external_identity().map(|ext| ext.issuer()),
        Some(ISSUER)
    );
    let bounded = BoundedAuthorizer::new(gate.clone(), session.boundary.clone());
    assert_eq!(
        bounded.decide(&artifacts_request(
            role_context.clone(),
            "ReadRepository",
            "repository/releases"
        )),
        AuthorizationOutcome::Permit,
        "assumed role operates inside its boundary on the real gate"
    );
    // Outside the boundary prefix the Cedar policy would permit
    // (bare `resource`), so this denial is the boundary speaking.
    assert_eq!(
        bounded.decide(&artifacts_request(
            role_context.clone(),
            "ReadRepository",
            "bucket/releases"
        )),
        AuthorizationOutcome::deny(DenyReason::Other(BOUNDARY_DENY_REASON.to_string()))
    );
    // The widening attempt bought nothing: Promote is boundary-denied
    // before Cedar is consulted.
    assert_eq!(
        bounded.decide(&artifacts_request(
            role_context.clone(),
            "PromoteRepository",
            "repository/releases"
        )),
        AuthorizationOutcome::deny(DenyReason::Other(BOUNDARY_DENY_REASON.to_string()))
    );
    // Inside ceiling + requested intersection, Delete still works.
    assert_eq!(
        bounded.decide(&artifacts_request(
            role_context.clone(),
            "DeleteRepository",
            "repository/releases"
        )),
        AuthorizationOutcome::Permit
    );

    // --- Idempotent issuance (AC#4 / CTR-12) ----------------------
    let trail_before = service.audit_trail();
    let replayed = service
        .assume_role(
            &bob,
            key("bob-assume-1"),
            service.current_revision(),
            role("operator"),
            requested.clone(),
            600,
            1500,
            Some(LoginSessionId::new("login-bob-1").unwrap()),
        )
        .await
        .expect("replay returns the stored assumption");
    assert_eq!(replayed.session.id(), &session_id);
    assert_eq!(
        replayed.session.expires_at_secs, 1600,
        "a retry must not extend validity"
    );
    assert_eq!(service.role_sessions_of(&principal("bob")).len(), 1);
    assert_eq!(
        service.audit_trail(),
        trail_before,
        "a replay appends no audit and creates no session"
    );
    assert_eq!(
        service
            .assume_role(
                &bob,
                key("bob-assume-1"),
                service.current_revision(),
                role("operator"),
                requested.clone(),
                601,
                1500,
                Some(LoginSessionId::new("login-bob-1").unwrap())
            )
            .await,
        Err(AdminError::KeyReuseWithDifferentPayload)
    );

    // --- Expiry ----------------------------------------------------
    assert!(
        service
            .validate_role_session(&session_id, 1599, &FreshnessPolicy::authoritative())
            .is_ok()
    );
    assert_eq!(
        service.validate_role_session(&session_id, 1600, &FreshnessPolicy::authoritative()),
        Err(RoleSessionError::Expired)
    );
    clock.set(1600);
    assert!(
        verify_principal(
            &authenticator,
            &Credentials::bearer(session_id.as_str().to_string())
        )
        .await
        .is_err()
    );

    // --- Gate half, isolated: trusted + assigned, gate refuses ----
    use std::collections::BTreeSet;
    service
        .define_role(
            &root,
            key("def-auditor"),
            service.current_revision(),
            role("auditor"),
            RoleTrust {
                principals: BTreeSet::from([principal("root")]),
                groups: BTreeSet::new(),
                origins: BTreeSet::from([ISSUER.to_string()]),
            },
            ceiling(),
            3600,
        )
        .await
        .expect("admin defines auditor");
    service
        .assign_role(
            &root,
            key("assign-carol-auditor"),
            service.current_revision(),
            role("auditor"),
            principal("carol"),
        )
        .await
        .expect("admin assigns auditor to carol");
    let no_gate_service = Arc::new(IamAdminService::new(
        store.clone(),
        Arc::new(CedarPort(cedar(""))),
    ));
    assert!(matches!(
        no_gate_service
            .assume_role(
                &carol,
                key("carol-assume-auditor"),
                no_gate_service.current_revision(),
                role("auditor"),
                ceiling(),
                600,
                1000,
                None
            )
            .await,
        Err(AdminError::NotAuthorized { .. })
    ));
    assert!(service.audit_trail().iter().any(|event| {
        event.event == "Iam.AssumeRole"
            && event.outcome == AuditOutcome::Refused
            && event.actor.as_ref() == Some(&principal("carol"))
    }));

    // --- Assignment withdrawal under both freshness profiles ------
    let second = service
        .assume_role(
            &bob,
            key("bob-assume-2"),
            service.current_revision(),
            role("operator"),
            ceiling(),
            600,
            2000,
            None,
        )
        .await
        .expect("bob assumes again");
    let second_id = second.session.id().clone();
    let bounded_freshness =
        FreshnessPolicy::bounded(FreshnessProfile::CentralService, 300).unwrap();
    assert!(
        service
            .validate_role_session(&second_id, 2100, &bounded_freshness)
            .is_ok()
    );
    service
        .unassign_role(
            &root,
            key("unassign-bob-operator"),
            service.current_revision(),
            role("operator"),
            principal("bob"),
        )
        .await
        .expect("admin withdraws the assignment");
    // Declared commitment: within the bound the snapshot still
    // validates; the authoritative profile denies on the spot.
    assert!(
        service
            .validate_role_session(&second_id, 2200, &bounded_freshness)
            .is_ok(),
        "bounded profile honours its declared window, no more"
    );
    assert_eq!(
        service.validate_role_session(&second_id, 2200, &FreshnessPolicy::authoritative()),
        Err(RoleSessionError::Revoked(
            "role assignment withdrawn".to_string()
        ))
    );
    assert_eq!(
        service.validate_role_session(&second_id, 2301, &bounded_freshness),
        Err(RoleSessionError::Revoked(
            "role assignment withdrawn".to_string()
        ))
    );
    // Explicit revocation is immediate under every profile.
    service
        .revoke_role_session(
            &root,
            key("revoke-second"),
            service.current_revision(),
            &second_id,
        )
        .await
        .expect("admin revokes the second session");
    assert_eq!(
        service.validate_role_session(&second_id, 2200, &bounded_freshness),
        Err(RoleSessionError::Revoked("explicitly revoked".to_string()))
    );

    // --- Origin deactivation --------------------------------------
    service
        .assign_role(
            &root,
            key("reassign-bob-operator"),
            service.current_revision(),
            role("operator"),
            principal("bob"),
        )
        .await
        .expect("admin reassigns bob");
    let third = service
        .assume_role(
            &bob,
            key("bob-assume-3"),
            service.current_revision(),
            role("operator"),
            ceiling(),
            600,
            3000,
            None,
        )
        .await
        .expect("bob assumes a third time");
    let third_id = third.session.id().clone();
    service
        .deactivate_origin(
            &root,
            key("deactivate-origin"),
            service.current_revision(),
            ISSUER.to_string(),
        )
        .await
        .expect("admin deactivates the origin");
    assert_eq!(
        service.validate_role_session(&third_id, 3100, &FreshnessPolicy::authoritative()),
        Err(RoleSessionError::Revoked("origin deactivated".to_string()))
    );
    assert_eq!(
        service
            .assume_role(
                &bob,
                key("bob-assume-4"),
                service.current_revision(),
                role("operator"),
                ceiling(),
                600,
                3100,
                None
            )
            .await,
        Err(AdminError::OriginDeactivated(ISSUER.to_string()))
    );
    // Role deactivation is checked ahead of origin on re-validation.
    service
        .deactivate_role(
            &root,
            key("deactivate-operator"),
            service.current_revision(),
            role("operator"),
        )
        .await
        .expect("admin deactivates the role");
    assert_eq!(
        service.validate_role_session(&third_id, 3200, &FreshnessPolicy::authoritative()),
        Err(RoleSessionError::Revoked("role deactivated".to_string()))
    );
}

/// Simulated remote transport (HSP-569 pattern): the same Cedar
/// service behind `AuthorizationTransport`. The real HVP transport
/// is NOT_RUN; this proves the same port contract carries the same
/// assumption and the same bounded decision (CTR-14 common rule).
struct CedarTransport(Arc<CedarAuthorizer>);

#[async_trait]
impl hodei_authz::AuthorizationTransport for CedarTransport {
    async fn decide(
        &self,
        request: &AuthorizationRequest,
        _deadline: Duration,
    ) -> Result<hodei_authz::RawDecision, hodei_authz::TransportError> {
        Ok(match self.0.decide(request) {
            AuthorizationOutcome::Permit => hodei_authz::RawDecision::Permit,
            AuthorizationOutcome::Deny(reason) => hodei_authz::RawDecision::Deny(reason),
            AuthorizationOutcome::Indeterminate(reason) => {
                return Err(hodei_authz::TransportError::Malformed(format!(
                    "simulated service answered indeterminate: {reason:?}"
                )));
            }
        })
    }
}

#[tokio::test]
async fn remote_port_carries_the_same_assumption_and_bounded_decision() {
    let gate = cedar(POLICIES);
    let store = Arc::new(InMemoryIamStore::new());
    let local = Arc::new(IamAdminService::new(
        store.clone(),
        Arc::new(CedarPort(gate.clone())),
    ));
    setup(&local).await;
    let root = context_for(local.clone(), ISSUER, "sub-root").await;
    local
        .define_role(
            &root,
            key("remote-def-operator"),
            local.current_revision(),
            role("operator"),
            operator_trust(),
            ceiling(),
            3600,
        )
        .await
        .expect("admin defines operator");
    local
        .assign_role(
            &root,
            key("remote-assign-bob"),
            local.current_revision(),
            role("operator"),
            principal("bob"),
        )
        .await
        .expect("admin assigns bob");

    let remote_port = Arc::new(hodei_authz::RemoteAuthorizationPort::new(
        CedarTransport(gate.clone()),
        Duration::from_secs(1),
    ));
    let remote = Arc::new(IamAdminService::new(store.clone(), remote_port.clone()));
    let bob = context_for(local.clone(), ISSUER, "sub-bob").await;
    let assumed = remote
        .assume_role(
            &bob,
            key("remote-bob-assume"),
            remote.current_revision(),
            role("operator"),
            ceiling(),
            600,
            1000,
            None,
        )
        .await
        .expect("remote-gated bob assumes operator");
    assert_eq!(assumed.session.origin, ISSUER);
    assert_eq!(assumed.session.boundary, ceiling());

    // Trust refusal is deployment-independent (IAM-local): carol is
    // refused identically through the remote-gated service.
    let carol = context_for(local.clone(), ISSUER, "sub-carol").await;
    assert_eq!(
        remote
            .assume_role(
                &carol,
                key("remote-carol-assume"),
                remote.current_revision(),
                role("operator"),
                ceiling(),
                600,
                1000,
                None
            )
            .await,
        Err(AdminError::RoleUntrustedPrincipal("operator".to_string()))
    );

    // The bounded decision over the same inputs matches the local
    // traversal: inside permits, outside the prefix boundary-denies.
    let clock = Arc::new(FixedClock::default());
    clock.set(1000);
    let authenticator =
        RoleSessionAuthenticator::new(local.clone(), FreshnessPolicy::authoritative(), clock);
    let role_context = VerifiedContext::from_principal(
        verify_principal(
            &authenticator,
            &Credentials::bearer(assumed.session.id().as_str().to_string()),
        )
        .await
        .expect("remote-issued session authenticates locally"),
    );
    let bounded = BoundedAuthorizer::new(gate.clone(), assumed.session.boundary.clone());
    assert_eq!(
        bounded.decide(&artifacts_request(
            role_context.clone(),
            "ReadRepository",
            "repository/releases"
        )),
        AuthorizationOutcome::Permit
    );
    assert_eq!(
        bounded.decide(&artifacts_request(
            role_context,
            "ReadRepository",
            "bucket/releases"
        )),
        AuthorizationOutcome::deny(DenyReason::Other(BOUNDARY_DENY_REASON.to_string()))
    );
    // And the assume gate itself permits through the remote port.
    let bob_request = AuthorizationRequest::new(
        bob,
        ActionId::new("iam", "AssumeRole").unwrap(),
        ResourceRef::new("hrn:hodei:iam::acme:role/operator".parse().unwrap()).unwrap(),
    );
    assert_eq!(
        remote_port.decide(&bob_request).await,
        AuthorizationOutcome::Permit
    );
}
