//! Real-gate traversal for OBO delegation (PROP-I-10, HSP-575):
//! delegate → operate bounded as the user → withdraw/expire →
//! deny, over the real embedded Cedar gate behind the same
//! `AuthorizationPort` the service always uses (real HVP NOT_RUN).
//! Covers CTR-04 (caller/subject/actor distinct), CTR-13/15
//! (delegation lifecycle beside, not merged with, RoleSession),
//! CTR-14 (boundaries only reduce) and CTR-18 (decision vs.
//! outcome conserved in the audit trail).
//!
//! First concrete case (AC#1): the Artifacts hub service
//! (`ServiceAccount/artifacts-hub`) reads catalog repositories
//! for bob, who granted it under his login-session evidence for
//! audience `artifacts-hub` and grant {ReadRepository} ×
//! {repository/}. The hub's own linked external identity
//! (`sub-hub`) exists so the evidence-attribution negative can
//! prove bob's evidence is never replaced by the actor's.

use std::sync::Arc;

use async_trait::async_trait;
use cedar_policy::Entities;
use hodei_authz::cedar::CedarAuthorizer;
use hodei_authz::hrn_mapper::HrnCedarMapper;
use hodei_authz::{
    AccountId, ActionId, AuthenticationError, AuthorityBoundary, AuthorizationOutcome,
    AuthorizationPort, AuthorizationRequest, Authorizer, BoundedAuthorizer, Credentials,
    DenyReason, ExternalIdentity, GroupId, LoginSessionId, PrincipalAuthenticator, PrincipalClaims,
    PrincipalId, ResourceRef, RoleId, VerifiedContext, boundary::BOUNDARY_DENY_REASON,
    verify_principal,
};
use hodei_iam::{
    AdminError, AuditOutcome, DelegationError, DelegationId, IamAdminService, IdempotencyKey,
    IdentityStatus, InMemoryIamStore, RoleTrust,
};

const ISSUER: &str = "https://idp.example.test";
const AUDIENCE: &str = "artifacts-hub";

fn account() -> AccountId {
    AccountId::new("acme").unwrap()
}

fn principal(short: &str) -> PrincipalId {
    PrincipalId::new(format!("hrn:hodei:iam::acme:User/{short}")).unwrap()
}

fn hub() -> PrincipalId {
    PrincipalId::new("hrn:hodei:iam::acme:ServiceAccount/artifacts-hub").unwrap()
}

fn group(name: &str) -> GroupId {
    GroupId::new(name).unwrap()
}

fn key(value: &str) -> IdempotencyKey {
    IdempotencyKey::new(value).unwrap()
}

fn grant() -> AuthorityBoundary {
    AuthorityBoundary::new(
        [ActionId::new("artifacts", "ReadRepository").unwrap()],
        ["hrn:hodei:artifacts:eu:acme:repository/"],
    )
    .unwrap()
}

fn login(id: &str) -> Option<LoginSessionId> {
    Some(LoginSessionId::new(id).unwrap())
}

const POLICIES: &str = r#"
permit(principal in Iam::Group::"hrn:hodei:iam::acme:Group/iam-admins", action == Iam::Action::"CreateIdentity", resource);
permit(principal in Iam::Group::"hrn:hodei:iam::acme:Group/iam-admins", action == Iam::Action::"LinkIdentity", resource);
permit(principal in Iam::Group::"hrn:hodei:iam::acme:Group/iam-admins", action == Iam::Action::"SuspendIdentity", resource);
permit(principal in Iam::Group::"hrn:hodei:iam::acme:Group/iam-admins", action == Iam::Action::"ReinstateIdentity", resource);
permit(principal in Iam::Group::"hrn:hodei:iam::acme:Group/iam-admins", action == Iam::Action::"DefineRole", resource);
permit(principal in Iam::Group::"hrn:hodei:iam::acme:Group/iam-admins", action == Iam::Action::"RevokeDelegation", resource);
permit(principal == Iam::User::"hrn:hodei:iam::acme:User/bob", action == Iam::Action::"DelegateObo", resource);
permit(principal == Iam::User::"hrn:hodei:iam::acme:User/bob", action == Iam::Action::"RevokeDelegation", resource);
permit(principal == Iam::User::"hrn:hodei:iam::acme:User/bob", action == Iam::Action::"AssumeRole", resource);
permit(principal == Iam::User::"hrn:hodei:iam::acme:User/bob", action == Iam::Action::"AssignRole", resource);
permit(principal == Iam::User::"hrn:hodei:iam::acme:User/bob", action == Artifacts::Action::"ReadRepository", resource);
permit(principal == Iam::User::"hrn:hodei:iam::acme:User/bob", action == Artifacts::Action::"DeleteRepository", resource);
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

/// Simulated remote shape behind the same port (real HVP NOT_RUN,
/// as in HSP-572/573): the service cannot tell which port it holds.
struct SimulatedRemotePort(Arc<CedarAuthorizer>);

#[async_trait]
impl AuthorizationPort for SimulatedRemotePort {
    async fn decide(&self, request: &AuthorizationRequest) -> AuthorizationOutcome {
        let outcome = self.0.decide(request);
        // A remote adapter would serialize here; the decision,
        // including Indeterminate, crosses unchanged.
        outcome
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

/// Returns pre-built claims (the HSP-574 pattern): used for the
/// no-evidence negative and to verify delegated claims.
struct StaticAuthenticator(PrincipalClaims);

#[async_trait]
impl PrincipalAuthenticator for StaticAuthenticator {
    async fn authenticate(
        &self,
        _credentials: &Credentials,
    ) -> Result<PrincipalClaims, AuthenticationError> {
        Ok(self.0.clone())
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

async fn static_context(claims: PrincipalClaims) -> VerifiedContext {
    VerifiedContext::from_principal(
        verify_principal(&StaticAuthenticator(claims), &Credentials::bearer("static"))
            .await
            .expect("static claims verify"),
    )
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
    // The hub service identity, active, with its own linked
    // external identity distinct from bob's.
    service
        .create_identity(
            &root,
            key("hub-create"),
            service.current_revision(),
            hub(),
            IdentityStatus::Active,
            Default::default(),
        )
        .await
        .expect("create hub identity");
    service
        .link_identity(
            &root,
            key("hub-link"),
            service.current_revision(),
            ISSUER,
            PrincipalId::new("sub-hub").unwrap(),
            hub(),
        )
        .await
        .expect("link hub identity");
}

#[tokio::test]
async fn delegate_bounded_operate_withdraw_expire_deny_on_the_real_gate() {
    let gate = cedar(POLICIES);
    // The delegation decisions cross the simulated-remote port;
    // operation below runs on the same Cedar gate embedded.
    let service = Arc::new(IamAdminService::new(
        Arc::new(InMemoryIamStore::new()),
        Arc::new(SimulatedRemotePort(gate.clone())),
    ));
    setup(&service).await;
    let root = context_for(service.clone(), ISSUER, "sub-root").await;
    let bob = context_for(service.clone(), ISSUER, "sub-bob").await;
    let carol = context_for(service.clone(), ISSUER, "sub-carol").await;
    let hub_ctx = context_for(service.clone(), ISSUER, "sub-hub").await;

    // --- AC#5: provider evidence absent ⇒ capability unavailable,
    // never a weaker fallback. Two distinct absences, both refuse
    // before anything is stored.
    let bob_external_no_login = static_context(
        PrincipalClaims::new(principal("bob"), account())
            .with_external_identity(
                ExternalIdentity::new(ISSUER, PrincipalId::new("sub-bob").unwrap()).unwrap(),
            )
            .with_groups(service.groups_of(&principal("bob"))),
    )
    .await;
    // Same subject/account/groups but no verified external link:
    // rebuild without it (static_context above kept it to prove the
    // login-None arm separately below).
    let bob_bare = static_context(PrincipalClaims::new(principal("bob"), account())).await;
    assert!(matches!(
        service
            .delegate_obo(
                &bob_bare,
                key("bob-delegate-noevidence"),
                service.current_revision(),
                hub(),
                AUDIENCE.to_string(),
                grant(),
                600,
                1000,
                login("login-bob-1"),
            )
            .await,
        Err(AdminError::CapabilityUnavailable(_))
    ));
    assert!(matches!(
        service
            .delegate_obo(
                &bob_external_no_login,
                key("bob-delegate-nologin"),
                service.current_revision(),
                hub(),
                AUDIENCE.to_string(),
                grant(),
                600,
                1000,
                None,
            )
            .await,
        Err(AdminError::CapabilityUnavailable(_))
    ));
    assert!(service.delegations_of(&principal("bob")).is_empty());

    // --- AC#2: impersonation-shaped request (actor == subject)
    // is refused as invalid, and no operation erases the actor.
    assert!(matches!(
        service
            .delegate_obo(
                &bob,
                key("bob-delegate-self"),
                service.current_revision(),
                principal("bob"),
                AUDIENCE.to_string(),
                grant(),
                600,
                1000,
                login("login-bob-1"),
            )
            .await,
        Err(AdminError::InvalidInput(_))
    ));

    // --- Actor without grant: carol has no DelegateObo permit at
    // the gate (and consent must be the subject's own, so she
    // cannot delegate bob's authority either).
    assert!(matches!(
        service
            .delegate_obo(
                &carol,
                key("carol-delegate-1"),
                service.current_revision(),
                hub(),
                AUDIENCE.to_string(),
                grant(),
                600,
                1000,
                login("login-carol-1"),
            )
            .await,
        Err(AdminError::NotAuthorized { .. })
    ));
    assert!(service.delegations_of(&principal("carol")).is_empty());

    // --- AC#1 happy grant: bob (grantor/subject, login evidence)
    // delegates to the hub actor for AUDIENCE, grant as declared.
    let delegated = service
        .delegate_obo(
            &bob,
            key("bob-delegate-hub-1"),
            service.current_revision(),
            hub(),
            AUDIENCE.to_string(),
            grant(),
            600,
            1000,
            login("login-bob-1"),
        )
        .await
        .expect("bob delegates to the hub");
    let record = &delegated.record;
    assert_eq!(record.actor, hub());
    assert_eq!(record.subject, principal("bob"));
    assert_eq!(record.grantor, principal("bob"));
    assert_eq!(record.audience, AUDIENCE);
    assert_eq!(record.boundary, grant());
    assert_eq!(record.issued_at_secs, 1000);
    assert_eq!(record.expires_at_secs, 1600);
    assert!(!record.revoked);
    // AC#3: evidence recorded is the subject's, never the hub's
    // (sub-hub exists and is not what got recorded).
    assert_eq!(
        record.subject_external_identity.subject().as_str(),
        "sub-bob"
    );
    assert_eq!(record.subject_external_identity.issuer(), ISSUER);
    assert_eq!(record.login_session_id.as_str(), "login-bob-1");
    // Opaque id: random, not a predictable sequence.
    assert!(record.id.as_str().starts_with("del-"));
    assert_eq!(record.id.as_str().len(), 36);
    let delegation_id = record.id.clone();
    assert_eq!(service.delegations_of(&principal("bob")).len(), 1);

    // Idempotent replay: same grant, no extension (CTR-12 shape).
    let replayed = service
        .delegate_obo(
            &bob,
            key("bob-delegate-hub-1"),
            service.current_revision(),
            hub(),
            AUDIENCE.to_string(),
            grant(),
            600,
            1500,
            login("login-bob-1"),
        )
        .await
        .expect("replay returns the stored delegation");
    assert_eq!(replayed.record.id, delegation_id);
    assert_eq!(replayed.record.expires_at_secs, 1600);
    assert_eq!(service.delegations_of(&principal("bob")).len(), 1);
    assert!(service.audit_trail().iter().any(|event| {
        event.event == "Iam.DelegateObo" && event.outcome == AuditOutcome::Applied
    }));

    // --- Validation binding: the id alone buys nothing. A wrong
    // actor principal (carol presenting bob's delegation) and a
    // wrong audience both deny, distinctly.
    assert_eq!(
        service.validate_delegation(&delegation_id, &principal("carol"), AUDIENCE, 1200),
        Err(DelegationError::WrongActor)
    );
    assert_eq!(
        service.validate_delegation(&delegation_id, &hub(), "other-service", 1200),
        Err(DelegationError::WrongAudience)
    );
    assert_eq!(
        service.validate_delegation(
            &DelegationId::new("del-00000000000000000000000000000000").unwrap(),
            &hub(),
            AUDIENCE,
            1200
        ),
        Err(DelegationError::Unknown)
    );

    // --- Operate bounded as the user on the real gate. Evidence
    // on the claims is bob's (sub-bob), actor is the hub is conserved
    // beside him — impersonation would show neither.
    let validated = service
        .validate_delegation(&delegation_id, &hub(), AUDIENCE, 1200)
        .expect("hub validates inside actor/audience");
    assert_eq!(validated.record().id, delegation_id);
    let claims = validated.claims();
    assert_eq!(claims.subject(), &principal("bob"));
    assert_eq!(claims.actor(), Some(&hub()));
    assert_eq!(
        claims
            .external_identity()
            .map(|external| external.subject().as_str()),
        Some("sub-bob")
    );
    let delegated_ctx = static_context(claims).await;
    assert_eq!(delegated_ctx.principal().subject(), &principal("bob"));
    assert_eq!(delegated_ctx.principal().actor(), Some(&hub()));

    let bounded = BoundedAuthorizer::new(gate.clone(), grant());
    assert_eq!(
        bounded.decide(&artifacts_request(
            delegated_ctx.clone(),
            "ReadRepository",
            "repository/releases"
        )),
        AuthorizationOutcome::Permit,
        "hub operates as bob inside the grant on the real gate"
    );
    // The gate alone permits bob DeleteRepository; the grant
    // boundary denies it before Cedar — authority never widened.
    assert_eq!(
        bounded.decide(&artifacts_request(
            delegated_ctx.clone(),
            "DeleteRepository",
            "repository/releases"
        )),
        AuthorizationOutcome::deny(DenyReason::Other(BOUNDARY_DENY_REASON.to_string()))
    );
    assert_eq!(
        bounded.decide(&artifacts_request(
            delegated_ctx.clone(),
            "ReadRepository",
            "bucket/releases"
        )),
        AuthorizationOutcome::deny(DenyReason::Other(BOUNDARY_DENY_REASON.to_string()))
    );

    // --- AC#4: the delegated context cannot administer its own
    // limits away, even where the gate policy would permit bob
    // (AssignRole/DelegateObo/RevokeDelegation are all bob-permitted
    // above). The guard fires before the gate, audits Refused, and
    // changes nothing.
    let revision_before = service.current_revision();
    assert!(matches!(
        service
            .assign_role(
                &delegated_ctx,
                key("delegated-assign-operator"),
                service.current_revision(),
                RoleId::new("operator").unwrap(),
                hub(),
            )
            .await,
        Err(AdminError::DelegatedContextCannotAdminister(_))
    ));
    assert!(matches!(
        service
            .delegate_obo(
                &delegated_ctx,
                key("delegated-chain-1"),
                service.current_revision(),
                principal("carol"),
                AUDIENCE.to_string(),
                grant(),
                600,
                1200,
                login("login-bob-1"),
            )
            .await,
        Err(AdminError::DelegatedContextCannotAdminister(_))
    ));
    assert!(matches!(
        service
            .revoke_delegation(
                &delegated_ctx,
                key("delegated-revoke-self"),
                service.current_revision(),
                &delegation_id,
            )
            .await,
        Err(AdminError::DelegatedContextCannotAdminister(_))
    ));
    assert_eq!(service.current_revision(), revision_before);
    for event_name in ["Iam.AssignRole", "Iam.DelegateObo", "Iam.RevokeDelegation"] {
        assert!(
            service
                .audit_trail()
                .iter()
                .any(|event| event.event == event_name && event.outcome == AuditOutcome::Refused),
            "refused delegated admin attempt audited: {event_name}"
        );
    }
    // Limits intact: the grant still validates and still denies
    // Delete at the boundary.
    let still = service
        .validate_delegation(&delegation_id, &hub(), AUDIENCE, 1300)
        .expect("grant survives delegated self-administration attempts");
    assert_eq!(still.boundary(), &grant());
    assert!(!still.record().revoked);

    // The hub's own plain context (actor == subject) reaches the
    // gate instead and is denied there: no RevokeDelegation permit.
    assert!(matches!(
        service
            .revoke_delegation(
                &hub_ctx,
                key("hub-revoke-1"),
                service.current_revision(),
                &delegation_id,
            )
            .await,
        Err(AdminError::NotAuthorized { .. })
    ));
    assert!(!service.delegation(&delegation_id).unwrap().revoked);

    // --- Expiry denies (AC#3) at and after the deadline.
    assert_eq!(
        service.validate_delegation(&delegation_id, &hub(), AUDIENCE, 1600),
        Err(DelegationError::Expired)
    );

    // --- Withdrawal by the grantor denies immediately.
    let second = service
        .delegate_obo(
            &bob,
            key("bob-delegate-hub-2"),
            service.current_revision(),
            hub(),
            AUDIENCE.to_string(),
            grant(),
            600,
            1000,
            login("login-bob-2"),
        )
        .await
        .expect("second delegation");
    assert_ne!(second.record.id, delegation_id);
    service
        .revoke_delegation(
            &bob,
            key("bob-revoke-hub-2"),
            service.current_revision(),
            &second.record.id,
        )
        .await
        .expect("grantor revokes");
    assert_eq!(
        service.validate_delegation(&second.record.id, &hub(), AUDIENCE, 1100),
        Err(DelegationError::Revoked("explicitly revoked".to_string()))
    );

    // --- Subject withdrawal denies at validation (authoritative
    // re-check): suspending bob cuts a live delegation.
    let third = service
        .delegate_obo(
            &bob,
            key("bob-delegate-hub-3"),
            service.current_revision(),
            hub(),
            AUDIENCE.to_string(),
            grant(),
            600,
            1000,
            login("login-bob-3"),
        )
        .await
        .expect("third delegation");
    service
        .suspend_identity(
            &root,
            key("root-suspend-bob"),
            service.current_revision(),
            principal("bob"),
        )
        .await
        .expect("root suspends bob");
    assert!(matches!(
        service.validate_delegation(&third.record.id, &hub(), AUDIENCE, 1100),
        Err(DelegationError::Revoked(_))
    ));

    // --- Reserve discharged: role-session ids are opaque now,
    // not `rs-{seq}` (HSP-573 reserve, fixed FIRST here in
    // hodei-iam because RoleSessionAuthenticator accepts the id
    // as bearer). Root defines a minimal role bob may assume.
    service
        .define_role(
            &root,
            key("def-operator"),
            service.current_revision(),
            RoleId::new("operator").unwrap(),
            RoleTrust {
                principals: [principal("bob")].into_iter().collect(),
                groups: Default::default(),
                origins: [ISSUER.to_string()].into_iter().collect(),
            },
            grant(),
            3600,
        )
        .await
        .expect("root defines operator");
    service
        .reinstate_identity(
            &root,
            key("root-reinstate-bob"),
            service.current_revision(),
            principal("bob"),
        )
        .await
        .expect("root reinstates bob");
    let assumed = service
        .assume_role(
            &bob,
            key("bob-assume-operator-1"),
            service.current_revision(),
            RoleId::new("operator").unwrap(),
            grant(),
            600,
            1000,
            login("login-bob-1"),
        )
        .await
        .expect("bob assumes operator");
    let session_id = assumed.session.id().clone();
    assert!(session_id.as_str().starts_with("rs-"));
    assert_eq!(session_id.as_str().len(), 35, "rs- plus 32 random hex");
    assert_ne!(session_id.as_str(), "rs-0");
}
