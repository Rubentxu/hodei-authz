//! Real-gate traversal for IAM administration (PROP-I-07):
//! bootstrap → create/invite → link → assign membership → permit →
//! retire membership → deny, over the real embedded Cedar gate,
//! plus the same contract through a simulated remote transport
//! behind `AuthorizationPort` (real HVP transport NOT_RUN) and the
//! negative/idempotency/revision/audit guards of CTR-07/08/11/12/18/22
//! at the scope the profile notes declare.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use cedar_policy::Entities;
use hodei_authz::cedar::CedarAuthorizer;
use hodei_authz::hrn_mapper::HrnCedarMapper;
use hodei_authz::{
    AccountId, ActionId, AuthenticationError, AuthorizationOutcome, AuthorizationPort,
    AuthorizationRequest, Authorizer, Credentials, DenyReason, ExternalIdentity, GroupId,
    PrincipalAuthenticator, PrincipalClaims, PrincipalId, ResourceRef, VerifiedContext,
    verify_principal,
};
use hodei_iam::{
    AdminError, AssignmentTarget, AuditOutcome, IamAdminService, IamStore as _, IdempotencyKey,
    IdentityStatus, InMemoryIamStore,
};

const ISSUER: &str = "https://idp.example.test";

fn account() -> AccountId {
    AccountId::new("acme").unwrap()
}

fn principal(short: &str) -> PrincipalId {
    PrincipalId::new(format!("hrn:hodei:iam::acme:User/{short}")).unwrap()
}

fn external(short: &str) -> PrincipalId {
    PrincipalId::new(format!("sub-{short}")).unwrap()
}

fn group(name: &str) -> GroupId {
    GroupId::new(name).unwrap()
}

fn key(value: &str) -> IdempotencyKey {
    IdempotencyKey::new(value).unwrap()
}

/// Published policies fixture (policies-owned documents): the
/// `iam-admins` group may administer IAM in `acme`; the `readers`
/// group may read repositories. Nothing here is stored by IAM.
const POLICIES: &str = r#"
permit(principal in Iam::Group::"hrn:hodei:iam::acme:Group/iam-admins", action == Iam::Action::"CreateIdentity", resource);
permit(principal in Iam::Group::"hrn:hodei:iam::acme:Group/iam-admins", action == Iam::Action::"LinkIdentity", resource);
permit(principal in Iam::Group::"hrn:hodei:iam::acme:Group/iam-admins", action == Iam::Action::"SuspendIdentity", resource);
permit(principal in Iam::Group::"hrn:hodei:iam::acme:Group/iam-admins", action == Iam::Action::"ReinstateIdentity", resource);
permit(principal in Iam::Group::"hrn:hodei:iam::acme:Group/iam-admins", action == Iam::Action::"CreateGroup", resource);
permit(principal in Iam::Group::"hrn:hodei:iam::acme:Group/iam-admins", action == Iam::Action::"ManageMembership", resource);
permit(principal in Iam::Group::"hrn:hodei:iam::acme:Group/iam-admins", action == Iam::Action::"AssignPolicy", resource);
permit(principal in Iam::Group::"hrn:hodei:iam::acme:Group/iam-admins", action == Iam::Action::"UnassignPolicy", resource);
permit(principal in Iam::Group::"hrn:hodei:iam::acme:Group/readers", action == Artifacts::Action::"ReadRepository", resource);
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

/// Embedded gate behind the common port over a shared authorizer.
struct CedarPort(Arc<CedarAuthorizer>);

#[async_trait]
impl AuthorizationPort for CedarPort {
    async fn decide(&self, request: &AuthorizationRequest) -> AuthorizationOutcome {
        self.0.decide(request)
    }
}

/// Authenticator fixture: the bearer token names the external
/// subject; resolution goes through IAM's own resolver, exactly as
/// the login flow builds its claims.
struct ResolverAuthenticator(Arc<IamAdminService>);

#[async_trait]
impl PrincipalAuthenticator for ResolverAuthenticator {
    async fn authenticate(
        &self,
        credentials: &Credentials,
    ) -> Result<PrincipalClaims, AuthenticationError> {
        let Credentials::Bearer(token) = credentials else {
            return Err(AuthenticationError::MissingCredentials);
        };
        let token = token.as_str();
        let external = ExternalIdentity::new(ISSUER, PrincipalId::new(token).unwrap())
            .map_err(|_| AuthenticationError::InvalidCredentials)?;
        let linked = self
            .0
            .resolve_external(&external)
            .ok_or(AuthenticationError::InvalidCredentials)?;
        Ok(PrincipalClaims::new(linked.subject, linked.account)
            .with_groups(linked.groups)
            .with_attributes(linked.attributes)
            .with_external_identity(external))
    }
}

async fn context_for(service: Arc<IamAdminService>, short: &str) -> VerifiedContext {
    let authenticator = ResolverAuthenticator(service);
    VerifiedContext::from_principal(
        verify_principal(&authenticator, &Credentials::bearer(format!("sub-{short}")))
            .await
            .expect("linked identity must authenticate"),
    )
}

fn read_resource() -> ResourceRef {
    let hrn: hodei_authz::hodei_hrn::Hrn = "hrn:hodei:artifacts:eu:acme:repository/releases"
        .parse()
        .unwrap();
    ResourceRef::new(hrn).unwrap()
}

fn read_request(context: VerifiedContext) -> AuthorizationRequest {
    AuthorizationRequest::new(
        context,
        ActionId::new("artifacts", "ReadRepository").unwrap(),
        read_resource(),
    )
}

#[tokio::test]
async fn create_assign_permit_retire_deny_on_the_real_gate() {
    let gate = cedar(POLICIES);
    let draft_gate = cedar("");
    let store = Arc::new(InMemoryIamStore::new());
    let service = Arc::new(IamAdminService::new(
        store.clone(),
        Arc::new(CedarPort(gate.clone())),
    ));

    // Bootstrap: explicit, auditable, one-shot (CTR-22). A replay of
    // the same bootstrap returns the stored result; a different one
    // is refused.
    let bootstrapped = service
        .bootstrap_admin(
            account(),
            principal("root"),
            ISSUER,
            external("root"),
            group("iam-admins"),
        )
        .expect("bootstrap");
    assert_eq!(bootstrapped.result_revision, 1);
    let replayed = service
        .bootstrap_admin(
            account(),
            principal("root"),
            ISSUER,
            external("root"),
            group("iam-admins"),
        )
        .expect("bootstrap replay returns the stored result");
    assert_eq!(replayed, bootstrapped);
    let second = service.bootstrap_admin(
        account(),
        principal("mallory"),
        ISSUER,
        external("mallory"),
        group("iam-admins"),
    );
    assert_eq!(second, Err(AdminError::AlreadyBootstrapped));

    let root = context_for(service.clone(), "root").await;
    let rev = service.current_revision();

    // Create/invite bob (invited: resolves to nothing yet), create
    // the readers group, then link bob's external identity.
    service
        .create_identity(
            &root,
            key("bob-create"),
            rev,
            principal("bob"),
            IdentityStatus::Invited,
            Default::default(),
        )
        .await
        .expect("admin creates bob");
    let rev = service.current_revision();
    service
        .create_group(&root, key("readers-create"), rev, group("readers"))
        .await
        .expect("admin creates readers");
    let rev = service.current_revision();
    assert!(
        service
            .resolve_external(&ExternalIdentity::new(ISSUER, external("bob")).unwrap())
            .is_none(),
        "an invited, unlinked identity must not resolve"
    );
    service
        .link_identity(
            &root,
            key("bob-link"),
            rev,
            ISSUER,
            external("bob"),
            principal("bob"),
        )
        .await
        .expect("admin links bob");
    let rev = service.current_revision();

    // Bob linked but not yet a member: the real gate denies.
    let bob = context_for(service.clone(), "bob").await;
    assert_eq!(
        gate.decide(&read_request(bob.clone())),
        AuthorizationOutcome::deny(DenyReason::NoMatchingPolicy)
    );

    // Assign the membership: the resolver now reports the group and
    // the same request permits on the real gate.
    let assigned = service
        .add_membership(
            &root,
            key("bob-readers-add"),
            rev,
            group("readers"),
            principal("bob"),
        )
        .await
        .expect("admin assigns membership");
    let bob = context_for(service.clone(), "bob").await;
    assert!(bob.principal().groups().contains(&group("readers")));
    assert_eq!(
        gate.decide(&read_request(bob.clone())),
        AuthorizationOutcome::Permit,
        "membership must change a real decision"
    );
    // CTR-08 slice: with no published policy (draft/nothing
    // published), even a member is not permitted.
    assert_eq!(
        draft_gate.decide(&read_request(bob.clone())),
        AuthorizationOutcome::deny(DenyReason::NoMatchingPolicy)
    );

    // Idempotent replay: same stored result, no new revision, no
    // new audit event (CTR-12).
    let audit_before = service.audit_trail();
    let replayed = service
        .add_membership(
            &root,
            key("bob-readers-add"),
            service.current_revision(),
            group("readers"),
            principal("bob"),
        )
        .await
        .expect("replay");
    assert_eq!(replayed, assigned);
    assert_eq!(service.audit_trail(), audit_before);

    // Same key, different payload: refused (CTR-12).
    let reuse = service
        .add_membership(
            &root,
            key("bob-readers-add"),
            service.current_revision(),
            group("iam-admins"),
            principal("bob"),
        )
        .await;
    assert_eq!(reuse, Err(AdminError::KeyReuseWithDifferentPayload));

    // Stale expected revision: refused without side effects.
    let stale = service
        .create_group(&root, key("ops-create"), 0, group("ops"))
        .await;
    assert_eq!(
        stale,
        Err(AdminError::RevisionConflict {
            expected: 0,
            current: service.current_revision()
        })
    );

    // A non-admin mutates nothing: bob holds no IAM administration
    // permit, so the gate refuses and the refusal is audited.
    let rev_before = service.current_revision();
    let refused = service
        .create_group(&bob, key("bob-ops-create"), rev_before, group("ops"))
        .await;
    assert!(matches!(refused, Err(AdminError::NotAuthorized { .. })));
    assert_eq!(service.current_revision(), rev_before);
    assert!(service.audit_trail().iter().any(|event| {
        event.outcome == AuditOutcome::Refused
            && event.event == "Iam.CreateGroup"
            && event.actor.as_ref() == Some(&principal("bob"))
    }));

    // Wrong account is refused before the gate is even consulted.
    let foreign = PrincipalId::new("hrn:hodei:iam::other:User/zed").unwrap();
    let wrong = service
        .create_identity(
            &root,
            key("zed-create"),
            service.current_revision(),
            foreign,
            IdentityStatus::Active,
            Default::default(),
        )
        .await;
    assert_eq!(wrong, Err(AdminError::WrongAccount));

    // IAM assignment (attachment) is recorded by IAM; the policy
    // document itself stays with policies (CTR-07).
    service
        .assign_policy(
            &root,
            key("bob-assign-doc"),
            service.current_revision(),
            AssignmentTarget::Principal(principal("bob")),
            "repo-readers",
        )
        .await
        .expect("admin assigns policy attachment");
    let assignments = service.assignments_for(&AssignmentTarget::Principal(principal("bob")));
    assert_eq!(assignments.len(), 1);
    assert_eq!(assignments[0].policy_id, "repo-readers");

    // Retire the membership: the same request denies again.
    service
        .remove_membership(
            &root,
            key("bob-readers-remove"),
            service.current_revision(),
            group("readers"),
            principal("bob"),
        )
        .await
        .expect("admin removes membership");
    let bob = context_for(service.clone(), "bob").await;
    assert_eq!(
        gate.decide(&read_request(bob)),
        AuthorizationOutcome::deny(DenyReason::NoMatchingPolicy),
        "withdrawing the membership must deny again"
    );

    // Suspension cuts resolution entirely (the revocation source
    // sessions re-check); reinstatement restores it.
    service
        .suspend_identity(
            &root,
            key("bob-suspend"),
            service.current_revision(),
            principal("bob"),
        )
        .await
        .expect("admin suspends bob");
    assert!(
        service
            .resolve_external(&ExternalIdentity::new(ISSUER, external("bob")).unwrap())
            .is_none()
    );
    service
        .reinstate_identity(
            &root,
            key("bob-reinstate"),
            service.current_revision(),
            principal("bob"),
        )
        .await
        .expect("admin reinstates bob");
    assert!(
        service
            .resolve_external(&ExternalIdentity::new(ISSUER, external("bob")).unwrap())
            .is_some()
    );

    // Audit: bootstrap first and applied, one applied event per
    // landed revision, in order (CTR-18 in-process scope).
    let trail = service.audit_trail();
    assert_eq!(trail[0].event, "BootstrapAdmin");
    assert_eq!(trail[0].outcome, AuditOutcome::Applied);
    let applied_revisions: Vec<u64> = trail
        .iter()
        .filter(|event| event.outcome == AuditOutcome::Applied)
        .map(|event| event.result_revision)
        .collect();
    assert_eq!(
        applied_revisions,
        (1..=service.current_revision()).collect::<Vec<_>>()
    );
    assert_eq!(service.current_revision(), store.revision());
}

/// Simulated remote transport: the Cedar-backed service behind the
/// wire, exactly the HSP-569 pattern. The real HVP transport is
/// NOT_RUN; this proves the same port contract carries the same
/// administration and the same decisions.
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
async fn remote_port_carries_the_same_administration_and_decisions() {
    let gate = cedar(POLICIES);
    let store = Arc::new(InMemoryIamStore::new());
    let local = Arc::new(IamAdminService::new(
        store.clone(),
        Arc::new(CedarPort(gate.clone())),
    ));
    let remote_port = Arc::new(hodei_authz::RemoteAuthorizationPort::new(
        CedarTransport(gate.clone()),
        Duration::from_secs(1),
    ));
    let remote = Arc::new(IamAdminService::new(store.clone(), remote_port.clone()));

    local
        .bootstrap_admin(
            account(),
            principal("root"),
            ISSUER,
            external("root"),
            group("iam-admins"),
        )
        .expect("bootstrap");
    let root = context_for(local.clone(), "root").await;
    remote
        .create_identity(
            &root,
            key("remote-bob-create"),
            remote.current_revision(),
            principal("bob"),
            IdentityStatus::Active,
            Default::default(),
        )
        .await
        .expect("remote-gated admin creates bob");
    remote
        .link_identity(
            &root,
            key("remote-bob-link"),
            remote.current_revision(),
            ISSUER,
            external("bob"),
            principal("bob"),
        )
        .await
        .expect("remote-gated admin links bob");
    remote
        .create_group(
            &root,
            key("remote-readers-create"),
            remote.current_revision(),
            group("readers"),
        )
        .await
        .expect("remote-gated admin creates readers");
    remote
        .add_membership(
            &root,
            key("remote-bob-add"),
            remote.current_revision(),
            group("readers"),
            principal("bob"),
        )
        .await
        .expect("remote-gated admin assigns membership");

    let bob = context_for(local.clone(), "bob").await;
    assert_eq!(
        remote_port.decide(&read_request(bob.clone())).await,
        AuthorizationOutcome::Permit
    );

    remote
        .remove_membership(
            &root,
            key("remote-bob-remove"),
            remote.current_revision(),
            group("readers"),
            principal("bob"),
        )
        .await
        .expect("remote-gated admin removes membership");
    let bob = context_for(local.clone(), "bob").await;
    assert_eq!(
        remote_port.decide(&read_request(bob)).await,
        AuthorizationOutcome::deny(DenyReason::NoMatchingPolicy)
    );
}

#[tokio::test]
async fn administration_is_blocked_with_visible_cause_before_bootstrap() {
    // No bootstrap, no identities: a caller with verified claims but
    // no administration permit is refused by the gate itself — the
    // surface never opens by default (CTR-22).
    struct ClaimsOnly;
    #[async_trait]
    impl PrincipalAuthenticator for ClaimsOnly {
        async fn authenticate(
            &self,
            _credentials: &Credentials,
        ) -> Result<PrincipalClaims, AuthenticationError> {
            Ok(PrincipalClaims::new(principal("eve"), account()))
        }
    }
    let service = Arc::new(IamAdminService::with_in_memory_store(Arc::new(CedarPort(
        cedar(POLICIES),
    ))));
    let eve = VerifiedContext::from_principal(
        verify_principal(&ClaimsOnly, &Credentials::bearer("anything"))
            .await
            .unwrap(),
    );
    let refused = service
        .create_group(&eve, key("eve-group"), 0, group("readers"))
        .await;
    assert!(matches!(refused, Err(AdminError::NotAuthorized { .. })));
    assert_eq!(service.current_revision(), 0);
    assert!(service.identity(&principal("eve")).is_none());
}
