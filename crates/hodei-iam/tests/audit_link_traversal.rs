//! Decision-to-result link, gated audit queries and guarded restore
//! (HSP-577, AC#2/#6/#7) over the real embedded Cedar gate.
//!
//! The gate decision and the audit event that follows it are distinct
//! facts with distinct ids: every gate-checked administration records
//! both, refusals included, and the decision id consults back to its
//! event through the gated query. Restoring a snapshot taken before a
//! revocation revalidates against the current revocations — the grant
//! stays revoked and the restore reports what it prevented.

use std::collections::BTreeSet;
use std::sync::Arc;

use async_trait::async_trait;
use cedar_policy::Entities;
use hodei_authz::cedar::CedarAuthorizer;
use hodei_authz::hrn_mapper::HrnCedarMapper;
use hodei_authz::{
    AccountId, ActionId, AuthenticationError, AuthorityBoundary, AuthorizationOutcome,
    AuthorizationPort, AuthorizationRequest, Authorizer, Credentials, ExternalIdentity,
    FreshnessPolicy, GroupId, LoginSessionId, PrincipalAuthenticator, PrincipalClaims, PrincipalId,
    RoleId, RoleSessionId, VerifiedContext, verify_principal,
};
use hodei_iam::{
    AdminError, AssignmentRecord, AssignmentTarget, AuditOutcome, CurrentRevocations, DelegationId,
    IamAdminService, IamData, IamSnapshot, IamStore as _, IdempotencyKey, IdentityStatus,
    InMemoryIamStore, RoleDefinitionRecord, RoleSessionError, RoleTrust, apply_current_revocations,
};

const ISSUER: &str = "https://idp.example.test";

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
        [ActionId::new("artifacts", "ReadRepository").unwrap()],
        ["hrn:hodei:artifacts:eu:acme:repository/"],
    )
    .unwrap()
}

const POLICIES: &str = r#"
permit(principal in Iam::Group::"hrn:hodei:iam::acme:Group/iam-admins", action == Iam::Action::"CreateIdentity", resource);
permit(principal in Iam::Group::"hrn:hodei:iam::acme:Group/iam-admins", action == Iam::Action::"LinkIdentity", resource);
permit(principal in Iam::Group::"hrn:hodei:iam::acme:Group/iam-admins", action == Iam::Action::"CreateGroup", resource);
permit(principal in Iam::Group::"hrn:hodei:iam::acme:Group/iam-admins", action == Iam::Action::"DefineRole", resource);
permit(principal in Iam::Group::"hrn:hodei:iam::acme:Group/iam-admins", action == Iam::Action::"AssignRole", resource);
permit(principal in Iam::Group::"hrn:hodei:iam::acme:Group/iam-admins", action == Iam::Action::"RevokeRoleSession", resource);
permit(principal in Iam::Group::"hrn:hodei:iam::acme:Group/iam-admins", action == Iam::Action::"DeactivateRole", resource);
permit(principal in Iam::Group::"hrn:hodei:iam::acme:Group/iam-admins", action == Iam::Action::"UnassignRole", resource);
permit(principal in Iam::Group::"hrn:hodei:iam::acme:Group/iam-admins", action == Iam::Action::"QueryAudit", resource);
permit(principal == Iam::User::"hrn:hodei:iam::acme:User/bob", action == Iam::Action::"AssumeRole", resource);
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
    VerifiedContext::from_principal(
        verify_principal(
            &ResolverAuthenticator(service),
            &Credentials::bearer(format!("sub-{short}")),
        )
        .await
        .expect("linked identity must authenticate"),
    )
}

fn service() -> (Arc<InMemoryIamStore>, Arc<IamAdminService>) {
    let store = Arc::new(InMemoryIamStore::new());
    let service = Arc::new(IamAdminService::new(
        store.clone(),
        Arc::new(CedarPort(cedar(POLICIES))),
    ));
    (store, service)
}

async fn bootstrap(service: &IamAdminService) {
    service
        .bootstrap_admin(
            account(),
            principal("root"),
            ISSUER,
            PrincipalId::new("sub-root").unwrap(),
            group("iam-admins"),
        )
        .expect("bootstrap");
}

async fn link_user(service: &Arc<IamAdminService>, root: &VerifiedContext, short: &str) {
    service
        .create_identity(
            root,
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
            root,
            key(&format!("{short}-link")),
            service.current_revision(),
            ISSUER,
            PrincipalId::new(format!("sub-{short}")).unwrap(),
            principal(short),
        )
        .await
        .expect("link identity");
}

#[tokio::test]
async fn decision_and_event_are_distinct_consultable_facts() {
    let (_store, service) = service();
    bootstrap(&service).await;
    let root = context_for(service.clone(), "root").await;

    // The bootstrap precedes any gate decision: it records an event
    // with its own id and no decision link, honestly.
    let boot = service
        .audit_trail()
        .into_iter()
        .find(|event| event.event == "BootstrapAdmin")
        .expect("bootstrap event");
    assert_eq!(boot.decision_id, None);
    assert!(boot.event_id.starts_with("iam-event-"));

    link_user(&service, &root, "bob").await;
    let created = service
        .audit_trail()
        .into_iter()
        .find(|event| event.event == "Iam.CreateIdentity")
        .expect("create event is recorded");
    let decision_id = created
        .decision_id
        .clone()
        .expect("a gate-checked administration links its decision");
    assert_eq!(created.outcome, AuditOutcome::Applied);
    assert_ne!(
        created.event_id,
        decision_id.as_str(),
        "decision and event are different facts with different ids"
    );

    // Consultable end of the link: the decision id finds its event.
    let found = service
        .audit_event_for_decision(&root, &decision_id)
        .await
        .expect("gated lookup runs")
        .expect("the decision's event is consultable");
    assert_eq!(found.event_id, created.event_id);
    assert_eq!(found.decision_id.as_ref(), Some(&decision_id));

    // A refused attempt is also a distinct fact: its own decision,
    // its own event, no revision change.
    let bob = context_for(service.clone(), "bob").await;
    let revision_before = service.current_revision();
    let refused = service
        .create_group(&bob, key("bob-ops"), revision_before, group("ops"))
        .await;
    assert!(matches!(refused, Err(AdminError::NotAuthorized { .. })));
    assert_eq!(service.current_revision(), revision_before);
    let refused_event = service
        .audit_trail()
        .into_iter()
        .filter(|event| event.outcome == AuditOutcome::Refused && event.event == "Iam.CreateGroup")
        .next_back()
        .expect("the refusal is audited");
    let refusal_decision = refused_event
        .decision_id
        .clone()
        .expect("a refusal links its decision too");
    assert_ne!(refusal_decision, decision_id);
    assert_ne!(refused_event.event_id, refusal_decision.as_str());
}

#[tokio::test]
async fn audit_queries_require_the_gate_and_stay_in_account() {
    let (store, service) = service();
    bootstrap(&service).await;
    let root = context_for(service.clone(), "root").await;
    link_user(&service, &root, "bob").await;
    let bob = context_for(service.clone(), "bob").await;

    // Another account's event sits in the same trail (recorded the way
    // a shared store port would hold it); queries must never surface it.
    store.record_refused(
        "Iam.CreateGroup",
        principal("bob"),
        AccountId::new("other").unwrap(),
        None,
    );

    // Bob holds no QueryAudit permit: the gate refuses, and the
    // refusal itself is audited with its own decision link.
    let trail_len = service.audit_trail().len();
    let denied = service.query_audit(&bob).await;
    assert!(matches!(denied, Err(AdminError::NotAuthorized { .. })));
    let after = service.audit_trail();
    assert_eq!(after.len(), trail_len + 1, "the refused query is audited");
    let refusal = after.last().expect("refusal event");
    assert_eq!(refusal.outcome, AuditOutcome::Refused);
    assert_eq!(refusal.event, "Iam.QueryAudit");
    assert!(refusal.decision_id.is_some());

    // Root is permitted and sees only the caller's account.
    let trail = service.query_audit(&root).await.expect("admin query runs");
    assert!(!trail.is_empty());
    assert!(
        trail
            .iter()
            .all(|event| event.account.as_ref() == Some(&account())),
        "no other account's event may surface: {trail:?}"
    );
}

#[tokio::test]
async fn restore_never_resurrects_a_revoked_grant() {
    let (store, service) = service();
    bootstrap(&service).await;
    let root = context_for(service.clone(), "root").await;
    link_user(&service, &root, "bob").await;
    let bob = context_for(service.clone(), "bob").await;

    service
        .define_role(
            &root,
            key("def-operator"),
            service.current_revision(),
            role("operator"),
            RoleTrust {
                principals: BTreeSet::from([principal("root")]),
                groups: BTreeSet::new(),
                origins: BTreeSet::from([ISSUER.to_string()]),
            },
            ceiling(),
            3600,
        )
        .await
        .expect("admin defines operator");
    service
        .assign_role(
            &root,
            key("assign-bob"),
            service.current_revision(),
            role("operator"),
            principal("bob"),
        )
        .await
        .expect("admin assigns operator to bob");
    let assumed = service
        .assume_role(
            &bob,
            key("bob-assume"),
            service.current_revision(),
            role("operator"),
            ceiling(),
            600,
            1000,
            Some(LoginSessionId::new("login-bob-1").unwrap()),
        )
        .await
        .expect("bob assumes operator");
    let session_id = assumed.session.id().clone();
    assert!(
        service
            .validate_role_session(&session_id, 1100, &FreshnessPolicy::authoritative())
            .is_ok(),
        "the fresh session validates before revocation"
    );

    // Snapshot while the grant is live, then revoke it for real.
    let snapshot = store.snapshot();
    service
        .revoke_role_session(
            &root,
            key("revoke-bob-session"),
            service.current_revision(),
            &session_id,
        )
        .await
        .expect("admin revokes the session");
    assert_eq!(
        service.validate_role_session(&session_id, 1100, &FreshnessPolicy::authoritative()),
        Err(RoleSessionError::Revoked("explicitly revoked".to_string()))
    );
    let revision_before_restore = store.revision();
    let trail_before_restore = service.audit_trail();

    // Restore the pre-revocation snapshot under the current
    // revocations: the grant stays revoked, observably, and validation
    // keeps denying. Silence would be resurrection.
    let current = CurrentRevocations {
        role_sessions: BTreeSet::from([session_id.clone()]),
        ..Default::default()
    };
    let report = store.restore_snapshot(snapshot, &current);
    assert_eq!(report.role_sessions_kept_revoked, 1);
    assert!(
        report.revision_clamped,
        "the snapshot revision was below the current one: the report must shout the clamp"
    );
    assert_eq!(
        service.validate_role_session(&session_id, 1100, &FreshnessPolicy::authoritative()),
        Err(RoleSessionError::Revoked("explicitly revoked".to_string())),
        "restoring old data must never resurrect a revoked grant"
    );

    // History is preserved and the discontinuity is itself recorded;
    // the revision never moves backwards across a restore.
    let trail = service.audit_trail();
    assert!(trail.len() > trail_before_restore.len());
    assert!(
        trail_before_restore
            .iter()
            .all(|event| trail.contains(event))
    );
    assert!(trail.iter().any(|event| {
        event.event == "Iam.RestoredSnapshot" && event.outcome == AuditOutcome::Applied
    }));
    assert_eq!(store.revision(), revision_before_restore);
}

#[test]
fn revocation_guard_covers_delegations_and_suspensions() {
    // Store-level half of the guard: records restored from an old
    // snapshot are forced back to their current revocation state.
    let mut data = IamData::default();
    let delegation_id = DelegationId::new("del-test-1").unwrap();
    data.delegations.insert(
        delegation_id.clone(),
        hodei_iam::DelegationRecord {
            id: delegation_id.clone(),
            account: account(),
            actor: principal("svc"),
            subject: principal("bob"),
            grantor: principal("bob"),
            audience: "svc".to_string(),
            boundary: ceiling(),
            subject_external_identity: ExternalIdentity::new(
                ISSUER,
                PrincipalId::new("sub-bob").unwrap(),
            )
            .unwrap(),
            login_session_id: LoginSessionId::new("login-bob-1").unwrap(),
            groups_snapshot: BTreeSet::new(),
            attributes_snapshot: Default::default(),
            issued_at_secs: 1000,
            expires_at_secs: 2000,
            revoked: false,
        },
    );
    data.identities.insert(
        principal("bob"),
        hodei_iam::IdentityRecord {
            account: account(),
            status: IdentityStatus::Active,
            attributes: Default::default(),
        },
    );
    // An active role trusting bob and a live policy attachment, both
    // since withdrawn/deactivated in the current state.
    data.roles.insert(
        (account(), role("operator")),
        RoleDefinitionRecord {
            account: account(),
            role: role("operator"),
            trust: RoleTrust {
                principals: BTreeSet::from([principal("bob")]),
                groups: BTreeSet::new(),
                origins: BTreeSet::from([ISSUER.to_string()]),
            },
            ceiling: ceiling(),
            max_duration_secs: 3600,
            active: true,
        },
    );
    let policy_assignment = AssignmentRecord {
        account: account(),
        target: AssignmentTarget::Principal(principal("bob")),
        policy_id: "repo-readers".to_string(),
    };
    data.assignments.insert(policy_assignment.clone());

    let current = CurrentRevocations {
        delegations: BTreeSet::from([delegation_id.clone()]),
        suspended_subjects: BTreeSet::from([principal("bob")]),
        deactivated_roles: BTreeSet::from([(account(), role("operator"))]),
        removed_role_assignments: BTreeSet::from([(account(), role("operator"), principal("bob"))]),
        removed_policy_assignments: BTreeSet::from([policy_assignment]),
        ..Default::default()
    };
    let report = apply_current_revocations(&mut data, &current);
    assert_eq!(report.delegations_kept_revoked, 1);
    assert_eq!(report.identities_kept_suspended, 1);
    assert_eq!(report.roles_kept_deactivated, 1);
    assert_eq!(report.role_assignments_kept_removed, 1);
    assert_eq!(report.policy_assignments_kept_removed, 1);
    assert!(data.delegations[&delegation_id].revoked);
    assert_eq!(
        data.identities[&principal("bob")].status,
        IdentityStatus::Suspended
    );
    let restored_role = &data.roles[&(account(), role("operator"))];
    assert!(
        !restored_role.active,
        "a deactivated role never comes back active"
    );
    assert!(
        !restored_role.trust.principals.contains(&principal("bob")),
        "a withdrawn role assignment never comes back trusted"
    );
    assert!(
        data.assignments.is_empty(),
        "a withdrawn policy assignment never comes back attached"
    );

    // Already-revoked records in the snapshot are not counted again:
    // the report counts prevented resurrections, not states.
    let again = apply_current_revocations(&mut data, &current);
    assert_eq!(again.delegations_kept_revoked, 0);
    assert_eq!(again.identities_kept_suspended, 0);
    assert_eq!(again.roles_kept_deactivated, 0);
    assert_eq!(again.role_assignments_kept_removed, 0);
    assert_eq!(again.policy_assignments_kept_removed, 0);
    let _session: Option<RoleSessionId> = None;
}

#[test]
fn restore_reports_revision_clamp_in_the_report() {
    let store = InMemoryIamStore::new();
    let newer = store.restore_snapshot(
        IamSnapshot::new(IamData::default(), 5),
        &CurrentRevocations::default(),
    );
    assert!(
        !newer.revision_clamped,
        "a snapshot ahead of the store is not clamped"
    );
    assert_eq!(store.revision(), 5);

    let clamped = store.restore_snapshot(
        IamSnapshot::new(IamData::default(), 3),
        &CurrentRevocations::default(),
    );
    assert!(
        clamped.revision_clamped,
        "restoring an older snapshot reports the clamp in the report itself"
    );
    assert_eq!(store.revision(), 5, "the revision never moves backwards");
}

#[tokio::test]
async fn restore_never_resurrects_a_deactivated_role_or_assignment() {
    let (store, service) = service();
    bootstrap(&service).await;
    let root = context_for(service.clone(), "root").await;
    link_user(&service, &root, "bob").await;
    let bob = context_for(service.clone(), "bob").await;

    service
        .define_role(
            &root,
            key("def-operator-bi"),
            service.current_revision(),
            role("operator"),
            RoleTrust {
                principals: BTreeSet::from([principal("root")]),
                groups: BTreeSet::new(),
                origins: BTreeSet::from([ISSUER.to_string()]),
            },
            ceiling(),
            3600,
        )
        .await
        .expect("admin defines operator");
    service
        .assign_role(
            &root,
            key("assign-bob-bi"),
            service.current_revision(),
            role("operator"),
            principal("bob"),
        )
        .await
        .expect("admin assigns operator to bob");
    let assumed = service
        .assume_role(
            &bob,
            key("bob-assume-bi"),
            service.current_revision(),
            role("operator"),
            ceiling(),
            600,
            1000,
            Some(LoginSessionId::new("login-bob-bi").unwrap()),
        )
        .await
        .expect("bob assumes operator");
    let session_id = assumed.session.id().clone();
    assert!(
        service
            .validate_role_session(&session_id, 1100, &FreshnessPolicy::authoritative())
            .is_ok(),
        "the fresh session validates before withdrawal"
    );

    // Snapshot while role and assignment are live, then deactivate
    // the role and withdraw the assignment for real.
    let snapshot = store.snapshot();
    service
        .deactivate_role(
            &root,
            key("deactivate-operator"),
            service.current_revision(),
            role("operator"),
        )
        .await
        .expect("admin deactivates operator");
    service
        .unassign_role(
            &root,
            key("unassign-bob-bi"),
            service.current_revision(),
            role("operator"),
            principal("bob"),
        )
        .await
        .expect("admin withdraws bob's assignment");

    // Restoring the old snapshot under the current revocations must
    // not resurrect either concession: the report counts both, the
    // live session denies at validation and a new assumption denies.
    let current = CurrentRevocations {
        deactivated_roles: BTreeSet::from([(account(), role("operator"))]),
        removed_role_assignments: BTreeSet::from([(account(), role("operator"), principal("bob"))]),
        ..Default::default()
    };
    let report = store.restore_snapshot(snapshot, &current);
    assert_eq!(report.roles_kept_deactivated, 1);
    assert_eq!(report.role_assignments_kept_removed, 1);
    assert!(report.revision_clamped);
    assert_eq!(
        service.validate_role_session(&session_id, 1100, &FreshnessPolicy::authoritative()),
        Err(RoleSessionError::Revoked("role deactivated".to_string())),
        "restoring old data must never resurrect a deactivated role"
    );
    let reassumed = service
        .assume_role(
            &bob,
            key("bob-reassume-bi"),
            service.current_revision(),
            role("operator"),
            ceiling(),
            600,
            1000,
            Some(LoginSessionId::new("login-bob-bi-2").unwrap()),
        )
        .await;
    assert!(
        matches!(reassumed, Err(AdminError::RoleInactive(_))),
        "a new assumption on the restored state must deny: {reassumed:?}"
    );
}
