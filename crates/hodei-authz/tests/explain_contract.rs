//! Explanation coherence contract (HSP-577, AC#1/#5/#6/#7).
//!
//! The gate is `GuaranteedAuthorizer` over the Cedar evaluator. The
//! explainer must agree with it for the same inputs — allow, deny and
//! indeterminate, plus the guarantee limits (stale, revoked, binding
//! generation) — because both run the same engine instance through the
//! same mandatory-guarantee table. Previews must show which checked
//! scenarios change without ever claiming formal equivalence, and no
//! explanation surface may carry the credential that authenticated the
//! principal.

#![cfg(feature = "local")]

use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use cedar_policy::{Entities, EntityId, EntityTypeName, EntityUid};
use hodei_authz::hodei_hrn::Hrn;
use hodei_authz::{
    AccountId, ActionId, AppliedEffectiveRevision, AttributeValue, AuthenticationError,
    AuthorityId, AuthorizationOutcome, AuthorizationRequest, Authorizer, CONFIG_SCHEMA_VERSION,
    CedarAuthorizer, CedarEntityMapper, CedarMappingError, Credentials, DecisionId,
    EffectiveRevision, Explainer, FreshnessPolicy, GuaranteeContext, GuaranteedAuthorizer,
    IndeterminateReason, PREVIEW_SCOPE_LABEL, Permit, PolicyBinding, PolicyId, PolicyRevision,
    PreviewScenario, PrincipalAuthenticator, PrincipalClaims, PrincipalId, ResourceGeneration,
    ResourceRef, VerifiedContext, preview_scenarios, verify_principal,
};

const NOW: i64 = 1_700_000_000;
const CANARY: &str = "CANARY-CREDENTIAL-9d41";

const POLICIES: &str = r#"
    permit(principal, action == Repo::Action::"read", resource)
        when { principal.role == "reader" };
    forbid(principal, action, resource)
        when { principal.role == "banned" };
"#;

struct EchoAuthenticator(PrincipalClaims);

#[async_trait]
impl PrincipalAuthenticator for EchoAuthenticator {
    async fn authenticate(
        &self,
        _credentials: &Credentials,
    ) -> Result<PrincipalClaims, AuthenticationError> {
        Ok(self.0.clone())
    }
}

fn uid(type_name: &str, id: &str) -> EntityUid {
    let type_name: EntityTypeName = type_name.parse().expect("valid type");
    let id: EntityId = id.parse().expect("valid id");
    EntityUid::from_type_name_and_id(type_name, id)
}

struct NameMapper;

impl CedarEntityMapper for NameMapper {
    fn principal_uid(
        &self,
        principal: &hodei_authz::VerifiedPrincipal,
    ) -> Result<EntityUid, CedarMappingError> {
        let name = principal
            .attributes()
            .get("name")
            .and_then(|value| match value {
                AttributeValue::String(value) => Some(value.as_str()),
                _ => None,
            })
            .ok_or_else(|| CedarMappingError("principal.name missing".to_string()))?;
        Ok(uid("User", name))
    }

    fn resource_uid(&self, resource: &ResourceRef) -> Result<EntityUid, CedarMappingError> {
        let name = resource
            .attributes()
            .get("name")
            .and_then(|value| match value {
                AttributeValue::String(value) => Some(value.as_str()),
                _ => None,
            })
            .ok_or_else(|| CedarMappingError("resource.name missing".to_string()))?;
        Ok(uid("Repository", name))
    }
}

fn authorizer() -> CedarAuthorizer {
    CedarAuthorizer::from_policies_unchecked(POLICIES, Entities::empty(), Arc::new(NameMapper))
        .expect("case policies parse")
}

async fn request_for(role: Option<&str>, with_name: bool) -> AuthorizationRequest {
    let mut attributes = BTreeMap::new();
    if with_name {
        attributes.insert(
            "name".to_string(),
            AttributeValue::String("alice".to_string()),
        );
    }
    if let Some(role) = role {
        attributes.insert("role".to_string(), AttributeValue::String(role.to_string()));
    }
    let claims = PrincipalClaims::new(
        PrincipalId::new("hrn:hodei:iam::acme:User/alice").expect("subject"),
        AccountId::new("acme").expect("account"),
    )
    .with_attributes(attributes);
    let verified = verify_principal(&EchoAuthenticator(claims), &Credentials::bearer(CANARY))
        .await
        .expect("principal verifies");
    let hrn: Hrn = "hrn:hodei:repo:eu:acme:Repository/main"
        .parse()
        .expect("resource hrn");
    let resource = ResourceRef::new(hrn)
        .expect("resource ref")
        .with_attributes(BTreeMap::from([(
            "name".to_string(),
            AttributeValue::String("main".to_string()),
        )]));
    AuthorizationRequest::new(
        VerifiedContext::from_principal(verified),
        ActionId::new("repo", "read").expect("action"),
        resource,
    )
}

fn fresh_guarantees() -> GuaranteeContext {
    GuaranteeContext::new(FreshnessPolicy::authoritative(), NOW, NOW)
}

#[tokio::test]
async fn explanation_matches_the_gate_for_allow_deny_and_indeterminate() {
    let cedar = authorizer();
    let gate = GuaranteedAuthorizer::new(Arc::new(authorizer()), |_| fresh_guarantees());
    let cases = [
        (Some("reader"), true, true),
        (Some("banned"), true, false),
        (Some("writer"), true, false),
        (None, false, false),
    ];
    for (index, (role, with_name, _)) in cases.iter().enumerate() {
        let request = request_for(*role, *with_name).await;
        let guarantees = fresh_guarantees();
        let gate_outcome = gate.decide(&request);
        let cedar_explanation = cedar.explain(
            DecisionId::new(format!("dec-{index}")).expect("decision id"),
            &request,
            &guarantees,
            None,
        );
        assert_eq!(
            cedar_explanation.outcome(),
            &gate_outcome,
            "case {index}: Cedar explanation must equal the gate"
        );
        let generic = Explainer::new(&gate).explain(
            DecisionId::new(format!("dec-generic-{index}")).expect("decision id"),
            &request,
            &guarantees,
            None,
        );
        assert_eq!(
            generic.outcome(),
            &gate_outcome,
            "case {index}: explainer over the gate wrapper must equal the gate"
        );
    }
}

#[tokio::test]
async fn explanation_matches_the_gate_at_guarantee_limits() {
    let cedar = authorizer();
    let request = request_for(Some("reader"), true).await;

    // Stale facts dominate even a Permit, in explanation and gate alike.
    let stale = GuaranteeContext::new(FreshnessPolicy::authoritative(), NOW - 60, NOW);
    let gate = GuaranteedAuthorizer::new(Arc::new(authorizer()), |_| {
        GuaranteeContext::new(FreshnessPolicy::authoritative(), NOW - 60, NOW)
    });
    let explained = cedar.explain(
        DecisionId::new("dec-stale").expect("decision id"),
        &request,
        &stale,
        None,
    );
    assert_eq!(explained.outcome(), &gate.decide(&request));
    assert_eq!(
        explained.dominant_failure(),
        Some(&IndeterminateReason::StaleFacts)
    );
    assert!(explained.degraded());
    assert!(
        explained
            .guarantees()
            .iter()
            .filter(|report| !report.satisfied())
            .all(|report| report.guarantee() == hodei_authz::MandatoryGuarantee::Freshness),
        "only Freshness may fail for stale facts: {:?}",
        explained.guarantees()
    );

    // Revoked session/grant dominates identically.
    let revoked = fresh_guarantees().with_revoked(true);
    let explained = cedar.explain(
        DecisionId::new("dec-revoked").expect("decision id"),
        &request,
        &revoked,
        None,
    );
    assert_eq!(
        explained.outcome(),
        &AuthorizationOutcome::Indeterminate(IndeterminateReason::Revoked)
    );

    // A binding for another generation never applies: the explanation
    // says which guarantee failed instead of silently permitting.
    let hrn = request.resource().hrn().clone();
    let binding = PolicyBinding::new(
        AuthorityId::new("policies").expect("authority"),
        hrn,
        ResourceGeneration::new(1).expect("generation"),
        PolicyId::new("repo-readers").expect("policy"),
        PolicyRevision::new(3).expect("revision"),
    );
    let bound = fresh_guarantees().with_binding(
        binding,
        EffectiveRevision::converged(PolicyRevision::new(3).expect("revision")),
    );
    // The request resource records no generation; pin generation 2 so
    // the generation-1 binding cannot apply.
    let resource_v2 = request
        .resource()
        .clone()
        .with_generation(ResourceGeneration::new(2).expect("generation"));
    let request_v2 = AuthorizationRequest::new(
        request.context().clone(),
        request.action().clone(),
        resource_v2,
    );
    let explained = cedar.explain(
        DecisionId::new("dec-generation").expect("decision id"),
        &request_v2,
        &bound,
        None,
    );
    assert_eq!(
        explained.outcome(),
        &AuthorizationOutcome::Indeterminate(IndeterminateReason::Other(
            "policy binding does not apply to this resource generation".to_string()
        ))
    );
    assert_eq!(
        explained
            .applied()
            .effective_revision()
            .expect("applied revision recorded")
            .effective(),
        PolicyRevision::new(3).expect("revision")
    );
}

#[tokio::test]
async fn explanation_reports_deciding_policies_and_applied_versions() {
    let cedar = authorizer();
    let request = request_for(Some("reader"), true).await;
    // Bound path: revision 7 comes from the binding the guarantee
    // evaluation checks this decision against, not from a caller
    // assertion beside the call.
    let binding = PolicyBinding::new(
        AuthorityId::new("policies").expect("authority"),
        request.resource().hrn().clone(),
        ResourceGeneration::new(1).expect("generation"),
        PolicyId::new("repo-readers").expect("policy"),
        PolicyRevision::new(7).expect("revision"),
    );
    let bound = fresh_guarantees().with_binding(
        binding,
        EffectiveRevision::converged(PolicyRevision::new(7).expect("revision")),
    );
    let explanation = cedar.explain(
        DecisionId::new("dec-allow").expect("decision id"),
        &request,
        &bound,
        None,
    );
    assert_eq!(explanation.outcome(), &AuthorizationOutcome::Permit);
    assert!(
        !explanation.engine().deciding_policies().is_empty(),
        "an allow must name its deciding policy: {explanation:?}"
    );
    assert_eq!(
        explanation.applied().config_schema_version(),
        CONFIG_SCHEMA_VERSION
    );
    assert_eq!(
        explanation
            .applied()
            .effective_revision()
            .expect("revision measured on the bound path")
            .effective()
            .get(),
        7
    );
    assert_eq!(
        explanation.applied().applied_effective_revision(),
        AppliedEffectiveRevision::Measured(EffectiveRevision::converged(
            PolicyRevision::new(7).expect("revision")
        ))
    );
    assert!(explanation.summary().contains("dec-allow"));
    // A merely declared revision never dresses up as measured: with no
    // binding on the decision path it stays declared-unverified.
    let declared = cedar.explain(
        DecisionId::new("dec-declared").expect("decision id"),
        &request,
        &fresh_guarantees(),
        Some(EffectiveRevision::converged(
            PolicyRevision::new(9).expect("revision"),
        )),
    );
    assert_eq!(
        declared.applied().applied_effective_revision(),
        AppliedEffectiveRevision::DeclaredUnverified(EffectiveRevision::converged(
            PolicyRevision::new(9).expect("revision")
        ))
    );
    assert_eq!(
        declared.applied().effective_revision(),
        None,
        "a caller assertion is not a measured revision"
    );
    assert!(declared.summary().contains("declared-unverified 9"));
    assert!(!explanation.degraded());
    assert!(
        explanation.guarantees().iter().all(|g| g.satisfied()),
        "fresh same-account request satisfies every guarantee"
    );
}

#[tokio::test]
async fn preview_shows_checked_differences_without_formal_equivalence() {
    let cedar = authorizer();
    let base = request_for(Some("reader"), true).await;
    let same = request_for(Some("reader"), true).await;
    let writer = request_for(Some("writer"), true).await;
    let report = preview_scenarios(
        &cedar,
        &base,
        vec![
            PreviewScenario::new("same-reader", same),
            PreviewScenario::new("writer", writer),
        ],
    );
    assert_eq!(report.scope_label(), PREVIEW_SCOPE_LABEL);
    assert!(
        PREVIEW_SCOPE_LABEL.contains("not a formal equivalence"),
        "the scope label must refuse formal equivalence verbatim"
    );
    assert!(!report.formal_equivalence_claimed());
    assert_eq!(report.base_outcome(), &AuthorizationOutcome::Permit);
    let diffs: Vec<(&str, bool)> = report
        .scenarios()
        .iter()
        .map(|diff| (diff.name(), diff.changed()))
        .collect();
    assert_eq!(diffs, vec![("same-reader", false), ("writer", true)]);
    assert_eq!(report.changed_scenarios().count(), 1);
}

#[tokio::test]
async fn explanation_never_carries_the_credential_and_permit_binds_the_decision() {
    let cedar = authorizer();
    let request = request_for(Some("reader"), true).await;
    let decision_id = DecisionId::new("dec-bind").expect("decision id");
    let explanation = cedar.explain(decision_id.clone(), &request, &fresh_guarantees(), None);
    let rendered = format!(
        "{} {:?} {:?} {:?}",
        explanation.summary(),
        explanation,
        explanation.engine().diagnostic(),
        explanation.outcome()
    );
    assert!(
        !rendered.contains(CANARY),
        "the credential that authenticated the principal leaked into an explanation surface"
    );

    let permit = Permit::issue(
        request.account().clone(),
        request.resource(),
        request.action().clone(),
        EffectiveRevision::converged(PolicyRevision::new(1).expect("revision")),
    )
    .with_decision_id(decision_id.clone());
    assert_eq!(permit.decision_id(), Some(&decision_id));
    assert_eq!(explanation.decision_id(), &decision_id);
}
