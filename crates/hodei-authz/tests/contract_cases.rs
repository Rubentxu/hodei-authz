//! Executor for the shared contract collection (HSP-569).
//!
//! Canonical source: `hodei-security-contracts:contracts/shared/contract-cases.json`.
//! The copy in `tests/fixtures/contract-cases.json` is synced manually
//! in the same change (there are no path deps between sibling repos);
//! the shape test below asserts schemaVersion, kind and source so
//! drift fails loudly instead of silently executing another contract.
//!
//! Profile coverage in this crate today:
//! - `core`: every applicable `decision`, `config` and `freshness`
//!   case, exhaustively (not only the representative subset).
//! - `embedded`: the same decision cases through the async
//!   `AuthorizationPort` (`LocalAuthorizationPort`); outcomes must be
//!   identical to core per case (CTR-09 for in-process profiles).
//! - `grpc`: declared only. Cases with `representative=true` plus the
//!   `transport-declared` failures need the HSP-568 remote adapter;
//!   they are counted here and never silently skipped or executed.
//! - `hrn` cases execute in hodei-security-contracts
//!   (`tests/shared_contracts.rs`); they are counted here too.

#[cfg(feature = "local")]
use std::collections::BTreeMap;
#[cfg(feature = "local")]
use std::sync::Arc;

#[cfg(feature = "local")]
use async_trait::async_trait;
#[cfg(feature = "local")]
use cedar_policy::{Entities, EntityId, EntityTypeName, EntityUid};
#[cfg(feature = "local")]
use hodei_authz::hodei_hrn::Hrn;
use hodei_authz::{
    ConfigError, DataAuthorityPlacement, DeploymentManager, ExecutionProfile, FreshnessPolicy,
    FreshnessProfile, SecurityConfig,
};
use serde_json::Value;

#[cfg(feature = "local")]
use hodei_authz::{
    AccountId, ActionId, AttributeValue, AuthenticationError, AuthorizationOutcome,
    AuthorizationPort, AuthorizationRequest, Authorizer, CedarAuthorizer, CedarEntityMapper,
    CedarMappingError, Credentials, DenyReason, IndeterminateReason, LocalAuthorizationPort,
    PrincipalAuthenticator, PrincipalClaims, PrincipalId, ResourceRef, VerifiedContext,
    apply_mandatory_guarantees, verify_principal,
};

const CASES: &str = include_str!("fixtures/contract-cases.json");

fn document() -> Value {
    serde_json::from_str(CASES).expect("contract-cases.json must be valid JSON")
}

fn cases_of_kind<'a>(doc: &'a Value, kind: &str) -> Vec<&'a Value> {
    doc["cases"]
        .as_array()
        .expect("cases array")
        .iter()
        .filter(|case| case["kind"] == kind)
        .collect()
}

fn text<'a>(value: &'a Value, field: &str) -> &'a str {
    value[field]
        .as_str()
        .unwrap_or_else(|| panic!("missing string field {field}"))
}

fn freshness_policy(spec: &Value) -> FreshnessPolicy {
    let max_age = spec["maxAgeSecs"].as_i64().expect("maxAgeSecs");
    match text(spec, "profile") {
        "authoritative-local" => {
            assert_eq!(max_age, 0, "authoritative freshness means zero margin");
            FreshnessPolicy::authoritative()
        }
        "central-service" => FreshnessPolicy::bounded(FreshnessProfile::CentralService, max_age)
            .expect("valid central-service freshness bound"),
        "disconnected-projection" => {
            FreshnessPolicy::bounded(FreshnessProfile::DisconnectedProjection, max_age)
                .expect("valid disconnected-projection freshness bound")
        }
        other => panic!("unknown freshness profile {other}"),
    }
}

#[test]
fn collection_shape_is_the_canonical_shared_collection() {
    let doc = document();
    assert_eq!(doc["schemaVersion"], 1);
    assert_eq!(doc["kind"], "hodei-shared-contract-cases");
    assert_eq!(
        doc["source"].as_str().expect("source"),
        "hodei-security-contracts:contracts/shared/contract-cases.json",
        "this fixture must be a synced copy of the canonical collection"
    );
    assert!(
        doc["clock"]["fixedNowEpochSecs"].as_i64().is_some(),
        "cases must run against the controlled fixed clock, never wall time"
    );
    for kind in [
        "decision",
        "config",
        "freshness",
        "hrn",
        "transport-declared",
    ] {
        assert!(
            !cases_of_kind(&doc, kind).is_empty(),
            "missing case kind {kind}"
        );
    }
    let representative = cases_of_kind(&doc, "decision")
        .iter()
        .filter(|case| case["representative"].as_bool() == Some(true))
        .count();
    assert!(
        representative >= 3,
        "the grpc representative subset must be declared ({representative} found)"
    );
    for case in cases_of_kind(&doc, "transport-declared") {
        let id = text(case, "id");
        assert!(
            !text(case, "unlock").trim().is_empty(),
            "{id}: declared transport cases must state their unlock condition"
        );
    }
}

#[test]
fn config_cases_execute_validate() {
    let doc = document();
    for case in cases_of_kind(&doc, "config") {
        let id = text(case, "id");
        let config = &case["config"];
        let execution = match text(config, "execution") {
            "embedded" => ExecutionProfile::Embedded,
            "remote-service" => ExecutionProfile::RemoteService,
            "local-with-central-projection" => ExecutionProfile::LocalWithCentralProjection,
            other => panic!("{id}: unknown execution profile {other}"),
        };
        let authority = match text(config, "dataAuthority") {
            "local-store" => DataAuthorityPlacement::LocalStore,
            "central-service" => DataAuthorityPlacement::CentralService,
            other => panic!("{id}: unknown data authority {other}"),
        };
        let deployment = match text(config, "deployment") {
            "direct" => DeploymentManager::Direct,
            "helm-or-gitops" => DeploymentManager::HelmOrGitOps,
            "operator" => DeploymentManager::Operator,
            other => panic!("{id}: unknown deployment manager {other}"),
        };
        let schema_version = config["schemaVersion"]
            .as_u64()
            .unwrap_or_else(|| panic!("{id}: schemaVersion must be an integer"))
            as u32;
        let result = SecurityConfig::from_parts(
            schema_version,
            execution,
            authority,
            deployment,
            freshness_policy(&config["freshness"]),
        );
        let expected = &case["expected"];
        if expected["valid"].as_bool() == Some(true) {
            assert!(result.is_ok(), "{id}: expected a valid configuration");
        } else {
            let error = result.unwrap_err();
            match text(expected, "error") {
                "contradictory-combination" => assert!(
                    matches!(error, ConfigError::ContradictoryCombination { .. }),
                    "{id}: expected ContradictoryCombination, got {error:?}"
                ),
                "unsupported-version" => assert!(
                    matches!(error, ConfigError::UnsupportedVersion { .. }),
                    "{id}: expected UnsupportedVersion, got {error:?}"
                ),
                other => panic!("{id}: unknown expected config error {other}"),
            }
        }
    }
}

#[test]
fn freshness_cases_execute_at_the_fixed_clock() {
    let doc = document();
    let now = doc["clock"]["fixedNowEpochSecs"]
        .as_i64()
        .expect("fixedNowEpochSecs");
    for case in cases_of_kind(&doc, "freshness") {
        let id = text(case, "id");
        let policy = freshness_policy(&case["policy"]);
        let issued = case["issuedAtEpochSecs"]
            .as_i64()
            .unwrap_or_else(|| panic!("{id}: issuedAtEpochSecs must be an integer"));
        assert_eq!(
            policy.is_fresh(issued, now),
            case["expectedFresh"].as_bool().expect("expectedFresh"),
            "{id}: freshness at the fixed clock"
        );
    }
}

#[cfg(feature = "local")]
struct CaseAuthenticator(PrincipalClaims);

#[cfg(feature = "local")]
#[async_trait]
impl PrincipalAuthenticator for CaseAuthenticator {
    async fn authenticate(
        &self,
        _credentials: &Credentials,
    ) -> Result<PrincipalClaims, AuthenticationError> {
        Ok(self.0.clone())
    }
}

#[cfg(feature = "local")]
fn uid(type_name: &str, id: &str) -> EntityUid {
    let type_name: EntityTypeName = type_name.parse().expect("valid type");
    let id: EntityId = id.parse().expect("valid id");
    EntityUid::from_type_name_and_id(type_name, id)
}

#[cfg(feature = "local")]
struct CaseMapper;

#[cfg(feature = "local")]
impl CedarEntityMapper for CaseMapper {
    fn entity_reference(&self, value: &str) -> Result<EntityUid, CedarMappingError> {
        if let Ok(hrn) = value.parse::<Hrn>()
            && hrn.resource_type() == "User"
        {
            return Ok(uid("User", hrn.resource_path()));
        }
        value
            .parse()
            .map_err(|error: cedar_policy::ParseErrors| CedarMappingError(error.to_string()))
    }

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

#[cfg(feature = "local")]
fn expected_outcome(label: &str) -> AuthorizationOutcome {
    match label {
        "permit" => AuthorizationOutcome::Permit,
        "deny-explicit-forbid" => AuthorizationOutcome::Deny(DenyReason::ExplicitForbid),
        "deny-no-matching" => AuthorizationOutcome::Deny(DenyReason::NoMatchingPolicy),
        "indeterminate-evaluation-error" => {
            AuthorizationOutcome::Indeterminate(IndeterminateReason::EvaluationError)
        }
        "indeterminate-stale-facts" => {
            AuthorizationOutcome::Indeterminate(IndeterminateReason::StaleFacts)
        }
        "indeterminate-revoked" => {
            AuthorizationOutcome::Indeterminate(IndeterminateReason::Revoked)
        }
        "indeterminate-missing-context" => {
            AuthorizationOutcome::Indeterminate(IndeterminateReason::MissingContext)
        }
        "indeterminate-missing-policy" => {
            AuthorizationOutcome::Indeterminate(IndeterminateReason::MissingPolicy)
        }
        other => panic!("unknown expected outcome {other}"),
    }
}

#[cfg(feature = "local")]
fn mandatory_reason(label: &str) -> IndeterminateReason {
    match label {
        "stale-facts" => IndeterminateReason::StaleFacts,
        "revoked" => IndeterminateReason::Revoked,
        "missing-context" => IndeterminateReason::MissingContext,
        "missing-policy" => IndeterminateReason::MissingPolicy,
        "evaluation-error" => IndeterminateReason::EvaluationError,
        other => panic!("unknown mandatory failure {other}"),
    }
}

#[cfg(feature = "local")]
async fn decision_request(case: &Value) -> AuthorizationRequest {
    let id = text(case, "id");
    let principal = &case["principal"];
    let mut attributes = BTreeMap::from([(
        "name".to_string(),
        AttributeValue::String(text(principal, "name").to_string()),
    )]);
    if let Some(role) = principal.get("role").and_then(Value::as_str) {
        attributes.insert("role".to_string(), AttributeValue::String(role.to_string()));
    }
    let claims = PrincipalClaims::new(
        PrincipalId::new(text(principal, "subject"))
            .unwrap_or_else(|_| panic!("{id}: invalid subject HRN")),
        AccountId::new(text(principal, "account"))
            .unwrap_or_else(|_| panic!("{id}: invalid account")),
    )
    .with_attributes(attributes);
    let verified = verify_principal(
        &CaseAuthenticator(claims),
        &Credentials::bearer("contract-case-token"),
    )
    .await
    .expect("case principal must verify");
    let hrn: Hrn = text(&case["resource"], "hrn")
        .parse()
        .unwrap_or_else(|_| panic!("{id}: invalid resource HRN"));
    let mut resource = ResourceRef::new(hrn).unwrap_or_else(|_| panic!("{id}: resource ref"));
    if let Some(name) = case["resource"].get("name").and_then(Value::as_str) {
        resource = resource.with_attributes(BTreeMap::from([(
            "name".to_string(),
            AttributeValue::String(name.to_string()),
        )]));
    }
    let mut request = AuthorizationRequest::new(
        VerifiedContext::from_principal(verified),
        ActionId::new(
            text(&case["action"], "service"),
            text(&case["action"], "name"),
        )
        .unwrap_or_else(|_| panic!("{id}: invalid action")),
        resource,
    );
    if let Some(attrs) = case.get("contextAttrs").and_then(Value::as_object) {
        let mut context = BTreeMap::new();
        for (key, value) in attrs {
            context.insert(
                key.clone(),
                AttributeValue::String(
                    value
                        .as_str()
                        .unwrap_or_else(|| panic!("{id}: context attribute {key} must be a string"))
                        .to_string(),
                ),
            );
        }
        request = request.with_context_attributes(context);
    }
    request
}

#[cfg(feature = "local")]
#[tokio::test]
async fn decision_cases_execute_exhaustively_in_core_and_embedded() {
    let doc = document();
    let cases = cases_of_kind(&doc, "decision");
    assert!(
        !cases.is_empty(),
        "decision cases must execute, not just declare"
    );
    // Two full passes: the collection is finite and reproducible, so
    // the same cases must give the same outcomes every run.
    for pass in 0..2 {
        for case in &cases {
            let id = text(case, "id");
            let authorizer = CedarAuthorizer::from_policies_unchecked(
                text(case, "policies"),
                Entities::empty(),
                Arc::new(CaseMapper),
            )
            .unwrap_or_else(|error| panic!("{id} (pass {pass}): invalid case policies: {error:?}"));
            let request = decision_request(case).await;
            let failures: Vec<IndeterminateReason> = case["mandatoryFailures"]
                .as_array()
                .expect("mandatoryFailures array")
                .iter()
                .map(|failure| mandatory_reason(failure.as_str().expect("failure label")))
                .collect();
            let expected = expected_outcome(text(&case["expected"], "outcome"));

            let core_raw = authorizer.decide(&request);
            let core = apply_mandatory_guarantees(core_raw.clone(), &failures);
            assert_eq!(core, expected, "{id} (pass {pass}): core outcome");

            let embedded_raw = LocalAuthorizationPort::new(&authorizer)
                .decide(&request)
                .await;
            assert_eq!(
                embedded_raw, core_raw,
                "{id} (pass {pass}): embedded must match core on the same facts"
            );
            assert_eq!(
                apply_mandatory_guarantees(embedded_raw, &failures),
                expected,
                "{id} (pass {pass}): embedded outcome"
            );
        }
    }
}
