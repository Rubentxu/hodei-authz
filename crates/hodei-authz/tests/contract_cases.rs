//! Executor for the shared contract collection (HSP-569).
//!
//! Canonical source: `hodei-security-contracts:contracts/shared/contract-cases.json`.
//! The copy in `tests/fixtures/contract-cases.json` is synced manually
//! in the same change (there are no path deps between sibling repos);
//! the shape test below pins its length, FNV-1a hash and case count
//! (plus schemaVersion, kind and source) so drift fails loudly
//! instead of silently executing another contract.
//!
//! Profile coverage in this crate today:
//! - `core`: every applicable `decision`, `config` and `freshness`
//!   case, exhaustively (not only the representative subset).
//! - `embedded`: the same decision cases through the async
//!   `AuthorizationPort` (`LocalAuthorizationPort`); outcomes must be
//!   identical to core per case (CTR-09 for in-process profiles).
//! - `grpc`: the representative subset (`representative=true` plus
//!   `transport-declared`) executes over a simulated Cedar-backed
//!   `AuthorizationTransport` against `RemoteAuthorizationPort`
//!   (`#[cfg(all(feature = "local", feature = "hvp"))]`, so it needs
//!   `--features hvp` over defaults). One honest exception stays
//!   blocked: `decision/indeterminate-missing-principal-attr`
//!   cannot travel faithfully because `RawDecision` has no
//!   `Indeterminate` variant (published HSP-568 API, not extended
//!   here). The real HVP/tonic transport is NOT_RUN.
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
    AuthorizationPort, AuthorizationRequest, Authorizer, CallerId, CedarAuthorizer,
    CedarEntityMapper, CedarMappingError, Credentials, DenyReason, IndeterminateReason,
    LocalAuthorizationPort, PrincipalAuthenticator, PrincipalClaims, PrincipalId, ResourceRef,
    VerifiedContext, apply_mandatory_guarantees, verify_principal,
};
#[cfg(all(feature = "local", feature = "hvp"))]
use std::time::Duration;

#[cfg(all(feature = "local", feature = "hvp"))]
use hodei_authz::{
    AuthorizationTransport, GuaranteeContext, RawDecision, RemoteAuthorizationPort, TransportError,
};

const CASES: &str = include_str!("fixtures/contract-cases.json");

/// Drift tripwire for the synced fixture copy above. Regenerate after
/// any canonical change: run `scripts/sync-shared-contracts.sh` in
/// hodei-security-contracts, copy `contracts/shared/contract-cases.json`
/// over `tests/fixtures/contract-cases.json`, then recompute the byte
/// length and FNV-1a 64 hash over the new bytes and update the three
/// constants. FNV-1a here is a cheap drift alarm, not a security hash.
const FIXTURE_LEN: usize = 19_560;
const FIXTURE_FNV1A64: u64 = 0x7101_8f2c_753f_458e;
const FIXTURE_CASE_COUNT: usize = 31;

fn fnv1a64(bytes: &[u8]) -> u64 {
    // FNV-1a 64: deterministic across runs and platforms (unlike a
    // keyed hasher), which is exactly what a drift pin needs.
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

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
    assert_eq!(
        CASES.len(),
        FIXTURE_LEN,
        "fixture copy length drifted; resync from hodei-security-contracts \
         (scripts/sync-shared-contracts.sh) and update FIXTURE_LEN/FIXTURE_FNV1A64"
    );
    assert_eq!(
        fnv1a64(CASES.as_bytes()),
        FIXTURE_FNV1A64,
        "fixture copy hash drifted; resync from hodei-security-contracts \
         (scripts/sync-shared-contracts.sh) and update FIXTURE_LEN/FIXTURE_FNV1A64"
    );
    assert_eq!(
        doc["cases"].as_array().expect("cases array").len(),
        FIXTURE_CASE_COUNT,
        "fixture case count drifted; resync and update FIXTURE_CASE_COUNT"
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
    decision_request_with_caller(case, None).await
}

#[cfg(feature = "local")]
async fn decision_request_with_caller(case: &Value, caller: Option<&str>) -> AuthorizationRequest {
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
    let mut context = VerifiedContext::from_principal(verified);
    if let Some(caller) = caller {
        context = context.with_caller(
            CallerId::new(caller).unwrap_or_else(|_| panic!("{id}: invalid caller id")),
        );
    }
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
        context,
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

// ---------------------------------------------------------------------
// grpc representative subset over a simulated transport (HSP-569
// corrective). Same fake-transport pattern as tests/effective_contract.rs
// (Scripted/Failing/Slow/Unknown): the wire is replaced by an in-process
// transport, while RemoteAuthorizationPort still owns deadline mapping,
// unknown-value handling and mandatory guarantees. The Cedar-backed
// transport below plays the remote service: it evaluates the case
// policies locally and maps Permit/Deny onto RawDecision. It needs
// `local` (Cedar engine in this harness) plus `hvp` (remote seam), so
// `--features hvp` over the defaults is the executing combination and
// hvp-only stays NOT_RUN for this subset. Real tonic HVP: NOT_RUN.
// ---------------------------------------------------------------------

/// The one representative grpc case that cannot travel faithfully:
/// Cedar answers Indeterminate(EvaluationError), but the published
/// `RawDecision` (HSP-568, hodei-authz 0.1.4) has only Permit, Deny
/// and Unknown(i32) -- no Indeterminate variant -- and HSP-569 must
/// not extend that freshly published API. Mapping it to Deny or to
/// Unknown would invent a different cause, so it stays blocked here
/// and in the registry until the wire contract grows that variant.
#[cfg(all(feature = "local", feature = "hvp"))]
const BLOCKED_GRPC_CASE: &str = "decision/indeterminate-missing-principal-attr";

#[cfg(all(feature = "local", feature = "hvp"))]
const BLOCKED_GRPC_CAUSE: &str = "RawDecision has no Indeterminate variant (published HSP-568 API, \
     not extended here), so Indeterminate(EvaluationError) cannot travel faithfully";

#[cfg(all(feature = "local", feature = "hvp"))]
fn case_authorizer(case: &Value) -> CedarAuthorizer {
    let id = text(case, "id");
    CedarAuthorizer::from_policies_unchecked(
        text(case, "policies"),
        Entities::empty(),
        Arc::new(CaseMapper),
    )
    .unwrap_or_else(|error| panic!("{id}: invalid case policies: {error:?}"))
}

/// Simulated remote service backed by the case Cedar evaluation.
/// Permit maps to `RawDecision::Permit` and Deny to
/// `RawDecision::Deny`; an Indeterminate engine answer has no wire
/// representation in the published API and fails loudly instead of
/// being silently remapped (route such cases through the blocked
/// path above, or let guarantees dominate a Permit as stale does).
#[cfg(all(feature = "local", feature = "hvp"))]
struct CedarBackedTransport {
    authorizer: Arc<CedarAuthorizer>,
}

#[cfg(all(feature = "local", feature = "hvp"))]
#[async_trait]
impl AuthorizationTransport for CedarBackedTransport {
    async fn decide(
        &self,
        request: &AuthorizationRequest,
        _deadline: Duration,
    ) -> Result<RawDecision, TransportError> {
        Ok(match self.authorizer.decide(request) {
            AuthorizationOutcome::Permit => RawDecision::Permit,
            AuthorizationOutcome::Deny(reason) => RawDecision::Deny(reason),
            AuthorizationOutcome::Indeterminate(reason) => panic!(
                "simulated Cedar transport: Indeterminate({reason:?}) has no RawDecision \
                 representation; classify the case as blocked instead of remapping it"
            ),
        })
    }
}

#[cfg(all(feature = "local", feature = "hvp"))]
struct Unknown42Transport;

#[cfg(all(feature = "local", feature = "hvp"))]
#[async_trait]
impl AuthorizationTransport for Unknown42Transport {
    async fn decide(
        &self,
        _request: &AuthorizationRequest,
        _deadline: Duration,
    ) -> Result<RawDecision, TransportError> {
        Ok(RawDecision::Unknown(42))
    }
}

#[cfg(all(feature = "local", feature = "hvp"))]
struct DeadlineTransport;

#[cfg(all(feature = "local", feature = "hvp"))]
#[async_trait]
impl AuthorizationTransport for DeadlineTransport {
    async fn decide(
        &self,
        _request: &AuthorizationRequest,
        _deadline: Duration,
    ) -> Result<RawDecision, TransportError> {
        Err(TransportError::DeadlineExceeded)
    }
}

#[cfg(all(feature = "local", feature = "hvp"))]
fn fresh_guarantees(now: i64) -> GuaranteeContext {
    GuaranteeContext::new(FreshnessPolicy::authoritative(), now, now)
}

#[cfg(all(feature = "local", feature = "hvp"))]
fn stale_guarantees(now: i64) -> GuaranteeContext {
    // Facts issued one hour before the fixed clock (1700000000) under
    // a 30 s central-service bound: expired, so StaleFacts dominates
    // even a remote Permit. The context is fabricated in this harness
    // (no real IAM/policy source); CTR-11 stays omitido for that.
    GuaranteeContext::new(
        FreshnessPolicy::bounded(FreshnessProfile::CentralService, 30).expect("valid bound"),
        now - 3600,
        now,
    )
}

#[cfg(all(feature = "local", feature = "hvp"))]
fn is_representative_grpc(case: &Value) -> bool {
    case["representative"].as_bool() == Some(true)
        && case["profiles"]
            .as_array()
            .expect("case profiles")
            .iter()
            .any(|profile| profile.as_str() == Some("grpc"))
}

#[cfg(all(feature = "local", feature = "hvp"))]
#[tokio::test]
async fn grpc_representative_subset_executes_through_simulated_remote_port() {
    let doc = document();
    let now = doc["clock"]["fixedNowEpochSecs"]
        .as_i64()
        .expect("fixedNowEpochSecs");
    let mut executed = 0usize;
    let mut blocked = 0usize;
    for case in cases_of_kind(&doc, "decision") {
        if !is_representative_grpc(case) {
            continue;
        }
        let id = text(case, "id");
        let label = text(&case["expected"], "outcome");
        if id == BLOCKED_GRPC_CASE {
            assert_eq!(
                label, "indeterminate-evaluation-error",
                "{id}: the blocked grpc case must keep its EvaluationError expectation"
            );
            blocked += 1;
            continue;
        }
        let stale = case["mandatoryFailures"]
            .as_array()
            .expect("mandatoryFailures array")
            .iter()
            .any(|failure| failure.as_str() == Some("stale-facts"));
        let guarantees = if stale {
            stale_guarantees(now)
        } else {
            fresh_guarantees(now)
        };
        let port = RemoteAuthorizationPort::new(
            CedarBackedTransport {
                authorizer: Arc::new(case_authorizer(case)),
            },
            Duration::from_secs(1),
        )
        .with_guarantees(move |_request| guarantees.clone());
        let request = decision_request(case).await;
        let outcome = port.decide(&request).await;
        assert_eq!(
            outcome,
            expected_outcome(label),
            "{id}: grpc simulated outcome must match the collection expectation"
        );
        executed += 1;
    }
    assert_eq!(
        blocked, 1,
        "{BLOCKED_GRPC_CASE} must stay classified blocked: {BLOCKED_GRPC_CAUSE}"
    );
    assert!(
        executed >= 4,
        "grpc subset must execute allow, deny-no-matching, explicit-forbid and \
         stale-dominates; got {executed} executed"
    );
}

#[cfg(all(feature = "local", feature = "hvp"))]
#[tokio::test]
async fn grpc_transport_failures_block_without_permit() {
    let doc = document();
    let now = doc["clock"]["fixedNowEpochSecs"]
        .as_i64()
        .expect("fixedNowEpochSecs");
    // The three transport-declared failures are executed below, never
    // silently skipped: pin their ids so a collection edit is noticed.
    let declared: Vec<&str> = cases_of_kind(&doc, "transport-declared")
        .iter()
        .map(|case| text(case, "id"))
        .collect();
    for expected_id in [
        "transport/unknown-decision-value",
        "transport/caller-subject-mismatch",
        "transport/deadline-exceeded",
    ] {
        assert!(
            declared.contains(&expected_id),
            "missing transport case {expected_id}"
        );
    }
    let allow = cases_of_kind(&doc, "decision")
        .iter()
        .find(|case| text(case, "id") == "decision/allow-matching")
        .copied()
        .expect("allow-matching case");
    let request = decision_request(allow).await;

    let unknown = RemoteAuthorizationPort::new(Unknown42Transport, Duration::from_secs(1));
    assert_eq!(
        unknown.decide(&request).await,
        AuthorizationOutcome::indeterminate(IndeterminateReason::UnrecognizedDecision),
        "transport/unknown-decision-value: Unknown(42) must never permit"
    );

    let deadline = RemoteAuthorizationPort::new(DeadlineTransport, Duration::from_secs(1));
    assert_eq!(
        deadline.decide(&request).await,
        AuthorizationOutcome::indeterminate(IndeterminateReason::Other(
            "remote decision deadline exceeded".to_string()
        )),
        "transport/deadline-exceeded: typed deadline failure must block, distinct from Deny"
    );

    // Caller binding: only the admitted workload caller permits; a
    // foreign or absent caller blocks as MissingContext even though
    // the simulated service answered Permit.
    let caller_guarantees = fresh_guarantees(now).with_expected_callers(vec![
        CallerId::new("artifacts-api").expect("valid caller id"),
    ]);
    let caller_port = RemoteAuthorizationPort::new(
        CedarBackedTransport {
            authorizer: Arc::new(case_authorizer(allow)),
        },
        Duration::from_secs(1),
    )
    .with_guarantees(move |_request| caller_guarantees.clone());
    let admitted = decision_request_with_caller(allow, Some("artifacts-api")).await;
    assert_eq!(
        caller_port.decide(&admitted).await,
        AuthorizationOutcome::Permit,
        "admitted caller over a remote Permit must permit"
    );
    let foreign = decision_request_with_caller(allow, Some("someone-else")).await;
    assert_eq!(
        caller_port.decide(&foreign).await,
        AuthorizationOutcome::indeterminate(IndeterminateReason::MissingContext),
        "transport/caller-subject-mismatch: foreign caller must block"
    );
    assert_eq!(
        caller_port.decide(&request).await,
        AuthorizationOutcome::indeterminate(IndeterminateReason::MissingContext),
        "absent caller must block when the profile admits named callers"
    );
}
