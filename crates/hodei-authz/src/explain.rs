//! Decision explanation and scenario preview (PROP-I-12, HSP-577).
//!
//! An explanation is only trustworthy when it describes the decision the
//! gate actually took. Every type here is therefore derived from the
//! *same* evaluation the gate runs: [`Explainer`] calls the injected
//! [`Authorizer::decide`](crate::ports::Authorizer::decide) once and
//! applies the mandatory guarantees through the same
//! [`mandatory_failures`](crate::effective::mandatory_failures) /
//! [`apply_mandatory_guarantees`](crate::decision::apply_mandatory_guarantees)
//! path as `GuaranteedAuthorizer`. There is no second engine, no second
//! fact set and no invented revision: the outcome inside a
//! [`DecisionExplanation`] is, by construction, the gate outcome for the
//! same request, guarantee context and authorizer instance.
//!
//! The explanation is a diagnostic, not a credential. It carries policy
//! identifiers, guarantee verdicts and applied revisions, and its free
//! text is sanitized ([`sanitize_diagnostic`]) so a bearer token or JWT
//! that reaches an engine error message cannot travel into logs or audit
//! queries through this surface (CTR-19).
//!
//! A preview checks supplied scenarios against the supplied evaluator
//! and reports which outcomes change. It states its scope on the type
//! itself ([`PREVIEW_SCOPE_LABEL`]): checked scenarios are evidence
//! about those scenarios only, never a formal equivalence claim about
//! production.

use crate::config::CONFIG_SCHEMA_VERSION;
use crate::decision::{
    AuthorizationOutcome, IndeterminateReason, MandatoryGuarantee, apply_mandatory_guarantees,
};
use crate::effective::{EffectiveRevision, GuaranteeContext, mandatory_failures_labeled};
use crate::model::{AuthorizationRequest, ModelError};
use crate::ports::Authorizer;

/// Identifier of one authorization decision.
///
/// A decision and the business result that follows it are distinct facts
/// (PROP-I-12): the decision mints or is assigned a `DecisionId`, the
/// product later confirms its own result under a different event
/// identifier that *references* this one. Neither id is derived from the
/// other and neither may be substituted for the other. The pure core
/// never mints ids (no clock, no randomness); composition code supplies
/// them, which is also what makes explanations reproducible in tests.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DecisionId(String);

impl DecisionId {
    pub fn new(value: impl Into<String>) -> Result<Self, ModelError> {
        let value = value.into();
        if value.is_empty()
            || value.len() > 256
            || !value.is_ascii()
            || value.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(ModelError::InvalidIdentifier("decision"));
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for DecisionId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Bound of a sanitized diagnostic string, in characters.
const MAX_DIAGNOSTIC_CHARS: usize = 256;

/// Sanitize free text that is about to leave the evaluator (engine error
/// messages reach logs, explanations and audit queries).
///
/// Removes control characters (log injection), truncates to
/// [`MAX_DIAGNOSTIC_CHARS`] characters and redacts credential-shaped
/// material an engine error might echo: `Bearer <token>` sequences and
/// JWT-shaped `segment.segment.segment` tokens become `<redacted>`.
///
/// This is a second line of defence, not the secret policy: secrets stay
/// out of these surfaces because the types carry no credential fields in
/// the first place (CTR-19). Sanitization bounds what a buggy adapter
/// message can leak; it does not make leaking acceptable.
#[must_use]
pub fn sanitize_diagnostic(input: &str) -> String {
    let cleaned: String = input.chars().filter(|c| !c.is_control()).collect();
    let redacted = redact_bearer_tokens(&cleaned);
    let redacted = redact_jwt_shapes(&redacted);
    redacted.chars().take(MAX_DIAGNOSTIC_CHARS).collect()
}

fn redact_bearer_tokens(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    loop {
        let lower = rest.to_ascii_lowercase();
        match lower.find("bearer ") {
            Some(index) => {
                let after = &rest[index + "bearer ".len()..];
                let token_len = after
                    .char_indices()
                    .find(|(_, c)| c.is_whitespace())
                    .map(|(i, _)| i)
                    .unwrap_or(after.len());
                out.push_str(&rest[..index + "bearer ".len()]);
                out.push_str("<redacted>");
                rest = &after[token_len..];
            }
            None => {
                out.push_str(rest);
                return out;
            }
        }
    }
}

fn is_base64url_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '-' || c == '_'
}

fn redact_jwt_shapes(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut segment = String::new();
    let mut dots = 0usize;
    let flush_segment = |segment: &mut String, dots: &mut usize, out: &mut String| {
        if *dots >= 2 && segment.len() >= 24 {
            out.push_str("<redacted>");
        } else {
            out.push_str(segment);
        }
        segment.clear();
        *dots = 0;
    };
    for c in input.chars() {
        if is_base64url_char(c) {
            segment.push(c);
        } else if c == '.' && !segment.is_empty() {
            segment.push(c);
            dots += 1;
        } else {
            flush_segment(&mut segment, &mut dots, &mut out);
            out.push(c);
        }
    }
    flush_segment(&mut segment, &mut dots, &mut out);
    out
}

/// How the effective revision recorded on an explanation relates to
/// the decision it explains.
///
/// Only [`Measured`](Self::Measured) is evidence: the revision was
/// derived from the guarantee context that drove the decision's own
/// mandatory-guarantee evaluation (the bound
/// [`EffectiveRevision`](crate::effective::EffectiveRevision) the gate
/// checked the policy-revision guarantee against), never from a caller
/// assertion beside the call. A revision a caller merely declares is
/// kept visible as [`DeclaredUnverified`](Self::DeclaredUnverified) so
/// it can be investigated without being mistaken for a measurement,
/// and a path that binds no revision says [`Absent`](Self::Absent).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppliedEffectiveRevision {
    /// Derived from the decision path itself.
    Measured(EffectiveRevision),
    /// Asserted by the caller; never verified against the decision.
    DeclaredUnverified(EffectiveRevision),
    /// The decision path bound no effective revision.
    Absent,
}

impl AppliedEffectiveRevision {
    /// The recorded revision, measured or merely declared.
    #[must_use]
    pub fn revision(&self) -> Option<EffectiveRevision> {
        match self {
            Self::Measured(revision) | Self::DeclaredUnverified(revision) => Some(*revision),
            Self::Absent => None,
        }
    }

    /// Whether this revision was measured on the decision path.
    #[must_use]
    pub fn is_measured(&self) -> bool {
        matches!(self, Self::Measured(_))
    }

    /// Whether no revision was recorded at all.
    #[must_use]
    pub fn is_absent(&self) -> bool {
        matches!(self, Self::Absent)
    }

    fn summary_label(&self) -> String {
        match self {
            Self::Measured(revision) => revision.effective().get().to_string(),
            Self::DeclaredUnverified(revision) => {
                format!("declared-unverified {}", revision.effective().get())
            }
            Self::Absent => "none".to_string(),
        }
    }
}

/// Versions and configuration actually applied to one explanation.
///
/// An explanation that cannot say which configuration schema and which
/// effective policy revision it ran under is not evidence: both are
/// recorded here, redacted by construction (schema numbers and revisions
/// are not secrets). The revision keeps its provenance
/// ([`AppliedEffectiveRevision`]) so a caller-declared value can never
/// dress up as the revision the decision was measured at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppliedVersions {
    config_schema_version: u32,
    effective_revision: AppliedEffectiveRevision,
}

impl AppliedVersions {
    #[must_use]
    pub fn new(effective_revision: AppliedEffectiveRevision) -> Self {
        Self {
            config_schema_version: CONFIG_SCHEMA_VERSION,
            effective_revision,
        }
    }

    #[must_use]
    pub fn config_schema_version(&self) -> u32 {
        self.config_schema_version
    }

    /// The effective revision measured on the decision path, when the
    /// path bound one. Declared-unverified assertions are deliberately
    /// not reported here; see [`applied_effective_revision`](Self::applied_effective_revision).
    #[must_use]
    pub fn effective_revision(&self) -> Option<EffectiveRevision> {
        match self.effective_revision {
            AppliedEffectiveRevision::Measured(revision) => Some(revision),
            AppliedEffectiveRevision::DeclaredUnverified(_) | AppliedEffectiveRevision::Absent => {
                None
            }
        }
    }

    /// The recorded effective revision with its provenance.
    #[must_use]
    pub fn applied_effective_revision(&self) -> AppliedEffectiveRevision {
        self.effective_revision
    }
}

/// Whether one mandatory guarantee held for an explained decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuaranteeStatus {
    Satisfied,
    Failed,
}

/// Per-guarantee verdict for one explained decision. `reason` is the
/// dominant indeterminate cause for this guarantee, present only on
/// failure. The workload-caller admission check is reported under
/// [`MandatoryGuarantee::VerifiedIdentity`]: in this contract the caller
/// failing admission is an identity-context failure (`MissingContext`),
/// and grouping it there keeps one row per guarantee.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuaranteeReport {
    guarantee: MandatoryGuarantee,
    status: GuaranteeStatus,
    reason: Option<IndeterminateReason>,
}

impl GuaranteeReport {
    #[must_use]
    pub fn guarantee(&self) -> MandatoryGuarantee {
        self.guarantee
    }

    #[must_use]
    pub fn status(&self) -> GuaranteeStatus {
        self.status
    }

    #[must_use]
    pub fn reason(&self) -> Option<&IndeterminateReason> {
        self.reason.as_ref()
    }

    #[must_use]
    pub fn satisfied(&self) -> bool {
        self.status == GuaranteeStatus::Satisfied
    }
}

/// What the engine itself contributed to one decision, as far as it can
/// be stated without leaking request data: the deciding policy
/// identifiers (for a Cedar-backed evaluation), how many engine errors
/// occurred and a sanitized diagnostic when there is one.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EngineExplanation {
    deciding_policies: Vec<String>,
    error_count: usize,
    diagnostic: Option<String>,
}

impl EngineExplanation {
    #[must_use]
    pub fn deciding_policies(&self) -> &[String] {
        &self.deciding_policies
    }

    #[must_use]
    pub fn error_count(&self) -> usize {
        self.error_count
    }

    #[must_use]
    pub fn diagnostic(&self) -> Option<&str> {
        self.diagnostic.as_deref()
    }
}

impl EngineExplanation {
    /// Build the public explanation detail from raw engine output:
    /// policy identifiers pass through diagnostic sanitization and
    /// error text is joined, redacted and bounded before it can reach
    /// a log, an API response or an audit query (CTR-19).
    #[cfg(feature = "local")]
    pub(crate) fn from_diagnostic(diagnostic: &crate::cedar::EngineDiagnostic) -> Self {
        Self {
            deciding_policies: diagnostic
                .deciding_policies
                .iter()
                .map(|id| sanitize_diagnostic(id))
                .collect(),
            error_count: diagnostic.errors.len(),
            diagnostic: if diagnostic.errors.is_empty() {
                None
            } else {
                Some(sanitize_diagnostic(&diagnostic.errors.join("; ")))
            },
        }
    }
}

/// The explanation of one gate decision: the outcome the gate returned,
/// why the engine answered as it did, which mandatory guarantees held,
/// and the versions that were applied.
///
/// `outcome` is computed by running the gate path (engine decide plus
/// mandatory guarantees), never by re-evaluating with a separate engine
/// or separate facts, so an explanation and the gate cannot disagree
/// about the same inputs (CTR-09). A business confirmation later
/// references [`decision_id`](Self::decision_id); it is a different fact
/// with a different identifier (CTR-18).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecisionExplanation {
    decision_id: DecisionId,
    outcome: AuthorizationOutcome,
    engine: EngineExplanation,
    guarantees: Vec<GuaranteeReport>,
    failures: Vec<IndeterminateReason>,
    applied: AppliedVersions,
}

impl DecisionExplanation {
    #[must_use]
    pub fn decision_id(&self) -> &DecisionId {
        &self.decision_id
    }

    #[must_use]
    pub fn outcome(&self) -> &AuthorizationOutcome {
        &self.outcome
    }

    #[must_use]
    pub fn allows_access(&self) -> bool {
        self.outcome.allows_access()
    }

    #[must_use]
    pub fn engine(&self) -> &EngineExplanation {
        &self.engine
    }

    #[must_use]
    pub fn guarantees(&self) -> &[GuaranteeReport] {
        &self.guarantees
    }

    /// Every mandatory-guarantee failure, in contract order. The first
    /// entry is the dominant cause: it is the outcome's reason whenever
    /// the outcome is `Indeterminate` because of guarantees.
    #[must_use]
    pub fn failures(&self) -> &[IndeterminateReason] {
        &self.failures
    }

    #[must_use]
    pub fn dominant_failure(&self) -> Option<&IndeterminateReason> {
        self.failures.first()
    }

    /// Whether evaluation degraded: the decision could not be completed
    /// as Permit/Deny (indeterminate). Operators alert on this, never on
    /// a bare deny.
    #[must_use]
    pub fn degraded(&self) -> bool {
        matches!(self.outcome, AuthorizationOutcome::Indeterminate(_))
    }

    #[must_use]
    pub fn applied(&self) -> AppliedVersions {
        self.applied
    }

    /// One secret-free line for logs and support tooling. Contains the
    /// decision id, the outcome, the applied effective revision and the
    /// guarantee tally — never attribute values, credentials or bodies.
    #[must_use]
    pub fn summary(&self) -> String {
        let satisfied = self.guarantees.iter().filter(|g| g.satisfied()).count();
        let revision = self.applied.effective_revision.summary_label();
        format!(
            "decision {}: {:?} (config v{}, effective revision {}, guarantees {}/{} satisfied)",
            self.decision_id,
            self.outcome,
            self.applied.config_schema_version,
            revision,
            satisfied,
            self.guarantees.len()
        )
    }
}

const ALL_GUARANTEES: [MandatoryGuarantee; 6] = [
    MandatoryGuarantee::VerifiedIdentity,
    MandatoryGuarantee::AccountScope,
    MandatoryGuarantee::ResourceGeneration,
    MandatoryGuarantee::PolicyRevision,
    MandatoryGuarantee::Freshness,
    MandatoryGuarantee::NotRevoked,
];

/// Assemble an explanation from an engine outcome and its detail. This
/// is the single construction path: both the generic [`Explainer`] and
/// the Cedar-backed explanation funnel here, so guarantee labour and
/// the decision table cannot drift between them.
///
/// The applied effective revision is derived here from `guarantees` —
/// the very context the mandatory-guarantee evaluation below runs
/// against — never taken on the caller's word: a bound revision is
/// recorded as measured, a merely declared one stays labelled
/// declared-unverified, and no binding at all says absent.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_explanation(
    decision_id: DecisionId,
    engine_outcome: AuthorizationOutcome,
    engine: EngineExplanation,
    request: &AuthorizationRequest,
    guarantees: &GuaranteeContext,
    declared_revision: Option<EffectiveRevision>,
) -> DecisionExplanation {
    let labeled = mandatory_failures_labeled(request, guarantees);
    let failures: Vec<IndeterminateReason> =
        labeled.iter().map(|(_, reason)| reason.clone()).collect();
    let outcome = apply_mandatory_guarantees(engine_outcome, &failures);
    let reports = ALL_GUARANTEES
        .iter()
        .map(|guarantee| {
            let reason = labeled
                .iter()
                .find(|(label, _)| label == guarantee)
                .map(|(_, reason)| reason.clone());
            GuaranteeReport {
                guarantee: *guarantee,
                status: if reason.is_some() {
                    GuaranteeStatus::Failed
                } else {
                    GuaranteeStatus::Satisfied
                },
                reason,
            }
        })
        .collect();
    // Measured only from the context that drove this decision: the
    // bound revision the policy-revision guarantee was checked
    // against. A caller declaration never upgrades to measured.
    let measured = guarantees
        .effective_revision()
        .filter(|_| guarantees.binding().is_some());
    let applied_revision = match (measured, declared_revision) {
        (Some(revision), _) => AppliedEffectiveRevision::Measured(revision),
        (None, Some(declared)) => AppliedEffectiveRevision::DeclaredUnverified(declared),
        (None, None) => AppliedEffectiveRevision::Absent,
    };
    DecisionExplanation {
        decision_id,
        outcome,
        engine,
        guarantees: reports,
        failures,
        applied: AppliedVersions::new(applied_revision),
    }
}

/// Explains decisions of one injected [`Authorizer`] — the same instance
/// the gate uses. Because the explanation runs that author's `decide`
/// and then the shared mandatory-guarantee table, the explained outcome
/// equals the gate outcome for identical inputs by construction, in
/// every profile that shares this core (embedded today; the remote seam
/// carries the same outcome types).
pub struct Explainer<'a> {
    authorizer: &'a dyn Authorizer,
}

impl<'a> Explainer<'a> {
    #[must_use]
    pub fn new(authorizer: &'a dyn Authorizer) -> Self {
        Self { authorizer }
    }

    /// Explain one request under one guarantee context. `decision_id`
    /// is supplied by composition code (the core mints nothing). The
    /// recorded effective revision is derived from `guarantees` (the
    /// bound revision the decision was checked against); `declared_revision`,
    /// when given, is only a caller assertion and is recorded as
    /// declared-unverified unless the context already measured one.
    #[must_use]
    pub fn explain(
        &self,
        decision_id: DecisionId,
        request: &AuthorizationRequest,
        guarantees: &GuaranteeContext,
        declared_revision: Option<EffectiveRevision>,
    ) -> DecisionExplanation {
        let outcome = self.authorizer.decide(request);
        build_explanation(
            decision_id,
            outcome,
            EngineExplanation::default(),
            request,
            guarantees,
            declared_revision,
        )
    }
}

/// Scope label every preview carries, verbatim. A preview says which
/// scenarios were checked against which evaluator; it never upgrades
/// that into a proof that production behaves identically (AC#5).
pub const PREVIEW_SCOPE_LABEL: &str = "tested-scenarios preview only: outcomes below were \
checked for the supplied scenarios against the supplied evaluator; this is not a formal \
equivalence proof with production and promises no production behaviour";

/// One hypothetical request in a preview, under a caller-chosen name.
/// The name is sanitized like audit text (controls removed, bounded):
/// it travels into reports and logs.
#[derive(Debug, Clone)]
pub struct PreviewScenario {
    name: String,
    request: AuthorizationRequest,
}

impl PreviewScenario {
    #[must_use]
    pub fn new(name: impl Into<String>, request: AuthorizationRequest) -> Self {
        let name: String = name
            .into()
            .chars()
            .filter(|c| !c.is_control())
            .take(128)
            .collect();
        Self { name, request }
    }

    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    #[must_use]
    pub fn request(&self) -> &AuthorizationRequest {
        &self.request
    }
}

/// The checked outcome of one preview scenario and whether it differs
/// from the base request evaluated by the same authorizer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScenarioDiff {
    name: String,
    outcome: AuthorizationOutcome,
    changed: bool,
}

impl ScenarioDiff {
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    #[must_use]
    pub fn outcome(&self) -> &AuthorizationOutcome {
        &self.outcome
    }

    #[must_use]
    pub fn changed(&self) -> bool {
        self.changed
    }
}

/// Result of a scenario preview. The scope label is part of the value,
/// so no rendering of this report can drop the caveat, and
/// [`formal_equivalence_claimed`](Self::formal_equivalence_claimed) is
/// structurally `false`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreviewReport {
    scope_label: &'static str,
    base_outcome: AuthorizationOutcome,
    scenarios: Vec<ScenarioDiff>,
}

impl PreviewReport {
    #[must_use]
    pub fn scope_label(&self) -> &'static str {
        self.scope_label
    }

    /// Always `false`: a preview never claims formal equivalence with
    /// production. The method exists so consumers (and tests) can pin
    /// that refusal instead of inferring it from prose.
    #[must_use]
    pub fn formal_equivalence_claimed(&self) -> bool {
        false
    }

    #[must_use]
    pub fn base_outcome(&self) -> &AuthorizationOutcome {
        &self.base_outcome
    }

    #[must_use]
    pub fn scenarios(&self) -> &[ScenarioDiff] {
        &self.scenarios
    }

    /// Scenarios whose outcome differs from the base outcome.
    #[must_use]
    pub fn changed_scenarios(&self) -> impl Iterator<Item = &ScenarioDiff> {
        self.scenarios.iter().filter(|s| s.changed)
    }
}

/// Evaluate `base` and each scenario with the same authorizer and
/// report, per scenario, whether the outcome changed. This checks the
/// supplied scenarios only; see [`PREVIEW_SCOPE_LABEL`].
#[must_use]
pub fn preview_scenarios<A: Authorizer>(
    authorizer: &A,
    base: &AuthorizationRequest,
    scenarios: Vec<PreviewScenario>,
) -> PreviewReport {
    let base_outcome = authorizer.decide(base);
    let scenarios = scenarios
        .into_iter()
        .map(|scenario| {
            let outcome = authorizer.decide(scenario.request());
            ScenarioDiff {
                changed: outcome != base_outcome,
                name: scenario.name.clone(),
                outcome,
            }
        })
        .collect();
    PreviewReport {
        scope_label: PREVIEW_SCOPE_LABEL,
        base_outcome,
        scenarios,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CANARY: &str = "CANARY-SECRET-7f3a";

    #[test]
    fn sanitize_redacts_bearer_and_jwt_canaries() {
        // A JWT-shaped canary: three base64url segments (header,
        // payload, signature) with plausible content, so the redactor
        // must recognize the shape itself; feeding an already-redacted
        // marker would pass vacuously.
        let jwt = concat!(
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.",
            "eyJzdWIiOiJjYW5hcnkta2V5Iiwicm9sZSI6InJlYWRlciJ9.",
            "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV"
        );
        assert_eq!(jwt.matches('.').count(), 2, "canary keeps JWT shape: {jwt}");
        let input = format!("evaluation failed for Bearer {CANARY} and {jwt}");
        let output = sanitize_diagnostic(&input);
        assert!(!output.contains(CANARY), "bearer canary leaked: {output}");
        assert!(!output.contains(jwt), "jwt canary leaked: {output}");
        assert!(
            !output.contains("SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV"),
            "jwt signature leaked: {output}"
        );
        assert!(
            !output.contains("eyJzdWIiOiJjYW5hcnkta2V5"),
            "jwt payload leaked: {output}"
        );
        assert!(output.contains("<redacted>"));
    }

    #[test]
    fn sanitize_strips_controls_and_bounds_length() {
        let input = format!("a\nb\rc\t{}", "x".repeat(600));
        let output = sanitize_diagnostic(&input);
        assert!(!output.chars().any(|c| c.is_control()));
        assert!(output.chars().count() <= MAX_DIAGNOSTIC_CHARS);
    }

    #[test]
    fn decision_id_rejects_whitespace_and_empty() {
        assert!(DecisionId::new("").is_err());
        assert!(DecisionId::new("has space").is_err());
        assert!(DecisionId::new("dec-1").is_ok());
    }
}
