//! Core authorization traits and the typed authorization contract.
//!
//! The contract types (model, decision, vocabulary, configuration and
//! ports) are always compiled and never depend on a transport, a web
//! framework or a database. Two additive capabilities sit on top:
//!
//! - `local` (default): in-process Cedar evaluation (`cedar`,
//!   `hrn_mapper`, schema-discovery `api`) with no network IO.
//! - `hvp`: the remote-service profile requires this capability;
//!   startup validation rejects a binary compiled without it. The
//!   gRPC client adapter lives with the service SDKs, behind the
//!   common [`AuthorizationPort`], so this crate never exposes
//!   transport error or message types.
//!
//! `async_trait` expands to a `#[must_use]` future and current clippy reports
//! `double_must_use` on the expansion, not on this crate's code.
#![allow(clippy::double_must_use)]

#[cfg(feature = "local")]
pub mod api;
pub mod boundary;
#[cfg(feature = "local")]
pub mod cedar;
pub mod config;
pub mod decision;
pub mod effective;
pub mod explain;
#[cfg(feature = "local")]
pub mod hrn_mapper;
pub mod model;
pub mod ports;
#[cfg(feature = "hvp")]
pub mod remote;
pub mod traits;
pub mod vocabulary;

pub use hodei_derive::{HodeiAction, HodeiEntity};
pub use hodei_hrn;
pub use inventory;

#[cfg(feature = "local")]
pub use api::{
    ActionSchemaFragment, EntitySchemaFragment, RuntimeHodeiActionMapper, RuntimeHodeiEntityMapper,
};
pub use boundary::{AuthorityBoundary, BoundaryError, BoundedAuthorizer};
#[cfg(feature = "local")]
pub use cedar::{
    CedarAuthorizer, CedarEntityMapper, CedarMappingError, CedarSetupError, EngineDiagnostic,
};
pub use config::{
    CONFIG_PRECEDENCE, CONFIG_SCHEMA_VERSION, CapabilityError, ConfigError, ConfigSource,
    DataAuthorityPlacement, DeploymentManager, ExecutionProfile, RequiredCapability,
    SecurityConfig, StartupValidationError, compiled_capabilities, required_capability,
};
pub use decision::{
    AuthorizationOutcome, DenyReason, IndeterminateReason, MandatoryGuarantee,
    apply_mandatory_guarantees,
};
pub use effective::{
    EffectiveRevision, EffectiveRevisionError, GuaranteeContext, GuaranteedAuthorizer, Permit,
    PermitError, mandatory_failures, mandatory_failures_labeled,
};
pub use explain::{
    AppliedEffectiveRevision, AppliedVersions, DecisionExplanation, DecisionId, EngineExplanation,
    Explainer, GuaranteeReport, GuaranteeStatus, PREVIEW_SCOPE_LABEL, PreviewReport,
    PreviewScenario, ScenarioDiff, preview_scenarios, sanitize_diagnostic,
};
#[cfg(feature = "local")]
pub use hrn_mapper::HrnCedarMapper;
pub use model::{
    AccountId, ActionId, AttributeValue, Attributes, AuthorizationRequest, Credentials, GroupId,
    ModelError, PrincipalClaims, PrincipalId, ResourceRef, UnverifiedPrincipalInput,
    VerifiedContext, VerifiedPrincipal,
};
#[cfg(not(feature = "local"))]
pub use ports::verify_principal;
pub use ports::{AuthenticationError, AuthorizationPort, Authorizer, PrincipalAuthenticator};
#[cfg(feature = "local")]
pub use ports::{LocalAuthorizationPort, verify_principal};
#[cfg(feature = "hvp")]
pub use remote::{AuthorizationTransport, RawDecision, RemoteAuthorizationPort, TransportError};
pub use traits::{CacheError, CacheInvalidation, PolicyStore, PolicyStoreError};
pub use vocabulary::{
    AuthorityId, CallerId, ContextDatum, DataAuthority, ExternalIdentity, FreshnessPolicy,
    FreshnessProfile, LoginSession, LoginSessionId, PolicyBinding, PolicyBindingState, PolicyId,
    PolicyRevision, ResourceGeneration, RevocationState, RoleId, RoleSession, RoleSessionId,
    authority_for,
};

#[cfg(feature = "local")]
inventory::collect!(api::EntitySchemaFragment);
#[cfg(feature = "local")]
inventory::collect!(api::ActionSchemaFragment);
