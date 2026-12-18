//! Core authorization traits and the typed authorization contract.
//!
//! `async_trait` expands to a `#[must_use]` future and current clippy reports
//! `double_must_use` on the expansion, not on this crate's code.
#![allow(clippy::double_must_use)]

pub mod api;
pub mod cedar;
pub mod config;
pub mod decision;
pub mod hrn_mapper;
pub mod model;
pub mod ports;
pub mod traits;
pub mod vocabulary;

pub use hodei_derive::{HodeiAction, HodeiEntity};
pub use hodei_hrn;
pub use inventory;

pub use api::{
    ActionSchemaFragment, EntitySchemaFragment, RuntimeHodeiActionMapper, RuntimeHodeiEntityMapper,
};
pub use cedar::{CedarAuthorizer, CedarEntityMapper, CedarMappingError, CedarSetupError};
pub use config::{
    CONFIG_PRECEDENCE, CONFIG_SCHEMA_VERSION, ConfigError, ConfigSource, DataAuthorityPlacement,
    DeploymentManager, ExecutionProfile, SecurityConfig,
};
pub use decision::{
    AuthorizationOutcome, DenyReason, IndeterminateReason, MandatoryGuarantee,
    apply_mandatory_guarantees,
};
pub use hrn_mapper::HrnCedarMapper;
pub use model::{
    AccountId, ActionId, AttributeValue, Attributes, AuthorizationRequest, Credentials, GroupId,
    ModelError, PrincipalClaims, PrincipalId, ResourceRef, UnverifiedPrincipalInput,
    VerifiedContext, VerifiedPrincipal,
};
pub use ports::{AuthenticationError, Authorizer, PrincipalAuthenticator, verify_principal};
pub use traits::{CacheError, CacheInvalidation, PolicyStore, PolicyStoreError};
pub use vocabulary::{
    AuthorityId, CallerId, ContextDatum, DataAuthority, ExternalIdentity, FreshnessPolicy,
    FreshnessProfile, LoginSession, LoginSessionId, PolicyBinding, PolicyBindingState, PolicyId,
    PolicyRevision, ResourceGeneration, RevocationState, RoleId, RoleSession, RoleSessionId,
    authority_for,
};

inventory::collect!(api::EntitySchemaFragment);
inventory::collect!(api::ActionSchemaFragment);
