//! Versioned security configuration contract.
//!
//! Three axes are deliberately separate types, because they vary
//! independently and confusing them changes permissions silently:
//!
//! - **Execution**: where authorization runs (embedded library, remote
//!   service, or local evaluation over a central projection).
//! - **Data authority**: who owns and writes the state (the deployment's
//!   local store, or a central service).
//! - **Deployment management**: who reconciles the running resources
//!   (directly, through Helm/GitOps, or through an operator).
//!
//! Choosing an operator or Helm never changes who owns the data or how a
//! decision is made; choosing remote execution never moves ownership by
//! itself. Contradictory combinations are rejected before deployment and
//! again at startup ([`SecurityConfig::validate`]).
//!
//! Precedence is explicit and total, from lowest to highest:
//! defaults < file < environment < explicit override. A later source wins
//! field by field; it never silently disables a verification. Evolution is
//! explicit through [`CONFIG_SCHEMA_VERSION`]: an unknown (future) version
//! is rejected instead of being interpreted loosely, and a new version
//! ships with a declared migration rather than a flag flip.

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::vocabulary::FreshnessPolicy;

/// Current version of the configuration schema. Bump only with a declared
/// migration from the previous version; readers reject anything else.
pub const CONFIG_SCHEMA_VERSION: u32 = 1;

/// Where authorization executes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum ExecutionProfile {
    /// Libraries inside the consumer binary; direct calls, local store.
    Embedded,
    /// Cases hosted by a remote authorization service; the consumer uses
    /// its client. Decisions require the service to be available.
    RemoteService,
    /// Local core evaluating snapshots produced by a central authority.
    /// The consumer keeps a read projection with an explicit bound.
    LocalWithCentralProjection,
}

/// Who owns and writes authorization state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum DataAuthorityPlacement {
    /// The deployment's own store, per module (standalone).
    LocalStore,
    /// The central service's stores, reached through its API/SDK.
    CentralService,
}

/// Who manages the deployed resources. Orthogonal to execution and to
/// data ownership: any manager can run any profile it can operate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum DeploymentManager {
    /// Direct process/binary management (systemd, containers run by hand).
    Direct,
    /// Helm/GitOps declares installation and configuration.
    HelmOrGitOps,
    /// An operator reconciles the resources it owns.
    Operator,
}

/// Configuration sources in ascending precedence order. Later sources win;
/// the order is part of the contract so builders, values files and future
/// CRDs resolve the same effective configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[non_exhaustive]
pub enum ConfigSource {
    Defaults,
    File,
    Environment,
    ExplicitOverride,
}

/// Sources from lowest to highest precedence.
pub const CONFIG_PRECEDENCE: [ConfigSource; 4] = [
    ConfigSource::Defaults,
    ConfigSource::File,
    ConfigSource::Environment,
    ConfigSource::ExplicitOverride,
];

/// Why a configuration was rejected.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum ConfigError {
    #[error("unsupported configuration schema version {found} (expected {expected})")]
    UnsupportedVersion {
        /// Version found in the configuration.
        found: u32,
        /// Version this build implements.
        expected: u32,
    },
    #[error("contradictory security configuration: {reason}")]
    ContradictoryCombination {
        /// Which axes contradict each other, and why.
        reason: &'static str,
    },
}

/// The shared security configuration: the same invariants must hold in the
/// builder, the runtime, Helm values and any future CRD, because they all
/// represent this one contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityConfig {
    schema_version: u32,
    execution: ExecutionProfile,
    data_authority: DataAuthorityPlacement,
    deployment: DeploymentManager,
    freshness: FreshnessPolicy,
}

impl SecurityConfig {
    /// Build a configuration at the current schema version.
    pub fn new(
        execution: ExecutionProfile,
        data_authority: DataAuthorityPlacement,
        deployment: DeploymentManager,
        freshness: FreshnessPolicy,
    ) -> Result<Self, ConfigError> {
        let config = Self {
            schema_version: CONFIG_SCHEMA_VERSION,
            execution,
            data_authority,
            deployment,
            freshness,
        };
        config.validate()?;
        Ok(config)
    }

    /// Build from an already-deserialized shape, validating the schema
    /// version first: a future version is rejected whole, never partially
    /// interpreted.
    pub fn from_parts(
        schema_version: u32,
        execution: ExecutionProfile,
        data_authority: DataAuthorityPlacement,
        deployment: DeploymentManager,
        freshness: FreshnessPolicy,
    ) -> Result<Self, ConfigError> {
        if schema_version != CONFIG_SCHEMA_VERSION {
            return Err(ConfigError::UnsupportedVersion {
                found: schema_version,
                expected: CONFIG_SCHEMA_VERSION,
            });
        }
        let config = Self {
            schema_version,
            execution,
            data_authority,
            deployment,
            freshness,
        };
        config.validate()?;
        Ok(config)
    }

    /// Reject contradictory or unbounded combinations. Called at startup
    /// and suitable before deployment; it is a pure check over the three
    /// axes plus the freshness bound.
    pub fn validate(&self) -> Result<(), ConfigError> {
        use DataAuthorityPlacement as Authority;
        use ExecutionProfile as Execution;

        if self.schema_version != CONFIG_SCHEMA_VERSION {
            return Err(ConfigError::UnsupportedVersion {
                found: self.schema_version,
                expected: CONFIG_SCHEMA_VERSION,
            });
        }

        let contradictory =
            |reason: &'static str| Err(ConfigError::ContradictoryCombination { reason });

        match (self.execution, self.data_authority) {
            (Execution::Embedded, Authority::LocalStore) => {}
            (Execution::RemoteService, Authority::CentralService) => {}
            (Execution::LocalWithCentralProjection, Authority::CentralService) => {
                if self.freshness.max_age_secs() <= 0 {
                    return contradictory(
                        "local projection over a central authority requires a declared \
                         positive freshness bound; an unbounded projection would hide \
                         revocations it cannot know about",
                    );
                }
            }
            (Execution::Embedded, Authority::CentralService) => {
                return contradictory(
                    "embedded execution with a central data authority is the projection \
                     profile, not embedded: declare LocalWithCentralProjection and its \
                     freshness bound",
                );
            }
            (Execution::RemoteService, Authority::LocalStore) => {
                return contradictory(
                    "remote execution decides in the service and therefore needs the \
                     service to own the state as CentralService",
                );
            }
            (Execution::LocalWithCentralProjection, Authority::LocalStore) => {
                return contradictory(
                    "a local projection needs a central writer; LocalStore has no \
                     authority to project from",
                );
            }
        }

        // The deployment manager axis never rescues a contradiction above
        // and is never constrained by it: Direct, Helm/GitOps and Operator
        // can each run any valid profile.
        let _ = self.deployment;
        Ok(())
    }

    pub fn schema_version(&self) -> u32 {
        self.schema_version
    }

    pub fn execution(&self) -> ExecutionProfile {
        self.execution
    }

    pub fn data_authority(&self) -> DataAuthorityPlacement {
        self.data_authority
    }

    pub fn deployment(&self) -> DeploymentManager {
        self.deployment
    }
}
