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

use serde::{Deserialize, Deserializer, Serialize, de};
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

/// A runtime capability a configuration profile needs from the binary
/// that hosts it. The mapping is fixed by the contract, not chosen by
/// the consumer: embedded and projection profiles evaluate locally,
/// the remote profile decides in the service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RequiredCapability {
    /// In-process policy evaluation (the `local` feature).
    LocalEvaluator,
    /// A remote decision client port (the `hvp` feature).
    RemoteClient,
}

/// Why a binary was started with a configuration its compiled
/// capabilities cannot serve.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum CapabilityError {
    #[error(
        "this binary was compiled without the local evaluator; \
         compile with feature `local` or change the execution profile"
    )]
    MissingLocalEvaluator,
    #[error(
        "this binary was compiled without the remote decision client; \
         compile with feature `hvp` or change the execution profile"
    )]
    MissingRemoteClient,
}

/// Why startup validation failed: the configuration itself, or the
/// mismatch between the configuration and this binary's capabilities.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum StartupValidationError {
    #[error(transparent)]
    InvalidConfiguration(#[from] ConfigError),
    #[error(transparent)]
    MissingCapability(#[from] CapabilityError),
}

/// The capability an execution profile requires from its host binary.
#[must_use]
pub fn required_capability(execution: ExecutionProfile) -> RequiredCapability {
    match execution {
        ExecutionProfile::Embedded | ExecutionProfile::LocalWithCentralProjection => {
            RequiredCapability::LocalEvaluator
        }
        ExecutionProfile::RemoteService => RequiredCapability::RemoteClient,
    }
}

/// Capabilities compiled into this binary. A deployment whose
/// configuration requires a capability absent here must fail at
/// startup instead of degrading silently.
#[must_use]
pub fn compiled_capabilities() -> Vec<RequiredCapability> {
    let mut capabilities = Vec::new();
    if cfg!(feature = "local") {
        capabilities.push(RequiredCapability::LocalEvaluator);
    }
    if cfg!(feature = "hvp") {
        capabilities.push(RequiredCapability::RemoteClient);
    }
    capabilities
}

/// The shared security configuration: the same invariants must hold in the
/// builder, the runtime, Helm values and any future CRD, because they all
/// represent this one contract.
///
/// Deserialization validates exactly like the constructors: an unknown
/// schema version, a freshness policy its profile forbids, or a
/// contradictory axis combination is rejected instead of producing a
/// configuration that startup would later have to distrust.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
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

    /// Reject a configuration whose execution profile needs a capability
    /// this binary was not compiled with. Features select what a binary
    /// can do; the configuration selects what it must do; a mismatch is a
    /// startup failure, never a silent fallback to another engine.
    pub fn validate_binary_capabilities(&self) -> Result<(), CapabilityError> {
        match required_capability(self.execution) {
            RequiredCapability::LocalEvaluator => {
                if cfg!(feature = "local") {
                    Ok(())
                } else {
                    Err(CapabilityError::MissingLocalEvaluator)
                }
            }
            RequiredCapability::RemoteClient => {
                if cfg!(feature = "hvp") {
                    Ok(())
                } else {
                    Err(CapabilityError::MissingRemoteClient)
                }
            }
        }
    }

    /// Full startup gate: the configuration must be internally valid and
    /// this binary must be compiled with the capability it requires.
    pub fn validate_for_startup(&self) -> Result<(), StartupValidationError> {
        self.validate()?;
        self.validate_binary_capabilities()?;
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

impl<'de> Deserialize<'de> for SecurityConfig {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Raw {
            schema_version: u32,
            execution: ExecutionProfile,
            data_authority: DataAuthorityPlacement,
            deployment: DeploymentManager,
            freshness: FreshnessPolicy,
        }

        let raw = Raw::deserialize(deserializer)?;
        Self::from_parts(
            raw.schema_version,
            raw.execution,
            raw.data_authority,
            raw.deployment,
            raw.freshness,
        )
        .map_err(de::Error::custom)
    }
}
