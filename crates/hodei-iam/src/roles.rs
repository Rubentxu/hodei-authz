//! Temporary role grants (PROP-I-08): definition with trust, gated
//! assumption into bounded role sessions, and validation under a
//! declared freshness commitment.
//!
//! Ownership: IAM owns the grant lifecycle (definition, trust,
//! issuance, revocation) here; the boundary vocabulary and its
//! intersection live in `hodei-authz`; the login session that may
//! have preceded an assumption stays with `hodei-authn` and is only
//! referenced as evidence (`login_session_id`). Session issuance is
//! IAM's own store mutation behind the same revision/idempotency/
//! audit ledger as every other administration; an `hodei-authn`
//! credential-issuance adapter behind a port is a follow-up, not
//! claimed here.
//!
//! Revocation commitment, exactly as executed by
//! [`IamAdminService::validate_role_session`]:
//! - explicit revocation ([`IamAdminService::revoke_role_session`])
//!   and expiry deny immediately, under every freshness profile;
//! - role deactivation, origin deactivation, identity suspension,
//!   assignment withdrawal (unassign or membership removal) and
//!   trust edits deny at the next *due* re-check: on every validation
//!   under [`FreshnessPolicy::authoritative`], and within the
//!   declared bound under a bounded profile. No window beyond the
//!   declared bound is promised, and none is invented.

use std::collections::BTreeSet;
use std::sync::Arc;

use async_trait::async_trait;
use hodei_authn::Clock;
use hodei_authz::{
    AccountId, AuthenticationError, AuthorityBoundary, Credentials, FreshnessPolicy,
    FreshnessProfile, GroupId, LoginSessionId, PrincipalAuthenticator, PrincipalClaims,
    PrincipalId, RoleId, RoleSession, RoleSessionId, VerifiedContext,
};

use crate::model::{
    AdminError, IdentityStatus, RoleDefinitionView, RoleSessionError, RoleTrust, StoredMutation,
};
use crate::service::{IamAdminService, iam_resource, validate_subject_account};
use crate::store::{IamData, RoleDefinitionRecord, RoleSessionRecord};

/// Hard ceiling for any role-session duration (12 hours), mirroring
/// the login-session absolute default. A role may declare less.
pub const MAX_ROLE_SESSION_SECS: i64 = 43_200;

/// The IAM group a role session presents at the gate: assumed-role
/// authority rides the same group-parent machinery as memberships,
/// under a reserved `role__` name no membership can collide with by
/// accident (membership groups are created by administrators; this
/// name is derived here and only ever added by session validation).
/// Role bytes outside the group-id alphabet are `_xHH`-escaped, the
/// same injective trick the Cedar mapper uses, so distinct roles
/// never share a group.
pub fn role_group_id(role: &RoleId) -> Result<GroupId, AdminError> {
    let mut name = String::from("role__");
    for byte in role.as_str().bytes() {
        if byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-' {
            name.push(byte as char);
        } else {
            name.push_str(&format!("_x{byte:02X}"));
        }
    }
    GroupId::new(name).map_err(|error| AdminError::InvalidInput(error.to_string()))
}

/// Result of one assumption: the stored mutation (idempotency
/// ledger) and the issued session record it created.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssumedRoleSession {
    pub mutation: StoredMutation,
    pub session: RoleSessionRecord,
}

/// A role session that passed validation at `now_secs` under the
/// declared freshness commitment, with its effective boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedRoleSession {
    pub session: RoleSessionRecord,
}

impl ValidatedRoleSession {
    pub fn boundary(&self) -> &AuthorityBoundary {
        &self.session.boundary
    }

    pub fn effective_role(&self) -> &RoleId {
        self.session.effective_role()
    }
}

pub(crate) fn valid_origin(origin: &str) -> bool {
    !origin.is_empty()
        && origin.len() <= 512
        && origin.is_ascii()
        && !origin.chars().any(|c| c.is_control() || c.is_whitespace())
}

/// Injective encoding of an origin into an HRN resource path for
/// gate resources: alphanumerics, `.` and `-` pass through,
/// every other byte becomes `_xHH` (the Cedar mapper's scheme), so
/// distinct origins never share a gate resource.
pub(crate) fn encode_origin_for_resource(origin: &str) -> String {
    let mut encoded = String::with_capacity(origin.len());
    for byte in origin.bytes() {
        if byte.is_ascii_alphanumeric() || byte == b'.' || byte == b'-' {
            encoded.push(byte as char);
        } else {
            encoded.push_str(&format!("_x{byte:02X}"));
        }
    }
    encoded
}

/// The verified origin of an assumption: the login issuer when the
/// context carries a linked external identity, else the workload
/// caller. No origin, no assumption — a client-asserted origin
/// string is never consulted.
fn origin_of(context: &VerifiedContext) -> Result<String, AdminError> {
    if let Some(external) = context.principal().external_identity() {
        return Ok(external.issuer().to_string());
    }
    if let Some(caller) = context.caller() {
        return Ok(caller.as_str().to_string());
    }
    Err(AdminError::InvalidInput(
        "role assumption requires a verified origin (external identity issuer or workload caller)"
            .to_string(),
    ))
}

fn groups_of_data(data: &IamData, account: &AccountId, subject: &PrincipalId) -> BTreeSet<GroupId> {
    data.memberships
        .iter()
        .filter(|(member_account, _, member_subject)| {
            member_account == account && member_subject == subject
        })
        .map(|(_, group, _)| group.clone())
        .collect()
}

/// Trust half of an assumption: origin admitted (and not
/// deactivated), role active, principal trusted directly or through
/// a current group. The gate (`iam/AssumeRole`) is the separate
/// authority half, checked by the caller on every path.
fn check_trust(
    definition: &RoleDefinitionRecord,
    subject: &PrincipalId,
    groups: &BTreeSet<GroupId>,
    origin: &str,
    origin_deactivated: bool,
) -> Result<(), AdminError> {
    if origin_deactivated {
        return Err(AdminError::OriginDeactivated(origin.to_string()));
    }
    if !definition.active {
        return Err(AdminError::RoleInactive(definition.role.to_string()));
    }
    let principal_ok = definition.trust.principals.contains(subject);
    let group_ok = groups
        .iter()
        .any(|group| definition.trust.groups.contains(group));
    if !principal_ok && !group_ok {
        return Err(AdminError::RoleUntrustedPrincipal(
            definition.role.to_string(),
        ));
    }
    if !definition.trust.origins.contains(origin) {
        return Err(AdminError::RoleUntrustedOrigin(definition.role.to_string()));
    }
    Ok(())
}

impl IamAdminService {
    /// Read view of one role definition in `account`.
    pub fn role_definition(
        &self,
        account: &AccountId,
        role: &RoleId,
    ) -> Option<RoleDefinitionView> {
        self.store
            .role_definition(account, role)
            .map(|record| RoleDefinitionView {
                account: record.account,
                role: record.role,
                trust: record.trust,
                ceiling: record.ceiling,
                max_duration_secs: record.max_duration_secs,
                active: record.active,
            })
    }

    /// Snapshot of one issued role session, revoked or not.
    pub fn role_session(&self, session_id: &RoleSessionId) -> Option<RoleSessionRecord> {
        self.store.role_session(session_id)
    }

    /// Every session acting as `subject`, in issuance order.
    pub fn role_sessions_of(&self, subject: &PrincipalId) -> Vec<RoleSessionRecord> {
        self.store.role_sessions_for(subject)
    }

    /// Define a role: trust (who, from which origins), the role's
    /// authority ceiling, and its maximum session duration.
    /// Defining is `iam/DefineRole` at the gate — distinct from
    /// assigning it to a principal and from assuming it (CTR-14).
    #[allow(clippy::too_many_arguments)]
    pub async fn define_role(
        &self,
        context: &VerifiedContext,
        key: crate::model::IdempotencyKey,
        expected_revision: u64,
        role: RoleId,
        trust: RoleTrust,
        ceiling: AuthorityBoundary,
        max_duration_secs: i64,
    ) -> Result<StoredMutation, AdminError> {
        let fingerprint = format!(
            "define_role|{}|{}|{}|{:?}|{:?}|{}",
            context.principal().subject().as_str(),
            context.account().as_str(),
            role.as_str(),
            trust,
            ceiling,
            max_duration_secs
        );
        if let Some(stored) = self.replay(&key, &fingerprint)? {
            return Ok(stored);
        }
        if trust.principals.is_empty() && trust.groups.is_empty() {
            return Err(AdminError::InvalidInput(
                "role trust must name at least one principal or group".to_string(),
            ));
        }
        if trust.origins.is_empty() {
            return Err(AdminError::InvalidInput(
                "role trust must name at least one origin".to_string(),
            ));
        }
        if !trust.origins.iter().all(|origin| valid_origin(origin)) {
            return Err(AdminError::InvalidInput(
                "invalid origin in role trust".to_string(),
            ));
        }
        if !(1..=MAX_ROLE_SESSION_SECS).contains(&max_duration_secs) {
            return Err(AdminError::InvalidInput(format!(
                "role max duration out of range (1..={MAX_ROLE_SESSION_SECS})"
            )));
        }
        role_group_id(&role)?;
        let resource = iam_resource(context.account(), "role", role.as_str())?;
        let decision_id = self.authorize(context, "DefineRole", &resource).await?;
        let account = context.account().clone();
        self.apply_store(
            key,
            &fingerprint,
            expected_revision,
            "Iam.DefineRole",
            context.principal().subject().clone(),
            account.clone(),
            Some(decision_id),
            move |data: &mut IamData| {
                let key = (account.clone(), role.clone());
                if data.roles.contains_key(&key) {
                    return Err(AdminError::RoleAlreadyExists(role.to_string()));
                }
                data.roles.insert(
                    key,
                    RoleDefinitionRecord {
                        account,
                        role: role.clone(),
                        trust,
                        ceiling,
                        max_duration_secs,
                        active: true,
                    },
                );
                Ok(role.to_string())
            },
        )
    }

    /// Assign a role to one principal: adds the principal to the
    /// role's trust set. This is `iam/AssignRole` at the gate —
    /// neither defining the role nor assuming it. Unassigning (or
    /// losing trust-group membership) cuts live sessions at their
    /// next due validation (see module commitment).
    pub async fn assign_role(
        &self,
        context: &VerifiedContext,
        key: crate::model::IdempotencyKey,
        expected_revision: u64,
        role: RoleId,
        target: PrincipalId,
    ) -> Result<StoredMutation, AdminError> {
        self.role_assignment(context, key, expected_revision, role, target, true)
            .await
    }

    /// Withdraw one principal's role assignment.
    pub async fn unassign_role(
        &self,
        context: &VerifiedContext,
        key: crate::model::IdempotencyKey,
        expected_revision: u64,
        role: RoleId,
        target: PrincipalId,
    ) -> Result<StoredMutation, AdminError> {
        self.role_assignment(context, key, expected_revision, role, target, false)
            .await
    }

    async fn role_assignment(
        &self,
        context: &VerifiedContext,
        key: crate::model::IdempotencyKey,
        expected_revision: u64,
        role: RoleId,
        target: PrincipalId,
        assign: bool,
    ) -> Result<StoredMutation, AdminError> {
        let operation = if assign {
            "assign_role"
        } else {
            "unassign_role"
        };
        let action = if assign { "AssignRole" } else { "UnassignRole" };
        let audit_event = if assign {
            "Iam.AssignRole"
        } else {
            "Iam.UnassignRole"
        };
        let fingerprint = format!(
            "{operation}|{}|{}|{}|{}",
            context.principal().subject().as_str(),
            context.account().as_str(),
            role.as_str(),
            target.as_str()
        );
        if let Some(stored) = self.replay(&key, &fingerprint)? {
            return Ok(stored);
        }
        validate_subject_account(&target, context.account())?;
        let resource = iam_resource(context.account(), "role", role.as_str())?;
        let decision_id = self.authorize(context, action, &resource).await?;
        let account = context.account().clone();
        self.apply_store(
            key,
            &fingerprint,
            expected_revision,
            audit_event,
            context.principal().subject().clone(),
            account.clone(),
            Some(decision_id),
            move |data: &mut IamData| {
                let definition = data
                    .roles
                    .get_mut(&(account, role.clone()))
                    .ok_or_else(|| AdminError::RoleNotFound(role.to_string()))?;
                if assign {
                    if !data.identities.contains_key(&target) {
                        return Err(AdminError::IdentityNotFound(target.to_string()));
                    }
                    if !definition.trust.principals.insert(target.clone()) {
                        return Err(AdminError::InvalidState(format!(
                            "role {role} is already assigned to {target}"
                        )));
                    }
                } else if !definition.trust.principals.remove(&target) {
                    return Err(AdminError::RoleAssignmentNotFound {
                        role: role.to_string(),
                        subject: target.to_string(),
                    });
                }
                Ok(format!("{role}|{target}"))
            },
        )
    }

    /// Deactivate a role: no new assumptions, and issued sessions
    /// deny at their next due validation.
    pub async fn deactivate_role(
        &self,
        context: &VerifiedContext,
        key: crate::model::IdempotencyKey,
        expected_revision: u64,
        role: RoleId,
    ) -> Result<StoredMutation, AdminError> {
        let fingerprint = format!(
            "deactivate_role|{}|{}|{}",
            context.principal().subject().as_str(),
            context.account().as_str(),
            role.as_str()
        );
        if let Some(stored) = self.replay(&key, &fingerprint)? {
            return Ok(stored);
        }
        let resource = iam_resource(context.account(), "role", role.as_str())?;
        let decision_id = self.authorize(context, "DeactivateRole", &resource).await?;
        let account = context.account().clone();
        self.apply_store(
            key,
            &fingerprint,
            expected_revision,
            "Iam.DeactivateRole",
            context.principal().subject().clone(),
            account.clone(),
            Some(decision_id),
            move |data: &mut IamData| {
                let definition = data
                    .roles
                    .get_mut(&(account, role.clone()))
                    .ok_or_else(|| AdminError::RoleNotFound(role.to_string()))?;
                if !definition.active {
                    return Err(AdminError::InvalidState(format!(
                        "role {role} is already deactivated"
                    )));
                }
                definition.active = false;
                Ok(role.to_string())
            },
        )
    }

    /// Deactivate a verified origin (an issuer or workload caller):
    /// no new assumptions from it, and its issued sessions deny at
    /// their next due validation.
    pub async fn deactivate_origin(
        &self,
        context: &VerifiedContext,
        key: crate::model::IdempotencyKey,
        expected_revision: u64,
        origin: String,
    ) -> Result<StoredMutation, AdminError> {
        if !valid_origin(&origin) {
            return Err(AdminError::InvalidInput("invalid origin".to_string()));
        }
        let fingerprint = format!(
            "deactivate_origin|{}|{}|{origin}",
            context.principal().subject().as_str(),
            context.account().as_str()
        );
        if let Some(stored) = self.replay(&key, &fingerprint)? {
            return Ok(stored);
        }
        let resource = iam_resource(
            context.account(),
            "origin",
            &encode_origin_for_resource(&origin),
        )?;
        let decision_id = self
            .authorize(context, "DeactivateOrigin", &resource)
            .await?;
        let account = context.account().clone();
        self.apply_store(
            key,
            &fingerprint,
            expected_revision,
            "Iam.DeactivateOrigin",
            context.principal().subject().clone(),
            account.clone(),
            Some(decision_id),
            move |data: &mut IamData| {
                if !data.deactivated_origins.insert(origin.clone()) {
                    return Err(AdminError::InvalidState(format!(
                        "origin {origin} is already deactivated"
                    )));
                }
                Ok(origin)
            },
        )
    }
}

impl IamAdminService {
    /// Assume a role: gate authority (`iam/AssumeRole` on the
    /// caller's verified context) **and** role trust (principal or
    /// group admitted, origin admitted and not deactivated, role
    /// active, identity active) must both pass. The issued session
    /// conserves actor, origin, external identity and login evidence
    /// (AC#1), and its boundary is the intersection of the role
    /// ceiling with the requested boundary (AC#2): it can only ever
    /// be narrower. A replayed idempotency key returns the stored
    /// session untouched — no second session, no extended validity
    /// (AC#4); `now_secs` is therefore deliberately outside the
    /// payload fingerprint.
    #[allow(clippy::too_many_arguments)]
    pub async fn assume_role(
        &self,
        context: &VerifiedContext,
        key: crate::model::IdempotencyKey,
        expected_revision: u64,
        role: RoleId,
        requested_boundary: AuthorityBoundary,
        duration_secs: i64,
        now_secs: i64,
        login_session_id: Option<LoginSessionId>,
    ) -> Result<AssumedRoleSession, AdminError> {
        let subject = context.principal().subject().clone();
        let actor = context
            .principal()
            .actor()
            .cloned()
            .unwrap_or_else(|| subject.clone());
        let origin = origin_of(context)?;
        let account = context.account().clone();
        let login_fingerprint = login_session_id
            .as_ref()
            .map(|id| id.as_str())
            .unwrap_or("-");
        let fingerprint = format!(
            "assume_role|{}|{}|{}|{}|{origin}|{:?}|{}|{}",
            actor.as_str(),
            subject.as_str(),
            account.as_str(),
            role.as_str(),
            requested_boundary,
            duration_secs,
            login_fingerprint
        );
        if let Some(stored) = self.replay(&key, &fingerprint)? {
            let session_id = RoleSessionId::new(stored.result.clone()).map_err(|_| {
                AdminError::InvalidState("stored role session id is corrupt".to_string())
            })?;
            let session = self.store.role_session(&session_id).ok_or_else(|| {
                AdminError::InvalidState("stored role session is missing".to_string())
            })?;
            return Ok(AssumedRoleSession {
                mutation: stored,
                session,
            });
        }
        // Snapshot pre-checks; the closure re-checks under the lock.
        let definition = self
            .store
            .role_definition(&account, &role)
            .ok_or_else(|| AdminError::RoleNotFound(role.to_string()))?;
        let groups = self.store.groups_of(&account, &subject);
        check_trust(
            &definition,
            &subject,
            &groups,
            &origin,
            self.store.is_origin_deactivated(&origin),
        )?;
        let identity = self
            .store
            .identity(&subject)
            .ok_or_else(|| AdminError::IdentityNotFound(subject.to_string()))?;
        if identity.status != IdentityStatus::Active {
            return Err(AdminError::InvalidState(
                "subject identity is not active".to_string(),
            ));
        }
        if !(1..=definition.max_duration_secs).contains(&duration_secs) {
            return Err(AdminError::InvalidInput(
                "duration must be positive and within the role maximum".to_string(),
            ));
        }
        let expires_at_secs = now_secs
            .checked_add(duration_secs)
            .ok_or_else(|| AdminError::InvalidInput("expiry overflow".to_string()))?;
        let resource = iam_resource(&account, "role", role.as_str())?;
        let decision_id = self.authorize(context, "AssumeRole", &resource).await?;
        let external_identity = context.principal().external_identity().cloned();
        let stored = self.apply_store(
            key,
            &fingerprint,
            expected_revision,
            "Iam.AssumeRole",
            actor.clone(),
            account.clone(),
            Some(decision_id),
            move |data: &mut IamData| {
                let definition = data
                    .roles
                    .get(&(account.clone(), role.clone()))
                    .cloned()
                    .ok_or_else(|| AdminError::RoleNotFound(role.to_string()))?;
                let groups_now = groups_of_data(data, &account, &subject);
                check_trust(
                    &definition,
                    &subject,
                    &groups_now,
                    &origin,
                    data.deactivated_origins.contains(&origin),
                )?;
                let identity = data
                    .identities
                    .get(&subject)
                    .ok_or_else(|| AdminError::IdentityNotFound(subject.to_string()))?;
                if identity.status != IdentityStatus::Active {
                    return Err(AdminError::InvalidState(
                        "subject identity is not active".to_string(),
                    ));
                }
                let attributes_snapshot = identity.attributes.clone();
                // Opaque id (HSP-575 reserve discharge): sessions
                // were `rs-{seq}` while `RoleSessionAuthenticator`
                // accepts the bare id as bearer, so the next id was
                // predictable. Ids are now random before any further
                // credential-edge wiring; possession still equals
                // authority for the (short) session lifetime.
                let session_id =
                    RoleSessionId::new(format!("rs-{}", uuid::Uuid::new_v4().simple()))
                        .map_err(|error| AdminError::InvalidInput(error.to_string()))?;
                let record = RoleSessionRecord {
                    vocabulary: RoleSession::new(
                        session_id.clone(),
                        subject.clone(),
                        role.clone(),
                        now_secs,
                    ),
                    account: account.clone(),
                    actor: actor.clone(),
                    origin: origin.clone(),
                    external_identity,
                    login_session_id,
                    boundary: definition.ceiling.intersect(&requested_boundary),
                    expires_at_secs,
                    groups_snapshot: groups_now,
                    attributes_snapshot,
                    last_revocation_check_at_secs: now_secs,
                };
                data.role_sessions.insert(session_id.clone(), record);
                Ok(session_id.as_str().to_string())
            },
        )?;
        let session_id = RoleSessionId::new(stored.result.clone()).map_err(|_| {
            AdminError::InvalidState("stored role session id is corrupt".to_string())
        })?;
        let session = self.store.role_session(&session_id).ok_or_else(|| {
            AdminError::InvalidState("stored role session is missing".to_string())
        })?;
        Ok(AssumedRoleSession {
            mutation: stored,
            session,
        })
    }

    /// Explicitly revoke one issued session (`iam/RevokeRoleSession`).
    /// Immediate under every freshness profile: the next validation
    /// denies regardless of any snapshot still in its bound.
    pub async fn revoke_role_session(
        &self,
        context: &VerifiedContext,
        key: crate::model::IdempotencyKey,
        expected_revision: u64,
        session_id: &RoleSessionId,
    ) -> Result<StoredMutation, AdminError> {
        let fingerprint = format!(
            "revoke_role_session|{}|{}|{}",
            context.principal().subject().as_str(),
            context.account().as_str(),
            session_id.as_str()
        );
        if let Some(stored) = self.replay(&key, &fingerprint)? {
            return Ok(stored);
        }
        let record = self
            .store
            .role_session(session_id)
            .ok_or_else(|| AdminError::RoleSessionNotFound(session_id.as_str().to_string()))?;
        if record.account != *context.account() {
            return Err(AdminError::WrongAccount);
        }
        let resource = iam_resource(context.account(), "rolesession", session_id.as_str())?;
        let decision_id = self
            .authorize(context, "RevokeRoleSession", &resource)
            .await?;
        let session_id = session_id.clone();
        self.apply_store(
            key,
            &fingerprint,
            expected_revision,
            "Iam.RevokeRoleSession",
            context.principal().subject().clone(),
            context.account().clone(),
            Some(decision_id),
            move |data: &mut IamData| {
                let record = data.role_sessions.get_mut(&session_id).ok_or_else(|| {
                    AdminError::RoleSessionNotFound(session_id.as_str().to_string())
                })?;
                if record.is_revoked() {
                    return Err(AdminError::InvalidState(
                        "role session is already revoked".to_string(),
                    ));
                }
                record.vocabulary = record.vocabulary.clone().revoke();
                Ok(session_id.as_str().to_string())
            },
        )
    }

    /// Validate one issued session at `now_secs` under `freshness`.
    ///
    /// Expiry and explicit revocation always deny. Trust facts (role
    /// active, origin admitted and not deactivated, assignment or
    /// trust-group membership intact, identity active) are re-checked
    /// against current IAM state whenever due — always under the
    /// authoritative profile, otherwise once the declared bound past
    /// the last check is exceeded — and the snapshot is refreshed on
    /// a passed re-check. This is the exact commitment the module
    /// docs declare; nothing here promises instant propagation under
    /// a bounded profile.
    pub fn validate_role_session(
        &self,
        session_id: &RoleSessionId,
        now_secs: i64,
        freshness: &FreshnessPolicy,
    ) -> Result<ValidatedRoleSession, RoleSessionError> {
        let record = self
            .store
            .role_session(session_id)
            .ok_or(RoleSessionError::Unknown)?;
        if record.is_revoked() {
            return Err(RoleSessionError::Revoked("explicitly revoked".to_string()));
        }
        if now_secs >= record.expires_at_secs {
            return Err(RoleSessionError::Expired);
        }
        let recheck_due = match freshness.profile() {
            FreshnessProfile::AuthoritativeLocal => true,
            _ => freshness
                .check(record.last_revocation_check_at_secs, now_secs)
                .is_err(),
        };
        if recheck_due {
            let account = record.account.clone();
            let role = record.effective_role().clone();
            let subject = record.subject().clone();
            let cause = self
                .store
                .role_definition(&account, &role)
                .and_then(|definition| {
                    if !definition.active {
                        return Some("role deactivated".to_string());
                    }
                    if self.store.is_origin_deactivated(&record.origin) {
                        return Some("origin deactivated".to_string());
                    }
                    let identity = self.store.identity(&subject);
                    match &identity {
                        Some(view) if view.status == IdentityStatus::Active => {}
                        _ => return Some("subject identity is not active".to_string()),
                    }
                    let groups_now = self.store.groups_of(&account, &subject);
                    let principal_ok = definition.trust.principals.contains(&subject);
                    let group_ok = groups_now
                        .iter()
                        .any(|group| definition.trust.groups.contains(group));
                    if !principal_ok && !group_ok {
                        return Some("role assignment withdrawn".to_string());
                    }
                    if !definition.trust.origins.contains(&record.origin) {
                        return Some("origin no longer trusted".to_string());
                    }
                    None
                });
            // A definition that vanished entirely is a revocation too.
            let cause = match cause {
                Some(cause) => Some(cause),
                None if self.store.role_definition(&account, &role).is_none() => {
                    Some("role no longer exists".to_string())
                }
                None => None,
            };
            if let Some(cause) = cause {
                return Err(RoleSessionError::Revoked(cause));
            }
            let groups_now = self.store.groups_of(&account, &subject);
            let attributes_now = self
                .store
                .identity(&subject)
                .map(|view| view.attributes)
                .unwrap_or_default();
            self.store.record_role_session_recheck(
                session_id,
                now_secs,
                groups_now,
                attributes_now,
            );
            let record = self
                .store
                .role_session(session_id)
                .ok_or(RoleSessionError::Unknown)?;
            return Ok(ValidatedRoleSession { session: record });
        }
        Ok(ValidatedRoleSession { session: record })
    }
}

/// Bearer authenticator for role sessions: the presented token is a
/// role-session id. Validation runs the declared freshness
/// commitment on every presentation; failures collapse to one
/// authentication error at this edge (the precise cause stays in
/// [`RoleSessionError`] for logs and tests). A valid session proves
/// the subject with its snapshot groups plus the derived role
/// group, the conserved actor (when distinct), the effective role
/// and the boundary the caller must compose around the gate.
pub struct RoleSessionAuthenticator {
    service: Arc<IamAdminService>,
    freshness: FreshnessPolicy,
    clock: Arc<dyn Clock>,
}

impl RoleSessionAuthenticator {
    pub fn new(
        service: Arc<IamAdminService>,
        freshness: FreshnessPolicy,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            service,
            freshness,
            clock,
        }
    }
}

#[async_trait]
impl PrincipalAuthenticator for RoleSessionAuthenticator {
    async fn authenticate(
        &self,
        credentials: &Credentials,
    ) -> Result<PrincipalClaims, AuthenticationError> {
        let Credentials::Bearer(token) = credentials else {
            return Err(AuthenticationError::MissingCredentials);
        };
        let session_id = RoleSessionId::new(token.as_str())
            .map_err(|_| AuthenticationError::InvalidCredentials)?;
        let validated = self
            .service
            .validate_role_session(&session_id, self.clock.now_secs(), &self.freshness)
            .map_err(|_| AuthenticationError::InvalidCredentials)?;
        let record = &validated.session;
        let role_group = role_group_id(record.effective_role())
            .map_err(|_| AuthenticationError::InvalidCredentials)?;
        let mut groups = record.groups_snapshot.clone();
        groups.insert(role_group);
        let mut claims = PrincipalClaims::new(record.subject().clone(), record.account.clone())
            .with_groups(groups)
            .with_attributes(record.attributes_snapshot.clone());
        if let Some(external) = &record.external_identity {
            claims = claims.with_external_identity(external.clone());
        }
        if record.actor != *record.subject() {
            claims = claims.with_actor(record.actor.clone());
        }
        Ok(claims.with_effective_role(record.effective_role().clone()))
    }
}
