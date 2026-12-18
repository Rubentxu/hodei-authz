//! On-behalf-of (OBO) delegation (PROP-I-10, CTR-04/13/15/18).
//!
//! First concrete case (AC#1), declared here rather than invented
//! as a general authorization server: the Artifacts hub service
//! (`hrn:hodei:iam::<account>:ServiceAccount/artifacts-hub` in the
//! traversal test) reads catalog repositories *for* a user who
//! authenticated by login session (HSP-571), without the user's
//! session ever being handed to the service. The five declared
//! parties of that case:
//!
//! - **actor** — the hub service principal; it presents its own
//!   verified credential at validation and must match the grant.
//! - **subject** — the user (`...:User/bob` in the test).
//! - **authorizing client / grantor** — the subject's own verified
//!   session context consenting in `delegate_obo`; nobody grants
//!   on a user's behalf through this operation (subject == grantor
//!   is enforced, so an administrator's say-so is not consent).
//! - **grant** — an `AuthorityBoundary` (actions × resource
//!   prefixes) fixed at issuance; there is no widen/edit operation.
//! - **audience** — the one service identity the grant is valid
//!   for, matched exactly at validation.
//!
//! Distinct operations (AC#2): delegation here is `delegate_obo`
//! (`iam/DelegateObo`), temporary role assumption is
//! `assume_role` (HSP-573, effective role + trust + ceiling) and
//! PassRole is `assign_role` (HSP-574: assignment precedes any
//! delivery and creates no session). They share no operation and
//! no record type. Impersonation — acting as the user with the
//! actor erased — is not a capability: `actor != subject` is
//! enforced at issuance and every validated context carries the
//! actor beside the subject, so a traced OBO act cannot be
//! rewritten as the user acting alone, nor vice versa.
//!
//! Evidence (AC#3): the subject's verified external identity and
//! login session id are recorded at issuance and surface on the
//! validated claims as the *subject's* — the actor's own evidence
//! is never consulted for them. Validation re-resolves the subject
//! link and identity authoritatively on every presentation (no
//! snapshot leniency is declared): suspension or link withdrawal
//! denies; explicit revocation and expiry deny immediately.
//!
//! Capability (AC#5): issuance requires subject authentication
//! evidence (verified external identity on the granting context
//! plus a login session id). Without it the answer is
//! [`AdminError::CapabilityUnavailable`], never a fallback to a
//! bare assertion the provider did not verify.
//!
//! Credential edge: there is deliberately **no**
//! `PrincipalAuthenticator` accepting a bare delegation id.
//! Validation takes the actor principal from the caller's own
//! verified credential and compares it with the grant; the
//! (opaque `del-{uuid}`) id alone therefore buys nothing. This is
//! the same exactness HSP-574 declared for role-session ids —
//! and, discharged while here, role-session ids are now opaque
//! too (`rs-{uuid}`, see `roles`), removing the predictable-id
//! reserve before any future bare-bearer wiring of either.

use std::collections::BTreeSet;

use hodei_authz::{
    AccountId, Attributes, AuthorityBoundary, ExternalIdentity, GroupId, LoginSessionId,
    PrincipalClaims, PrincipalId, VerifiedContext,
};

use crate::model::{
    AdminError, DelegationError, DelegationId, IdempotencyKey, IdentityStatus, StoredMutation,
};
use crate::roles::{MAX_ROLE_SESSION_SECS, valid_origin};
use crate::service::{IamAdminService, iam_resource, subject_path, validate_subject_account};
use crate::store::{DelegationRecord, IamData};

/// Hard ceiling for any delegation duration (12 hours), mirroring
/// role sessions. A grantor may declare less.
pub const MAX_DELEGATION_SECS: i64 = MAX_ROLE_SESSION_SECS;

/// Result of one delegation: the stored mutation and its record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelegatedObo {
    pub mutation: StoredMutation,
    pub record: DelegationRecord,
}

/// A delegation that passed validation for `actor`/`audience` at
/// validation time, with the subject facts re-resolved then.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedDelegation {
    record: DelegationRecord,
    groups: BTreeSet<GroupId>,
    attributes: Attributes,
}

impl ValidatedDelegation {
    pub fn record(&self) -> &DelegationRecord {
        &self.record
    }

    pub fn boundary(&self) -> &AuthorityBoundary {
        &self.record.boundary
    }

    /// Unverified claims for `verify_principal`: subject is the
    /// user, actor is the service, and the external identity is
    /// the subject's login evidence — provenance in both
    /// directions, exactly as the grant conserved it.
    pub fn claims(&self) -> PrincipalClaims {
        PrincipalClaims::new(self.record.subject.clone(), self.record.account.clone())
            .with_groups(self.groups.clone())
            .with_attributes(self.attributes.clone())
            .with_external_identity(self.record.subject_external_identity.clone())
            .with_actor(self.record.actor.clone())
    }
}

fn valid_audience(audience: &str) -> bool {
    valid_origin(audience)
}

fn check_parties_active(
    data: &IamData,
    account: &AccountId,
    subject: &PrincipalId,
    actor: &PrincipalId,
) -> Result<(BTreeSet<GroupId>, Attributes), AdminError> {
    let identity = data
        .identities
        .get(subject)
        .ok_or_else(|| AdminError::IdentityNotFound(subject.to_string()))?;
    if identity.status != IdentityStatus::Active {
        return Err(AdminError::InvalidState(
            "subject identity is not active".to_string(),
        ));
    }
    let actor_identity = data
        .identities
        .get(actor)
        .ok_or_else(|| AdminError::IdentityNotFound(actor.to_string()))?;
    if actor_identity.status != IdentityStatus::Active {
        return Err(AdminError::InvalidState(
            "actor identity is not active".to_string(),
        ));
    }
    if &actor_identity.account != account {
        return Err(AdminError::WrongAccount);
    }
    let groups = data
        .memberships
        .iter()
        .filter(|(member_account, _, member_subject)| {
            member_account == account && member_subject == subject
        })
        .map(|(_, group, _)| group.clone())
        .collect();
    Ok((groups, identity.attributes.clone()))
}

impl IamAdminService {
    /// Snapshot of one issued delegation, revoked or not.
    pub fn delegation(&self, id: &DelegationId) -> Option<DelegationRecord> {
        self.store.delegation(id)
    }

    /// Every delegation acting for `subject` (admin inspection).
    pub fn delegations_of(&self, subject: &PrincipalId) -> Vec<DelegationRecord> {
        self.store.delegations_for(subject)
    }

    /// Grant one OBO delegation: the verified subject context
    /// consents to `actor` acting for them, for `audience`, inside
    /// `grant`, until `now_secs + duration_secs`. Gate:
    /// `iam/DelegateObo` on `iam/delegation/<subject>__<actor>`.
    /// A replayed idempotency key returns the stored grant
    /// untouched — no second grant, no extended validity.
    #[allow(clippy::too_many_arguments)]
    pub async fn delegate_obo(
        &self,
        context: &VerifiedContext,
        key: IdempotencyKey,
        expected_revision: u64,
        actor: PrincipalId,
        audience: String,
        grant: AuthorityBoundary,
        duration_secs: i64,
        now_secs: i64,
        login_session_id: Option<LoginSessionId>,
    ) -> Result<DelegatedObo, AdminError> {
        let subject = context.principal().subject().clone();
        let account = context.account().clone();
        let issuer = context
            .principal()
            .external_identity()
            .map(|external| external.issuer().to_string())
            .unwrap_or_else(|| "-".to_string());
        let login_fingerprint = login_session_id
            .as_ref()
            .map(|id| id.as_str())
            .unwrap_or("-");
        let fingerprint = format!(
            "delegate_obo|{}|{}|{}|{audience}|{:?}|{}|{}|{issuer}",
            subject.as_str(),
            account.as_str(),
            actor.as_str(),
            grant,
            duration_secs,
            login_fingerprint
        );
        if let Some(stored) = self.replay(&key, &fingerprint)? {
            let id = DelegationId::new(stored.result.clone()).map_err(|_| {
                AdminError::InvalidState("stored delegation id is corrupt".to_string())
            })?;
            let record = self.store.delegation(&id).ok_or_else(|| {
                AdminError::InvalidState("stored delegation is missing".to_string())
            })?;
            return Ok(DelegatedObo {
                mutation: stored,
                record,
            });
        }
        // Capability before authority (AC#5): without verified
        // subject evidence there is nothing to delegate on. No
        // fallback to a weaker, provider-unverified assertion.
        let subject_external: ExternalIdentity = match context.principal().external_identity() {
            Some(external) => external.clone(),
            None => {
                return Err(AdminError::CapabilityUnavailable(
                    "subject authentication evidence (verified external identity) is required to delegate"
                        .to_string(),
                ));
            }
        };
        let login_session_id: LoginSessionId = match login_session_id {
            Some(id) => id,
            None => {
                return Err(AdminError::CapabilityUnavailable(
                    "login session evidence is required to delegate".to_string(),
                ));
            }
        };
        if actor == subject {
            return Err(AdminError::InvalidInput(
                "delegation requires a distinct actor; acting as oneself needs no grant and impersonation is not a capability"
                    .to_string(),
            ));
        }
        if !valid_audience(&audience) {
            return Err(AdminError::InvalidInput("invalid audience".to_string()));
        }
        if grant.is_empty() {
            return Err(AdminError::InvalidInput(
                "grant boundary must name at least one action and one resource prefix".to_string(),
            ));
        }
        if !(1..=MAX_DELEGATION_SECS).contains(&duration_secs) {
            return Err(AdminError::InvalidInput(format!(
                "duration must be positive and within {MAX_DELEGATION_SECS}"
            )));
        }
        validate_subject_account(&actor, &account)?;
        // Snapshot pre-checks; the closure re-checks under the lock.
        let identity = self
            .store
            .identity(&subject)
            .ok_or_else(|| AdminError::IdentityNotFound(subject.to_string()))?;
        if identity.status != IdentityStatus::Active {
            return Err(AdminError::InvalidState(
                "subject identity is not active".to_string(),
            ));
        }
        let actor_identity = self
            .store
            .identity(&actor)
            .ok_or_else(|| AdminError::IdentityNotFound(actor.to_string()))?;
        if actor_identity.status != IdentityStatus::Active {
            return Err(AdminError::InvalidState(
                "actor identity is not active".to_string(),
            ));
        }
        if actor_identity.account != account {
            return Err(AdminError::WrongAccount);
        }
        let expires_at_secs = now_secs
            .checked_add(duration_secs)
            .ok_or_else(|| AdminError::InvalidInput("expiry overflow".to_string()))?;
        let resource = iam_resource(
            &account,
            "delegation",
            &format!("{}__{}", subject_path(&subject), subject_path(&actor)),
        )?;
        let decision_id = self.authorize(context, "DelegateObo", &resource).await?;
        let grantor = subject.clone();
        let stored = self.apply_store(
            key,
            &fingerprint,
            expected_revision,
            "Iam.DelegateObo",
            grantor.clone(),
            account.clone(),
            Some(decision_id),
            move |data: &mut IamData| {
                let (groups_now, attributes_now) =
                    check_parties_active(data, &account, &subject, &actor)?;
                let id = DelegationId::new(format!("del-{}", uuid::Uuid::new_v4().simple()))
                    .map_err(|error| AdminError::InvalidInput(error.to_string()))?;
                let record = DelegationRecord {
                    id: id.clone(),
                    account: account.clone(),
                    actor: actor.clone(),
                    subject: subject.clone(),
                    grantor: grantor.clone(),
                    audience: audience.clone(),
                    boundary: grant.clone(),
                    subject_external_identity: subject_external.clone(),
                    login_session_id: login_session_id.clone(),
                    groups_snapshot: groups_now,
                    attributes_snapshot: attributes_now,
                    issued_at_secs: now_secs,
                    expires_at_secs,
                    revoked: false,
                };
                data.delegations.insert(id.clone(), record);
                Ok(id.as_str().to_string())
            },
        )?;
        let id = DelegationId::new(stored.result.clone())
            .map_err(|_| AdminError::InvalidState("stored delegation id is corrupt".to_string()))?;
        let record = self
            .store
            .delegation(&id)
            .ok_or_else(|| AdminError::InvalidState("stored delegation is missing".to_string()))?;
        Ok(DelegatedObo {
            mutation: stored,
            record,
        })
    }

    /// Withdraw one delegation (`iam/RevokeDelegation`). Immediate:
    /// the next validation denies under every profile. The
    /// delegated actor itself cannot reach this through a delegated
    /// context (AC#4 guard in `authorize`); the grantor — or an
    /// administrator the gate permits — revokes with their own
    /// plain context.
    pub async fn revoke_delegation(
        &self,
        context: &VerifiedContext,
        key: IdempotencyKey,
        expected_revision: u64,
        id: &DelegationId,
    ) -> Result<StoredMutation, AdminError> {
        let fingerprint = format!(
            "revoke_delegation|{}|{}|{}",
            context.principal().subject().as_str(),
            context.account().as_str(),
            id.as_str()
        );
        if let Some(stored) = self.replay(&key, &fingerprint)? {
            return Ok(stored);
        }
        let record = self
            .store
            .delegation(id)
            .ok_or_else(|| AdminError::DelegationNotFound(id.as_str().to_string()))?;
        if record.account != *context.account() {
            return Err(AdminError::WrongAccount);
        }
        let resource = iam_resource(
            context.account(),
            "delegation",
            &format!(
                "{}__{}",
                subject_path(&record.subject),
                subject_path(&record.actor)
            ),
        )?;
        let decision_id = self
            .authorize(context, "RevokeDelegation", &resource)
            .await?;
        let id = id.clone();
        self.apply_store(
            key,
            &fingerprint,
            expected_revision,
            "Iam.RevokeDelegation",
            context.principal().subject().clone(),
            context.account().clone(),
            Some(decision_id),
            move |data: &mut IamData| {
                let record = data
                    .delegations
                    .get_mut(&id)
                    .ok_or_else(|| AdminError::DelegationNotFound(id.as_str().to_string()))?;
                if record.revoked {
                    return Err(AdminError::InvalidState(
                        "delegation is already revoked".to_string(),
                    ));
                }
                record.revoked = true;
                Ok(id.as_str().to_string())
            },
        )
    }

    /// Validate one delegation for the actor the caller proved
    /// with its own credential (`actor_principal`) and one exact
    /// `audience`. The commitment is authoritative on every
    /// presentation: unknown id, actor/audience mismatch, explicit
    /// revocation, expiry, or a subject whose link/identity no
    /// longer resolves all deny, distinctly.
    pub fn validate_delegation(
        &self,
        id: &DelegationId,
        actor_principal: &PrincipalId,
        audience: &str,
        now_secs: i64,
    ) -> Result<ValidatedDelegation, DelegationError> {
        let record = self.store.delegation(id).ok_or(DelegationError::Unknown)?;
        if record.actor != *actor_principal {
            return Err(DelegationError::WrongActor);
        }
        if record.audience != audience {
            return Err(DelegationError::WrongAudience);
        }
        if record.revoked {
            return Err(DelegationError::Revoked("explicitly revoked".to_string()));
        }
        if now_secs >= record.expires_at_secs {
            return Err(DelegationError::Expired);
        }
        let external = &record.subject_external_identity;
        let linked = self
            .store
            .linked_subject(external.issuer(), external.subject());
        if linked.as_ref() != Some(&record.subject) {
            return Err(DelegationError::Revoked(
                "subject link no longer resolves".to_string(),
            ));
        }
        let identity = self.store.identity(&record.subject);
        match &identity {
            Some(view) if view.status == IdentityStatus::Active => {}
            _ => {
                return Err(DelegationError::Revoked(
                    "subject identity is not active".to_string(),
                ));
            }
        }
        let groups = self.store.groups_of(&record.account, &record.subject);
        let attributes = identity.map(|view| view.attributes).unwrap_or_default();
        Ok(ValidatedDelegation {
            record,
            groups,
            attributes,
        })
    }
}
