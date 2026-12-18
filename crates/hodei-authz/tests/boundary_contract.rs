//! Pure boundary contract (PROP-I-08, CTR-14): intersection only ever
//! reduces authority, an empty boundary allows nothing, and the
//! bounded composition denies outside pairs without consulting the
//! inner evaluator. Runs in every feature profile (core types only).

use std::sync::Arc;

use hodei_authz::hodei_hrn::Hrn;
use hodei_authz::{
    AccountId, ActionId, AuthorityBoundary, AuthorizationOutcome, AuthorizationRequest, Authorizer,
    BoundaryError, BoundedAuthorizer, Credentials, DenyReason, PrincipalClaims, PrincipalId,
    ResourceRef,
};

fn action(service: &str, name: &str) -> ActionId {
    ActionId::new(service, name).unwrap()
}

fn hrn(value: &str) -> Hrn {
    value.parse().unwrap()
}

fn boundary() -> AuthorityBoundary {
    AuthorityBoundary::new(
        [
            action("artifacts", "ReadRepository"),
            action("artifacts", "DeleteRepository"),
        ],
        ["hrn:hodei:artifacts:eu:acme:repository/"],
    )
    .unwrap()
}

#[test]
fn allows_only_enumerated_actions_under_declared_prefixes() {
    let boundary = boundary();
    let read = action("artifacts", "ReadRepository");
    let release = hrn("hrn:hodei:artifacts:eu:acme:repository/releases");
    // The HRN display form is the canonical string the prefixes match.
    assert_eq!(
        release.to_string(),
        "hrn:hodei:artifacts:eu:acme:repository/releases"
    );
    assert!(boundary.allows(&read, &release));
    // Action outside the enumeration.
    assert!(!boundary.allows(&action("artifacts", "PromoteRepository"), &release));
    // Resource outside every declared prefix.
    assert!(!boundary.allows(
        &read,
        &hrn("hrn:hodei:artifacts:eu:acme:repositoryx/releases")
    ));
    assert!(!boundary.allows(&read, &hrn("hrn:hodei:artifacts:eu:acme:bucket/releases")));
    assert!(!boundary.allows(
        &read,
        &hrn("hrn:hodei:artifacts:eu:other:repository/releases")
    ));
    // Empty boundary: no pair at all (fail-closed, never "unbounded").
    let empty = AuthorityBoundary::empty();
    assert!(empty.is_empty());
    assert!(!empty.allows(&read, &release));
    // An empty resource prefix is refused at construction: it would
    // silently match every resource.
    assert_eq!(
        AuthorityBoundary::new([read.clone()], [""]),
        Err(BoundaryError::EmptyResourcePrefix)
    );
}

#[test]
fn intersection_can_only_reduce_never_widen() {
    let ceiling = boundary();
    // A session boundary trying to widen both dimensions: an extra
    // action and a broader resource prefix.
    let requested = AuthorityBoundary::new(
        [
            action("artifacts", "ReadRepository"),
            action("artifacts", "DeleteRepository"),
            action("artifacts", "PromoteRepository"),
        ],
        ["hrn:hodei:artifacts:eu:acme:"],
    )
    .unwrap();
    let effective = ceiling.intersect(&requested);
    assert_eq!(
        effective,
        requested.intersect(&ceiling),
        "intersection is symmetric"
    );
    // The extra action is gone; the broader prefix collapsed to the ceiling's.
    assert!(
        !effective
            .actions()
            .contains(&action("artifacts", "PromoteRepository").to_cedar_uid())
    );
    assert_eq!(
        effective.resource_prefixes(),
        ceiling.resource_prefixes(),
        "the narrower prefix wins"
    );
    let release = hrn("hrn:hodei:artifacts:eu:acme:repository/releases");
    assert!(effective.allows(&action("artifacts", "ReadRepository"), &release));
    assert!(!effective.allows(&action("artifacts", "PromoteRepository"), &release));

    // A narrower session scope narrows further.
    let narrow = AuthorityBoundary::new(
        [action("artifacts", "ReadRepository")],
        ["hrn:hodei:artifacts:eu:acme:repository/releases"],
    )
    .unwrap();
    let effective = ceiling.intersect(&narrow);
    assert_eq!(effective.resource_prefixes(), narrow.resource_prefixes());
    assert!(!effective.allows(
        &action("artifacts", "DeleteRepository"),
        &hrn("hrn:hodei:artifacts:eu:acme:repository/other")
    ));

    // Disjoint sides intersect to nothing, which allows nothing.
    let disjoint = AuthorityBoundary::new(
        [action("artifacts", "ReadRepository")],
        ["hrn:hodei:artifacts:eu:acme:bucket/"],
    )
    .unwrap();
    let effective = ceiling.intersect(&disjoint);
    assert!(effective.is_empty());
    assert!(!effective.allows(&action("artifacts", "ReadRepository"), &release));
}

/// Inner evaluator that permits everything: the boundary alone must
/// still deny outside pairs without the permit ever surfacing.
struct Permissive;

impl Authorizer for Permissive {
    fn decide(&self, _request: &AuthorizationRequest) -> AuthorizationOutcome {
        AuthorizationOutcome::Permit
    }
}

fn request(action: ActionId, resource: &str) -> AuthorizationRequest {
    let claims = PrincipalClaims::new(
        PrincipalId::new("hrn:hodei:iam::acme:User/bob").unwrap(),
        AccountId::new("acme").unwrap(),
    );
    let authenticator = FixedAuthenticator(claims);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let principal = runtime
        .block_on(hodei_authz::verify_principal(
            &authenticator,
            &Credentials::bearer("x"),
        ))
        .unwrap();
    AuthorizationRequest::new(
        hodei_authz::VerifiedContext::from_principal(principal),
        action,
        ResourceRef::new(hrn(resource)).unwrap(),
    )
}

struct FixedAuthenticator(PrincipalClaims);

#[async_trait::async_trait]
impl hodei_authz::PrincipalAuthenticator for FixedAuthenticator {
    async fn authenticate(
        &self,
        _credentials: &Credentials,
    ) -> Result<PrincipalClaims, hodei_authz::AuthenticationError> {
        Ok(self.0.clone())
    }
}

#[test]
fn bounded_authorizer_denies_outside_without_consulting_inner() {
    let bounded = BoundedAuthorizer::new(Arc::new(Permissive), boundary());
    let inside = request(
        action("artifacts", "ReadRepository"),
        "hrn:hodei:artifacts:eu:acme:repository/releases",
    );
    assert_eq!(bounded.decide(&inside), AuthorizationOutcome::Permit);

    let outside_action = request(
        action("artifacts", "PromoteRepository"),
        "hrn:hodei:artifacts:eu:acme:repository/releases",
    );
    assert_eq!(
        bounded.decide(&outside_action),
        AuthorizationOutcome::deny(DenyReason::Other(
            hodei_authz::boundary::BOUNDARY_DENY_REASON.to_string()
        ))
    );

    let outside_resource = request(
        action("artifacts", "ReadRepository"),
        "hrn:hodei:artifacts:eu:acme:bucket/releases",
    );
    assert!(!bounded.decide(&outside_resource).allows_access());

    // An empty boundary denies even what the inner evaluator permits.
    let sealed = BoundedAuthorizer::new(Arc::new(Permissive), AuthorityBoundary::empty());
    assert!(!sealed.decide(&inside).allows_access());
}
