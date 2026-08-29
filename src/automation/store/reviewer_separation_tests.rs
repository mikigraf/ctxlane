use crate::automation::{
    contracts::{IsolationClassification, LeaseStatus, RefusalCode},
    policy::test_support::effective_policy,
    store::AuthenticatedRequestControl,
};

use super::activation_lifecycle_tests::{
    Fixture, begin, caller, clock, host, resolution, reviewer_request,
};

#[test]
fn reviewer_without_implementer_is_refused_profile_not_ready() {
    let fixture = Fixture::new();
    let mut store = fixture.ready();
    let (profile_ref, profile_uid) = fixture.extra_profile("reviewer-missing");
    let request = reviewer_request(
        &fixture,
        "01ARZ3NDEKTSV4RRFFQ69G5FC1",
        profile_ref,
        profile_uid,
    );
    let (lease_id, row_version) = begin(&mut store, &request, 100);
    let caller = caller();
    let host = host();
    let policy = effective_policy(
        &request,
        &caller,
        &host,
        crate::model::AutomationConcurrencyMode::Exclusive,
        IsolationClassification::CredentialIsolated,
        None,
        [3, 4, 5, 6],
    );
    let control = AuthenticatedRequestControl::new(&lease_id, row_version, &caller, &host);
    let mutation = store
        .activate_requested_with_policy(
            &control,
            &policy,
            resolution('1', IsolationClassification::CredentialIsolated),
            &clock(&store, "2026-08-22T10:00:03Z", 101),
        )
        .unwrap_or_else(|error| panic!("reviewer refusal: {error:?}"));
    let response = mutation
        .committed_response()
        .unwrap_or_else(|| panic!("reviewer refusal response"));
    assert_eq!(response.status, LeaseStatus::Refused);
    assert_eq!(response.refusal_code, Some(RefusalCode::ProfileNotReady));
}

#[test]
fn reviewer_reusing_implementer_profile_is_refused_profile_not_ready() {
    let fixture = Fixture::new();
    let mut store = fixture.ready();
    let implementer = fixture.request("01ARZ3NDEKTSV4RRFFQ69G5FC2");
    let caller = caller();
    let host = host();
    let (implementer_id, implementer_version) = begin(&mut store, &implementer, 100);
    let implementer_control =
        AuthenticatedRequestControl::new(&implementer_id, implementer_version, &caller, &host);
    store
        .activate_requested_with_policy(
            &implementer_control,
            &effective_policy(
                &implementer,
                &caller,
                &host,
                crate::model::AutomationConcurrencyMode::Exclusive,
                IsolationClassification::CredentialIsolated,
                None,
                [3, 4, 5, 6],
            ),
            resolution('2', IsolationClassification::CredentialIsolated),
            &clock(&store, "2026-08-22T10:00:03Z", 101),
        )
        .unwrap_or_else(|error| panic!("implementer activation: {error:?}"));

    let reviewer = reviewer_request(
        &fixture,
        "01ARZ3NDEKTSV4RRFFQ69G5FC3",
        implementer.profile_ref.clone(),
        implementer.profile_uid.clone(),
    );
    let (reviewer_id, reviewer_version) = begin(&mut store, &reviewer, 200);
    let reviewer_control =
        AuthenticatedRequestControl::new(&reviewer_id, reviewer_version, &caller, &host);
    let mutation = store
        .activate_requested_with_policy(
            &reviewer_control,
            &effective_policy(
                &reviewer,
                &caller,
                &host,
                crate::model::AutomationConcurrencyMode::Exclusive,
                IsolationClassification::CredentialIsolated,
                None,
                [3, 4, 5, 6],
            ),
            resolution('3', IsolationClassification::CredentialIsolated),
            &clock(&store, "2026-08-22T10:00:04Z", 201),
        )
        .unwrap_or_else(|error| panic!("reviewer refusal: {error:?}"));
    assert_eq!(
        mutation
            .committed_response()
            .map(|response| response.status),
        Some(LeaseStatus::Refused)
    );
    assert_eq!(
        mutation
            .committed_response()
            .and_then(|response| response.refusal_code),
        Some(RefusalCode::ProfileNotReady)
    );
}

#[test]
fn reviewer_with_distinct_profile_can_activate_after_implementer() {
    let fixture = Fixture::new();
    let mut store = fixture.ready();
    let implementer = fixture.request("01ARZ3NDEKTSV4RRFFQ69G5FC4");
    let caller = caller();
    let host = host();
    let (implementer_id, implementer_version) = begin(&mut store, &implementer, 100);
    let implementer_control =
        AuthenticatedRequestControl::new(&implementer_id, implementer_version, &caller, &host);
    store
        .activate_requested_with_policy(
            &implementer_control,
            &effective_policy(
                &implementer,
                &caller,
                &host,
                crate::model::AutomationConcurrencyMode::Exclusive,
                IsolationClassification::CredentialIsolated,
                None,
                [3, 4, 5, 6],
            ),
            resolution('4', IsolationClassification::CredentialIsolated),
            &clock(&store, "2026-08-22T10:00:03Z", 101),
        )
        .unwrap_or_else(|error| panic!("implementer activation: {error:?}"));

    let (reviewer_profile_ref, reviewer_profile_uid) = fixture.extra_profile("reviewer-valid");
    let reviewer = reviewer_request(
        &fixture,
        "01ARZ3NDEKTSV4RRFFQ69G5FC5",
        reviewer_profile_ref,
        reviewer_profile_uid,
    );
    let (reviewer_id, reviewer_version) = begin(&mut store, &reviewer, 200);
    let reviewer_control =
        AuthenticatedRequestControl::new(&reviewer_id, reviewer_version, &caller, &host);
    let mut reviewer_resolution = resolution('5', IsolationClassification::CredentialIsolated);
    reviewer_resolution.principal_ref = "service-account:reviewer"
        .parse()
        .unwrap_or_else(|error| panic!("reviewer principal: {error:?}"));
    let mutation = store
        .activate_requested_with_policy(
            &reviewer_control,
            &effective_policy(
                &reviewer,
                &caller,
                &host,
                crate::model::AutomationConcurrencyMode::Exclusive,
                IsolationClassification::CredentialIsolated,
                None,
                [3, 4, 5, 6],
            ),
            reviewer_resolution,
            &clock(&store, "2026-08-22T10:00:04Z", 201),
        )
        .unwrap_or_else(|error| panic!("reviewer activation: {error:?}"));
    let response = mutation
        .committed_response()
        .unwrap_or_else(|| panic!("reviewer activation response"));
    assert_eq!(
        response.status,
        LeaseStatus::Active,
        "refusal={:?}",
        response.refusal_code
    );
}
