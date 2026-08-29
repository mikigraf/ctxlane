use crate::automation::{
    contracts::{IsolationClassification, LeaseReasonCode, LeaseStatus},
    policy::test_support::effective_policy,
    store::{
        AuthenticatedRequestControl, LifecycleOperation, LifecycleOperationAdmission,
        LifecycleOperationBinding,
    },
};

use super::activation_lifecycle_tests::{Fixture, begin, caller, clock, host, resolution, stamp};

#[test]
fn private_lifecycle_reservation_persists_binding_and_rejects_conflict() {
    let fixture = Fixture::new();
    let mut store = fixture.ready();
    let request = fixture.request("01ARZ3NDEKTSV4RRFFQ69G5FD1");
    let caller = caller();
    let host = host();
    let (lease_id, row_version) = begin(&mut store, &request, 100);
    let control = AuthenticatedRequestControl::new(&lease_id, row_version, &caller, &host);
    let activation = store
        .activate_requested(
            &control,
            &effective_policy(
                &request,
                &caller,
                &host,
                crate::model::AutomationConcurrencyMode::Exclusive,
                IsolationClassification::CredentialIsolated,
                None,
                [3, 4, 5, 6],
            ),
            resolution('1', IsolationClassification::CredentialIsolated),
            &clock(&store, "2026-08-22T10:00:03Z", 101),
        )
        .unwrap_or_else(|error| panic!("activation: {error:?}"));
    assert_eq!(
        activation
            .committed_response()
            .map(|response| response.status),
        Some(LeaseStatus::Active)
    );
    let response = activation
        .committed_response()
        .unwrap_or_else(|| panic!("active response"))
        .clone();
    let binding = LifecycleOperationBinding::from_response(&response)
        .unwrap_or_else(|error| panic!("binding: {error:?}"));
    let reserve_at = stamp("2026-08-22T10:00:04Z");
    let retain_until = stamp("2026-08-23T14:00:00Z");
    let first = store
        .reserve_lifecycle_operation_bound(
            LifecycleOperation::Close,
            &request.client_request_id,
            &lease_id,
            &caller,
            &host,
            Some(LeaseReasonCode::Completed),
            &reserve_at,
            &retain_until,
            &binding,
        )
        .unwrap_or_else(|error| panic!("reserve: {error:?}"));
    assert!(matches!(first, LifecycleOperationAdmission::Fresh(_)));
    let stored: (String, i64, String) = store
        .test_connection()
        .query_row(
            "SELECT execution_handle, fencing_generation, effective_policy_digest
             FROM lifecycle_operation_binding
             WHERE client_request_id = ?1 AND operation = 'lease-close'",
            [request.client_request_id.as_str()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap_or_else(|error| panic!("binding row: {error:?}"));
    assert_eq!(
        stored.0,
        response
            .execution_handle
            .as_ref()
            .unwrap_or_else(|| panic!("handle"))
            .as_str()
    );
    assert_eq!(stored.1, 1);
    assert_eq!(
        stored.2,
        response
            .effective_policy_digest
            .as_ref()
            .unwrap_or_else(|| panic!("digest"))
            .to_string()
    );
    assert!(
        store
            .test_connection()
            .execute(
                "UPDATE lifecycle_operation_binding
                 SET fencing_generation = 2
                 WHERE client_request_id = ?1 AND operation = 'lease-close'",
                [request.client_request_id.as_str()],
            )
            .is_err()
    );

    let mut changed_response = response;
    changed_response.execution_handle = Some(
        "exec_00000000000000000000000002"
            .parse()
            .unwrap_or_else(|error| panic!("changed handle: {error:?}")),
    );
    let changed_binding = LifecycleOperationBinding::from_response(&changed_response)
        .unwrap_or_else(|error| panic!("changed binding: {error:?}"));
    let conflict = store.reserve_lifecycle_operation_bound(
        LifecycleOperation::Close,
        &request.client_request_id,
        &lease_id,
        &caller,
        &host,
        Some(LeaseReasonCode::Completed),
        &reserve_at,
        &retain_until,
        &changed_binding,
    );
    assert!(matches!(
        conflict,
        Err(crate::automation::store::StoreError::IdempotencyConflict)
    ));
}
