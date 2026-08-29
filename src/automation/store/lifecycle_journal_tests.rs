use std::{fmt::Debug, str::FromStr};

use tempfile::TempDir;

use crate::{
    automation::{
        contracts::{
            CallerSubject, ClientRequestId, HostIdentity, IdentityLeaseRequest,
            IdentityLeaseResponse, LeaseId, UtcTimestamp,
        },
        store::{RecoveringStore, ServiceStartEvidence},
    },
    config::AppPaths,
};

use super::*;

fn parsed<T>(value: &str) -> T
where
    T: FromStr,
    T::Err: Debug,
{
    value
        .parse()
        .unwrap_or_else(|error| panic!("parse {value}: {error:?}"))
}

fn stamp(value: &str) -> UtcTimestamp {
    parsed(value)
}

fn requested_lease(
    ready: &mut crate::automation::store::ReadyStore,
    profile: &crate::automation::store::test_support::TestAutomationProfile,
    client_request_id: &str,
    monotonic: u128,
) -> (
    ClientRequestId,
    LeaseId,
    IdentityLeaseResponse,
    CallerSubject,
    HostIdentity,
    u64,
) {
    let mut request: IdentityLeaseRequest = serde_json::from_str(include_str!(
        "../../../schemas/examples/identity-lease-request.v1.json"
    ))
    .unwrap_or_else(|error| panic!("request fixture: {error}"));
    request.work_order_authorization.not_before = stamp("2026-08-22T09:00:00Z");
    request.work_order_authorization.expires_at = stamp("2026-08-23T14:00:00Z");
    let client_request_id: ClientRequestId = parsed(client_request_id);
    request.client_request_id = client_request_id.clone();
    request.work_order_authorization.client_request_id = client_request_id.clone();
    profile.bind_request(&mut request);
    let caller: CallerSubject = parsed("caller:local-controller");
    let host: HostIdentity = parsed("host:runner-01");
    let issuance = crate::automation::lease::ClockSample::new(
        stamp("2026-08-22T10:00:02Z"),
        crate::automation::lease::MonotonicMoment::from_nanoseconds(monotonic),
        ready.service_clock_generation(),
    );
    let begun = ready
        .begin_acquire(&request, &caller, &host, &issuance)
        .unwrap_or_else(|error| panic!("begin: {error:?}"));
    (
        client_request_id,
        begun.outcome().lease_id().clone(),
        begun.outcome().response().clone(),
        caller,
        host,
        begun.row_version(),
    )
}

fn store_fixture() -> (
    TempDir,
    crate::automation::store::ReadyStore,
    crate::automation::store::test_support::TestAutomationProfile,
) {
    let temporary = TempDir::new().unwrap_or_else(|error| panic!("tempdir: {error}"));
    let root = temporary
        .path()
        .canonicalize()
        .unwrap_or_else(|error| panic!("canonical tempdir: {error}"));
    let paths = AppPaths::for_root(root.join("ctxlane"));
    let profile = crate::automation::store::test_support::TestAutomationProfile::install(&paths);
    let ready = RecoveringStore::open(
        &paths,
        &profile.installation,
        &stamp("2026-08-22T10:00:00Z"),
        ServiceStartEvidence::test_fixture(),
    )
    .unwrap_or_else(|error| panic!("open: {error:?}"))
    .into_ready(&stamp("2026-08-22T10:00:01Z"))
    .unwrap_or_else(|error| panic!("ready: {error:?}"));
    (temporary, ready, profile)
}

#[test]
fn operation_names_and_reasons_are_closed() {
    assert_eq!(LifecycleOperation::Renew.wire_name(), "lease-renew");
    assert_eq!(LifecycleOperation::Revoke.wire_name(), "lease-revoke");
    assert_eq!(LifecycleOperation::Close.wire_name(), "lease-close");
    assert!(validate_reason(LifecycleOperation::Renew, None).is_ok());
    assert!(validate_reason(LifecycleOperation::Renew, Some(LeaseReasonCode::Completed)).is_err());
    assert!(validate_reason(LifecycleOperation::Close, Some(LeaseReasonCode::Completed)).is_ok());
    assert!(validate_reason(LifecycleOperation::Close, None).is_err());
}

#[test]
fn pending_operations_refuse_recovery_and_committed_retries_replay_exactly() {
    let (_temporary, mut ready, profile) = store_fixture();
    let (client_request_id, lease_id, response, caller, host, row_version) =
        requested_lease(&mut ready, &profile, "req_01ARZ3NDEKTSV4RRFFQ69G5FA1", 100);
    let reserved_at = stamp("2026-08-22T10:00:03Z");
    let retention_until = stamp("2026-08-23T14:00:00Z");
    let admission = ready
        .reserve_lifecycle_operation(
            LifecycleOperation::Renew,
            &client_request_id,
            &lease_id,
            &caller,
            &host,
            None,
            &reserved_at,
            &retention_until,
        )
        .unwrap_or_else(|error| panic!("reserve: {error:?}"));
    let reservation = match admission {
        LifecycleOperationAdmission::Fresh(reservation) => reservation,
        LifecycleOperationAdmission::Replay(_) => panic!("first admission replayed"),
    };
    assert!(matches!(
        ready.reserve_lifecycle_operation(
            LifecycleOperation::Renew,
            &client_request_id,
            &lease_id,
            &caller,
            &host,
            None,
            &reserved_at,
            &retention_until,
        ),
        Err(StoreError::RecoveryRequired)
    ));
    let committed = ready
        .complete_lifecycle_operation(&reservation, &response, None, row_version)
        .unwrap_or_else(|error| panic!("complete: {error:?}"));
    assert!(!committed.replayed());
    assert_eq!(committed.response, response);
    assert!(committed.lease_view().is_ok());
    assert_eq!(
        ready
            .test_connection()
            .query_row("SELECT state FROM lifecycle_operation_journal", [], |row| {
                row.get::<_, String>(0)
            },)
            .unwrap_or_else(|error| panic!("journal state: {error}")),
        "COMMITTED"
    );
    let replay = ready
        .reserve_lifecycle_operation(
            LifecycleOperation::Renew,
            &client_request_id,
            &lease_id,
            &caller,
            &host,
            None,
            &reserved_at,
            &retention_until,
        )
        .unwrap_or_else(|error| panic!("replay: {error:?}"));
    let LifecycleOperationAdmission::Replay(replay) = replay else {
        panic!("committed operation did not replay");
    };
    assert!(replay.replayed());
    assert_eq!(replay.response, response);
    assert!(replay.lease_view().is_ok());
}

#[test]
fn operation_key_conflicts_when_lease_binding_changes() {
    let (_temporary, mut ready, profile) = store_fixture();
    let (client_request_id, lease_id, response, caller, host, row_version) =
        requested_lease(&mut ready, &profile, "req_01ARZ3NDEKTSV4RRFFQ69G5FA2", 100);
    let (_other_request, other_lease_id, _other_response, _other_caller, _other_host, _) =
        requested_lease(&mut ready, &profile, "req_01ARZ3NDEKTSV4RRFFQ69G5FA3", 200);
    let reserved_at = stamp("2026-08-22T10:00:03Z");
    let retention_until = stamp("2026-08-23T14:00:00Z");
    let admission = ready
        .reserve_lifecycle_operation(
            LifecycleOperation::Renew,
            &client_request_id,
            &lease_id,
            &caller,
            &host,
            None,
            &reserved_at,
            &retention_until,
        )
        .unwrap_or_else(|error| panic!("reserve: {error:?}"));
    let reservation = match admission {
        LifecycleOperationAdmission::Fresh(reservation) => reservation,
        LifecycleOperationAdmission::Replay(_) => panic!("first admission replayed"),
    };
    assert!(matches!(
        ready.reserve_lifecycle_operation(
            LifecycleOperation::Renew,
            &client_request_id,
            &other_lease_id,
            &caller,
            &host,
            None,
            &reserved_at,
            &retention_until,
        ),
        Err(StoreError::IdempotencyConflict)
    ));
    ready
        .complete_lifecycle_operation(&reservation, &response, None, row_version)
        .unwrap_or_else(|error| panic!("complete: {error:?}"));
}

#[test]
fn committed_receipt_binding_corruption_fails_closed() {
    let (_temporary, mut ready, profile) = store_fixture();
    let (client_request_id, lease_id, response, caller, host, row_version) =
        requested_lease(&mut ready, &profile, "req_01ARZ3NDEKTSV4RRFFQ69G5FA4", 100);
    let (_other_request, _other_lease_id, other_response, _other_caller, _other_host, _) =
        requested_lease(&mut ready, &profile, "req_01ARZ3NDEKTSV4RRFFQ69G5FA5", 200);
    let reserved_at = stamp("2026-08-22T10:00:03Z");
    let retention_until = stamp("2026-08-23T14:00:00Z");
    let admission = ready
        .reserve_lifecycle_operation(
            LifecycleOperation::Renew,
            &client_request_id,
            &lease_id,
            &caller,
            &host,
            None,
            &reserved_at,
            &retention_until,
        )
        .unwrap_or_else(|error| panic!("reserve: {error:?}"));
    let reservation = match admission {
        LifecycleOperationAdmission::Fresh(reservation) => reservation,
        LifecycleOperationAdmission::Replay(_) => panic!("first admission replayed"),
    };
    ready
        .complete_lifecycle_operation(&reservation, &response, None, row_version)
        .unwrap_or_else(|error| panic!("complete: {error:?}"));

    let corrupted = serde_json::to_vec(&other_response)
        .unwrap_or_else(|error| panic!("corrupted receipt JSON: {error}"));
    ready
        .test_connection()
        .execute(
            "UPDATE lifecycle_operation_journal SET outcome_json = ?1",
            [corrupted],
        )
        .unwrap_or_else(|error| panic!("corrupt journal: {error}"));
    assert!(matches!(
        ready.reserve_lifecycle_operation(
            LifecycleOperation::Renew,
            &client_request_id,
            &lease_id,
            &caller,
            &host,
            None,
            &reserved_at,
            &retention_until,
        ),
        Err(StoreError::IntegrityCheckFailed)
    ));
}
