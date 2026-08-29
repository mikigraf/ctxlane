use super::activation_lifecycle_tests::{Fixture, begin, caller, clock, host, resolution, stamp};
use crate::automation::contracts::{
    CallerSubject, HostIdentity, IsolationClassification, LeaseId, LeaseReasonCode, LeaseStatus,
};
use crate::automation::{
    policy::test_support::effective_policy, store::AuthenticatedRequestControl,
};
use crate::model::AutomationConcurrencyMode;

#[test]
fn inspection_is_owner_scoped_and_capability_free() {
    let fixture = Fixture::new();
    let mut store = fixture.ready();
    let request = fixture.request("01ARZ3NDEKTSV4RRFFQ69G5FC1");
    let (lease_id, _) = begin(&mut store, &request, 100);

    let inspection = store
        .inspect_authenticated(&lease_id, &caller(), &host())
        .unwrap_or_else(|error| panic!("inspect: {error:?}"));
    assert_eq!(inspection.lease_id, lease_id);
    assert_eq!(inspection.status, LeaseStatus::Requested);
    assert_eq!(inspection.caller_subject, caller());
    assert_eq!(inspection.host_identity, host());

    let foreign_caller: CallerSubject = "caller:foreign-controller"
        .parse()
        .unwrap_or_else(|error| panic!("caller: {error:?}"));
    let foreign_host: HostIdentity = "host:foreign-runner"
        .parse()
        .unwrap_or_else(|error| panic!("host: {error:?}"));
    assert_eq!(
        store.inspect_authenticated(&lease_id, &foreign_caller, &host()),
        Err(crate::automation::store::StoreError::LeaseNotFound)
    );
    assert_eq!(
        store.inspect_authenticated(&lease_id, &caller(), &foreign_host),
        Err(crate::automation::store::StoreError::LeaseNotFound)
    );
}

#[test]
fn lifecycle_prepare_collapses_absent_and_foreign_probes() {
    let fixture = Fixture::new();
    let mut store = fixture.ready();
    let request = fixture.request("01ARZ3NDEKTSV4RRFFQ69G5FC2");
    let (lease_id, row_version) = begin(&mut store, &request, 100);

    let context = store
        .prepare_authenticated_lifecycle(&lease_id, &caller(), &host())
        .unwrap_or_else(|error| panic!("owner lifecycle context: {error:?}"));
    assert_eq!(context.lease_id(), &lease_id);
    assert_eq!(context.row_version(), row_version);
    assert_eq!(context.caller_subject(), &caller());
    assert_eq!(context.host_identity(), &host());

    let absent = LeaseId::parse("lease_0000000000000000000000000Z")
        .unwrap_or_else(|error| panic!("absent lease: {error}"));
    let foreign_caller: CallerSubject = "caller:foreign-controller"
        .parse()
        .unwrap_or_else(|error| panic!("foreign caller: {error:?}"));
    let foreign_host: HostIdentity = "host:foreign-runner"
        .parse()
        .unwrap_or_else(|error| panic!("foreign host: {error:?}"));
    let absent_result = store
        .prepare_authenticated_lifecycle(&absent, &caller(), &host())
        .map(|_| ());
    let foreign_caller_result = store
        .prepare_authenticated_lifecycle(&lease_id, &foreign_caller, &host())
        .map(|_| ());
    let foreign_host_result = store
        .prepare_authenticated_lifecycle(&lease_id, &caller(), &foreign_host)
        .map(|_| ());
    assert_eq!(absent_result, foreign_caller_result);
    assert_eq!(foreign_caller_result, foreign_host_result);
    assert_eq!(
        absent_result,
        Err(crate::automation::store::StoreError::LeaseNotFound)
    );
}

#[test]
fn close_facade_commits_and_replays_capability_free_receipt() {
    let fixture = Fixture::new();
    let mut store = fixture.ready();
    let request = fixture.request("01ARZ3NDEKTSV4RRFFQ69G5FC3");
    let (lease_id, row_version) = begin(&mut store, &request, 100);
    let caller = caller();
    let host = host();
    let policy = effective_policy(
        &request,
        &caller,
        &host,
        AutomationConcurrencyMode::Exclusive,
        IsolationClassification::CredentialIsolated,
        None,
        [3, 4, 5, 6],
    );
    let control = AuthenticatedRequestControl::new(&lease_id, row_version, &caller, &host);
    store
        .activate_requested(
            &control,
            &policy,
            resolution('1', IsolationClassification::CredentialIsolated),
            &clock(&store, "2026-08-22T10:00:03Z", 101),
        )
        .unwrap_or_else(|error| panic!("activate: {error:?}"));

    let first = store
        .close_authenticated_lifecycle(
            &request.client_request_id,
            &lease_id,
            &caller,
            &host,
            LeaseReasonCode::Completed,
            &clock(&store, "2026-08-22T10:00:04Z", 102),
        )
        .unwrap_or_else(|error| panic!("close: {error:?}"));
    assert!(!first.replayed());
    assert_eq!(first.error(), None);
    let view = first
        .lease_view()
        .unwrap_or_else(|error| panic!("close view: {error:?}"));
    assert_eq!(view.status, LeaseStatus::Closed);
    assert_eq!(view.reason_code, Some(LeaseReasonCode::Completed));
    assert!(view.refusal_code.is_none());
    assert_eq!(view.lease_id, lease_id);
    assert_eq!(
        store
            .test_connection()
            .query_row(
                "SELECT count(*) FROM lifecycle_operation_binding
                 WHERE client_request_id = ?1 AND operation = 'lease-close'",
                [request.client_request_id.as_str()],
                |row| row.get::<_, i64>(0),
            )
            .unwrap_or_else(|error| panic!("close binding: {error}")),
        1
    );

    let replay = store
        .close_authenticated_lifecycle(
            &request.client_request_id,
            &lease_id,
            &caller,
            &host,
            LeaseReasonCode::Completed,
            &clock(&store, "2026-08-22T10:00:05Z", 103),
        )
        .unwrap_or_else(|error| panic!("close replay: {error:?}"));
    assert!(replay.replayed());
    assert_eq!(replay.lease_view(), Ok(view));
    assert_eq!(
        store
            .test_connection()
            .query_row(
                "SELECT state FROM lifecycle_operation_journal WHERE client_request_id = ?1 AND operation = 'lease-close'",
                [request.client_request_id.as_str()],
                |row| row.get::<_, String>(0),
            )
            .unwrap_or_else(|error| panic!("journal state: {error}")),
        "COMMITTED"
    );
}

#[test]
fn revoke_facade_reports_domain_error_as_stable_replay() {
    let fixture = Fixture::new();
    let mut store = fixture.ready();
    let request = fixture.request("01ARZ3NDEKTSV4RRFFQ69G5FC4");
    let (lease_id, row_version) = begin(&mut store, &request, 100);
    let caller = caller();
    let host = host();
    let policy = effective_policy(
        &request,
        &caller,
        &host,
        AutomationConcurrencyMode::Exclusive,
        IsolationClassification::CredentialIsolated,
        None,
        [3, 4, 5, 6],
    );
    let control = AuthenticatedRequestControl::new(&lease_id, row_version, &caller, &host);
    store
        .activate_requested(
            &control,
            &policy,
            resolution('2', IsolationClassification::CredentialIsolated),
            &clock(&store, "2026-08-22T10:00:03Z", 101),
        )
        .unwrap_or_else(|error| panic!("activate: {error:?}"));
    let first = store
        .revoke_authenticated_lifecycle(
            &request.client_request_id,
            &lease_id,
            &caller,
            &host,
            &clock(&store, "2026-08-22T10:00:04Z", 102),
        )
        .unwrap_or_else(|error| panic!("revoke: {error:?}"));
    assert_eq!(first.error(), None);
    assert_eq!(
        first
            .lease_view()
            .unwrap_or_else(|error| panic!("revoke view: {error:?}"))
            .status,
        LeaseStatus::Revoked
    );
    let replay = store
        .revoke_authenticated_lifecycle(
            &request.client_request_id,
            &lease_id,
            &caller,
            &host,
            &clock(&store, "2026-08-22T10:00:05Z", 103),
        )
        .unwrap_or_else(|error| panic!("revoke replay: {error:?}"));
    assert!(replay.replayed());
    assert_eq!(replay.error(), None);

    // A changed close/revoke binding is rejected by the journal before any
    // second mutation is attempted.
    let changed = store
        .close_authenticated_lifecycle(
            &request.client_request_id,
            &lease_id,
            &caller,
            &host,
            LeaseReasonCode::WorkerFailed,
            &clock(&store, "2026-08-22T10:00:06Z", 104),
        )
        .unwrap_or_else(|error| panic!("close after revoke: {error:?}"));
    assert_eq!(
        changed.error().map(|error| error.code),
        Some(crate::automation::contracts::AutomationErrorCode::LeaseRevoked)
    );
    let changed_replay = store
        .close_authenticated_lifecycle(
            &request.client_request_id,
            &lease_id,
            &caller,
            &host,
            LeaseReasonCode::WorkerFailed,
            &clock(&store, "2026-08-22T10:00:07Z", 105),
        )
        .unwrap_or_else(|error| panic!("close error replay: {error:?}"));
    assert!(changed_replay.replayed());
    assert_eq!(changed_replay.error(), changed.error());
}

#[test]
fn renew_facade_rotates_fencing_and_replays_capability_free_view() {
    let fixture = Fixture::new();
    let mut store = fixture.ready();
    let request = fixture.request("01ARZ3NDEKTSV4RRFFQ69G5FC5");
    let (lease_id, row_version) = begin(&mut store, &request, 100);
    let caller = caller();
    let host = host();
    let policy = effective_policy(
        &request,
        &caller,
        &host,
        AutomationConcurrencyMode::Exclusive,
        IsolationClassification::CredentialIsolated,
        None,
        [3, 4, 5, 6],
    );
    let control = AuthenticatedRequestControl::new(&lease_id, row_version, &caller, &host);
    store
        .activate_requested(
            &control,
            &policy,
            resolution('5', IsolationClassification::CredentialIsolated),
            &clock(&store, "2026-08-22T10:00:03Z", 101),
        )
        .unwrap_or_else(|error| panic!("activate: {error:?}"));

    let first = store
        .renew_authenticated_lifecycle(
            &request.client_request_id,
            &lease_id,
            &caller,
            &host,
            &policy,
            &clock(&store, "2026-08-22T10:00:04Z", 102),
        )
        .unwrap_or_else(|error| panic!("renew: {error:?}"));
    assert!(!first.replayed());
    assert_eq!(first.error(), None);
    let view = first
        .lease_view()
        .unwrap_or_else(|error| panic!("renew view: {error:?}"));
    assert_eq!(view.status, LeaseStatus::Renewing);
    assert!(view.expires_at.is_some());
    assert!(view.maximum_expires_at.is_some());
    assert_eq!(
        store
            .test_connection()
            .query_row(
                "SELECT fencing_generation FROM leases WHERE lease_id = ?1",
                [lease_id.as_str()],
                |row| row.get::<_, i64>(0),
            )
            .unwrap_or_else(|error| panic!("fencing generation: {error}")),
        2
    );

    let replay = store
        .renew_authenticated_lifecycle(
            &request.client_request_id,
            &lease_id,
            &caller,
            &host,
            &policy,
            &clock(&store, "2026-08-22T10:00:05Z", 103),
        )
        .unwrap_or_else(|error| panic!("renew replay: {error:?}"));
    assert!(replay.replayed());
    assert_eq!(replay.lease_view(), Ok(view));
}

#[test]
fn renew_preflight_replays_after_current_policy_refusal() {
    let fixture = Fixture::new();
    let mut store = fixture.ready();
    let request = fixture.request("01ARZ3NDEKTSV4RRFFQ69G5FC9");
    let (lease_id, row_version) = begin(&mut store, &request, 100);
    let caller = caller();
    let host = host();
    let policy = effective_policy(
        &request,
        &caller,
        &host,
        AutomationConcurrencyMode::Exclusive,
        IsolationClassification::CredentialIsolated,
        None,
        [3, 4, 5, 6],
    );
    let control = AuthenticatedRequestControl::new(&lease_id, row_version, &caller, &host);
    store
        .activate_requested(
            &control,
            &policy,
            resolution('9', IsolationClassification::CredentialIsolated),
            &clock(&store, "2026-08-22T10:00:03Z", 101),
        )
        .unwrap_or_else(|error| panic!("activate: {error:?}"));

    let first = store
        .renew_authenticated_lifecycle(
            &request.client_request_id,
            &lease_id,
            &caller,
            &host,
            &policy,
            &clock(&store, "2026-08-22T10:00:04Z", 102),
        )
        .unwrap_or_else(|error| panic!("renew: {error:?}"));
    let first_view = first
        .lease_view()
        .unwrap_or_else(|error| panic!("renew view: {error:?}"));

    // Model a resolver/readiness refusal: the preflight is deliberately the
    // only path consulted, so a committed operation still returns its exact
    // capability-free receipt without mutating the lease again.
    let replay = store
        .preflight_lifecycle_operation(
            crate::automation::store::LifecycleOperation::Renew,
            &request.client_request_id,
            &lease_id,
            &caller,
            &host,
            None,
        )
        .unwrap_or_else(|error| panic!("renew preflight: {error:?}"))
        .unwrap_or_else(|| panic!("committed renewal must preflight as replay"));
    assert!(replay.replayed());
    assert_eq!(replay.error(), None);
    assert_eq!(replay.lease_view(), Ok(first_view));
    assert_eq!(
        store
            .test_connection()
            .query_row(
                "SELECT fencing_generation FROM leases WHERE lease_id = ?1",
                [lease_id.as_str()],
                |row| row.get::<_, i64>(0),
            )
            .unwrap_or_else(|error| panic!("fencing generation: {error}")),
        2
    );
}

#[test]
fn renew_journal_rejects_changed_lease_binding_and_policy_limit() {
    let fixture = Fixture::new();
    let mut store = fixture.ready();
    let caller = caller();
    let host = host();
    let request = fixture.request("01ARZ3NDEKTSV4RRFFQ69G5FC6");
    let (lease_id, row_version) = begin(&mut store, &request, 100);
    let policy = effective_policy(
        &request,
        &caller,
        &host,
        AutomationConcurrencyMode::Exclusive,
        IsolationClassification::CredentialIsolated,
        None,
        [3, 4, 5, 6],
    );
    let control = AuthenticatedRequestControl::new(&lease_id, row_version, &caller, &host);
    store
        .activate_requested(
            &control,
            &policy,
            resolution('6', IsolationClassification::CredentialIsolated),
            &clock(&store, "2026-08-22T10:00:03Z", 101),
        )
        .unwrap_or_else(|error| panic!("activate: {error:?}"));

    let first = store
        .renew_authenticated_lifecycle(
            &request.client_request_id,
            &lease_id,
            &caller,
            &host,
            &policy,
            &clock(&store, "2026-08-22T10:00:04Z", 102),
        )
        .unwrap_or_else(|error| panic!("renew: {error:?}"));
    assert_eq!(first.error(), None);

    let other_request = fixture.request("01ARZ3NDEKTSV4RRFFQ69G5FC7");
    let (other_lease, _other_row_version) = begin(&mut store, &other_request, 200);
    assert!(matches!(
        store.reserve_lifecycle_operation(
            crate::automation::store::LifecycleOperation::Renew,
            &request.client_request_id,
            &other_lease,
            &caller,
            &host,
            None,
            &stamp("2026-08-22T10:00:06Z"),
            &stamp("2026-08-23T14:00:00Z"),
        ),
        Err(crate::automation::store::StoreError::IdempotencyConflict)
    ));

    let renewed_row_version = u64::try_from(
        store
            .test_connection()
            .query_row(
                "SELECT row_version FROM leases WHERE lease_id = ?1",
                [lease_id.as_str()],
                |row| row.get::<_, i64>(0),
            )
            .unwrap_or_else(|error| panic!("renewed row version: {error}")),
    )
    .unwrap_or_else(|error| panic!("renewed row version must be positive: {error}"));
    let renew_control = super::activation_lifecycle_tests::control(&request, &caller, &host, 2);
    store
        .acknowledge_renewal(
            &lease_id,
            renewed_row_version,
            &renew_control,
            &clock(&store, "2026-08-22T10:00:06Z", 103),
        )
        .unwrap_or_else(|error| panic!("renewal acknowledgement: {error:?}"));

    let mut limited = policy;
    limited.requested_ttl_seconds = limited.maximum_ttl_seconds + 1;
    let refused = store
        .renew_authenticated_lifecycle(
            &"req_01ARZ3NDEKTSV4RRFFQ69G5FC8"
                .parse()
                .unwrap_or_else(|error| panic!("id: {error}")),
            &lease_id,
            &caller,
            &host,
            &limited,
            &clock(&store, "2026-08-22T10:00:07Z", 203),
        )
        .unwrap_or_else(|error| panic!("limited renewal: {error:?}"));
    assert_eq!(
        refused.error().map(|error| error.code),
        Some(crate::automation::contracts::AutomationErrorCode::InternalError)
    );
    assert_eq!(
        refused
            .lease_view()
            .unwrap_or_else(|error| panic!("limited view: {error:?}"))
            .status,
        LeaseStatus::Active
    );
}
