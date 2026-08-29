use std::str::FromStr;

use crate::automation::{
    contracts::{IsolationClassification, Sha256Digest},
    policy::test_support::effective_policy,
};
use crate::model::AutomationConcurrencyMode;

use super::activation_lifecycle_tests::{Fixture, begin, caller, clock, host, resolution};
use super::process_heartbeat_tests::{prepare_and_get_token, record_running, record_starting};
use super::process_journal_types::{ProcessStopDisposition, RunningExecution};
use super::{AuthenticatedRequestControl, StoreError};

#[derive(Debug, Clone, PartialEq)]
struct GraphProjection {
    lease_status: String,
    lease_reason_code: Option<String>,
    lease_row_version: i64,
    lease_next_seq: i64,
    session_state: String,
    session_row_version: i64,
    process_state: String,
    process_row_version: i64,
    process_started_tuple: (Option<String>, Option<i64>, Option<i64>),
    process_heartbeat_tuple: (Option<String>, Option<i64>, Option<i64>),
    process_stop_requested_tuple: (Option<String>, Option<i64>, Option<i64>),
    process_ended_tuple: (Option<String>, Option<i64>, Option<i64>),
    process_exit_class: Option<String>,
    audit_event_count: i64,
    audit_latest_sequence: i64,
    event_detail_count: i64,
    capacity_held_count: i64,
}

fn project_graph(store: &super::ReadyStore, lease_id: &str) -> GraphProjection {
    let (lease_status, lease_reason, lease_rv, lease_seq) = store
        .test_connection()
        .query_row(
            "SELECT status, reason_code, row_version, next_audit_sequence FROM leases WHERE lease_id = ?1",
            [lease_id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, Option<String>>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, i64>(3)?,
                ))
            },
        )
        .unwrap_or_else(|_| panic!("lease query"));

    let (session_state, session_rv) = store
        .test_connection()
        .query_row(
            "SELECT state, row_version FROM lease_sessions WHERE lease_id = ?1",
            [lease_id],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)),
        )
        .unwrap_or_else(|_| panic!("session query"));

    let (
        process_state,
        process_rv,
        started_tuple,
        heartbeat_tuple,
        stop_req_tuple,
        ended_tuple,
        exit_class,
    ) = store
        .test_connection()
        .query_row(
            "SELECT state, row_version,
                    started_at_utc, started_at_seconds, started_at_nanos,
                    heartbeat_at_utc, heartbeat_at_seconds, heartbeat_at_nanos,
                    stop_requested_at_utc, stop_requested_at_seconds, stop_requested_at_nanos,
                    ended_at_utc, ended_at_seconds, ended_at_nanos,
                    exit_class
             FROM lease_processes WHERE lease_id = ?1",
            [lease_id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    (
                        row.get::<_, Option<String>>(2)?,
                        row.get::<_, Option<i64>>(3)?,
                        row.get::<_, Option<i64>>(4)?,
                    ),
                    (
                        row.get::<_, Option<String>>(5)?,
                        row.get::<_, Option<i64>>(6)?,
                        row.get::<_, Option<i64>>(7)?,
                    ),
                    (
                        row.get::<_, Option<String>>(8)?,
                        row.get::<_, Option<i64>>(9)?,
                        row.get::<_, Option<i64>>(10)?,
                    ),
                    (
                        row.get::<_, Option<String>>(11)?,
                        row.get::<_, Option<i64>>(12)?,
                        row.get::<_, Option<i64>>(13)?,
                    ),
                    row.get::<_, Option<String>>(14)?,
                ))
            },
        )
        .unwrap_or_else(|_| panic!("process query"));

    let audit_event_count: i64 = store
        .test_connection()
        .query_row(
            "SELECT COUNT(*) FROM audit_events WHERE lease_id = ?1",
            [lease_id],
            |row| row.get(0),
        )
        .unwrap_or_else(|_| panic!("audit count"));

    let audit_latest: i64 = store
        .test_connection()
        .query_row(
            "SELECT COALESCE(MAX(sequence), 0) FROM audit_events WHERE lease_id = ?1",
            [lease_id],
            |row| row.get(0),
        )
        .unwrap_or_else(|_| panic!("audit latest"));

    let event_detail_count: i64 = store
        .test_connection()
        .query_row(
            "SELECT COUNT(*) FROM process_event_details WHERE lease_id = ?1",
            [lease_id],
            |row| row.get(0),
        )
        .unwrap_or_else(|_| panic!("detail count"));

    let capacity_held_count: i64 = store
        .test_connection()
        .query_row(
            "SELECT COUNT(*) FROM capacity_reservations WHERE lease_id = ?1 AND state = 'HELD'",
            [lease_id],
            |row| row.get(0),
        )
        .unwrap_or_else(|_| panic!("capacity held"));

    GraphProjection {
        lease_status,
        lease_reason_code: lease_reason,
        lease_row_version: lease_rv,
        lease_next_seq: lease_seq,
        session_state,
        session_row_version: session_rv,
        process_state,
        process_row_version: process_rv,
        process_started_tuple: started_tuple,
        process_heartbeat_tuple: heartbeat_tuple,
        process_stop_requested_tuple: stop_req_tuple,
        process_ended_tuple: ended_tuple,
        process_exit_class: exit_class,
        audit_event_count,
        audit_latest_sequence: audit_latest,
        event_detail_count,
        capacity_held_count,
    }
}

fn read_stop_tuple(
    store: &super::ReadyStore,
    lease_id: &str,
) -> (Option<String>, Option<i64>, Option<i64>) {
    store
        .test_connection()
        .query_row(
            "SELECT stop_requested_at_utc, stop_requested_at_seconds, stop_requested_at_nanos FROM lease_processes WHERE lease_id = ?1",
            [lease_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap_or_else(|_| panic!("read stop tuple"))
}

fn validate_leases_transactional(store: &mut super::ReadyStore) {
    let transaction = store
        .test_connection_mut()
        .unchecked_transaction()
        .unwrap_or_else(|_| panic!("transaction"));
    super::load::validate_all_leases(&transaction).unwrap_or_else(|_| panic!("load validate"));
}

#[test]
fn starting_process_with_completed_disposition_closes_lease_and_stops_process() {
    let fixture = Fixture::new();
    let mut store = fixture.ready();
    let request = fixture.request("01ARZ3NDEKTSV4RRFFQ69G5ST1");
    let authenticated_caller = caller();
    let authenticated_host = host();

    let (lease_id, requested_version) = begin(&mut store, &request, 100);
    let policy = effective_policy(
        &request,
        &authenticated_caller,
        &authenticated_host,
        AutomationConcurrencyMode::Exclusive,
        IsolationClassification::CredentialIsolated,
        None,
        [3, 4, 5, 6],
    );

    let request_control = AuthenticatedRequestControl::new(
        &lease_id,
        requested_version,
        &authenticated_caller,
        &authenticated_host,
    );

    store
        .activate_requested(
            &request_control,
            &policy,
            resolution('1', IsolationClassification::CredentialIsolated),
            &clock(&store, "2026-08-22T10:00:03Z", 101),
        )
        .unwrap_or_else(|error| panic!("activate: {error:?}"));

    let active_version = requested_version + 1;
    let mut prepared = prepare_and_get_token(
        &mut store,
        lease_id.as_str(),
        active_version,
        &request,
        "stop-001",
    );

    let mut starting = record_starting(&mut store, &mut prepared);
    let before = project_graph(&store, lease_id.as_str());

    let stop_clock = clock(&store, "2026-08-22T10:00:06Z", 104);
    let result = store
        .request_stop_starting(
            &mut starting,
            &ProcessStopDisposition::completed(),
            &stop_clock,
        )
        .unwrap_or_else(|error| panic!("request_stop_starting: {error:?}"));

    assert_eq!(result.lease(), lease_id.as_str());
    assert_eq!(result.session(), starting.session());
    assert_eq!(result.process(), starting.process());
    assert!(result.is_available());

    let after = project_graph(&store, lease_id.as_str());

    assert_eq!(after.lease_status, "CLOSED");
    assert_eq!(after.lease_reason_code, Some("completed".to_string()));
    assert_eq!(
        after.lease_row_version,
        before.lease_row_version + 1,
        "lease rv should increment exactly once"
    );
    assert!(
        after.lease_next_seq > before.lease_next_seq,
        "audit sequence should advance"
    );

    assert_eq!(after.session_state, "CLOSING");
    assert_eq!(
        after.session_row_version,
        before.session_row_version + 1,
        "session rv should increment exactly once"
    );
    assert_eq!(after.process_state, "STOPPING");
    assert_eq!(
        after.process_row_version,
        before.process_row_version + 1,
        "process rv should increment exactly once"
    );
    assert_eq!(
        after.process_started_tuple,
        (None, None, None),
        "started tuple should remain NULL"
    );
    assert_eq!(
        after.process_stop_requested_tuple.0,
        Some("2026-08-22T10:00:06Z".to_string()),
        "stop_requested utc should be set"
    );
    assert!(
        after.process_stop_requested_tuple.1.is_some(),
        "stop_requested seconds should be set"
    );
    assert!(
        after.process_stop_requested_tuple.2.is_some(),
        "stop_requested nanos should be set"
    );
    assert_eq!(
        after.process_ended_tuple,
        (None, None, None),
        "ended tuple should remain NULL"
    );
    assert_eq!(
        after.process_exit_class, None,
        "exit_class should remain NULL"
    );

    assert_eq!(before.capacity_held_count, 4);
    assert_eq!(
        after.capacity_held_count, 4,
        "all capacity rows should remain HELD"
    );

    let (stop_utc, stop_seconds, stop_nanos) = read_stop_tuple(&store, lease_id.as_str());
    assert_eq!(stop_utc, Some("2026-08-22T10:00:06Z".to_string()));
    assert!(stop_seconds.is_some());
    assert!(stop_nanos.is_some());

    validate_leases_transactional(&mut store);
}

#[test]
fn terminalized_lease_can_record_stop_intent_for_held_process() {
    let fixture = Fixture::new();
    let mut store = fixture.ready();
    let request = fixture.request("01ARZ3NDEKTSV4RRFFQ69G5ST8");
    let authenticated_caller = caller();
    let authenticated_host = host();

    let (lease_id, requested_version) = begin(&mut store, &request, 100);
    let policy = effective_policy(
        &request,
        &authenticated_caller,
        &authenticated_host,
        AutomationConcurrencyMode::Exclusive,
        IsolationClassification::CredentialIsolated,
        None,
        [3, 4, 5, 6],
    );
    let request_control = AuthenticatedRequestControl::new(
        &lease_id,
        requested_version,
        &authenticated_caller,
        &authenticated_host,
    );
    store
        .activate_requested(
            &request_control,
            &policy,
            resolution('8', IsolationClassification::CredentialIsolated),
            &clock(&store, "2026-08-22T10:00:03Z", 101),
        )
        .unwrap_or_else(|error| panic!("activate: {error:?}"));

    let active_version = requested_version + 1;
    let mut prepared = prepare_and_get_token(
        &mut store,
        lease_id.as_str(),
        active_version,
        &request,
        "stop-008",
    );
    let mut starting = record_starting(&mut store, &mut prepared);
    let active_response = store
        .authenticated_response_for_lifecycle(&lease_id, &authenticated_caller, &authenticated_host)
        .unwrap_or_else(|error| panic!("active response: {error:?}"));
    let close_request_id = "close-terminal-process"
        .parse()
        .unwrap_or_else(|error| panic!("close request ID: {error}"));
    store
        .close_authenticated_lifecycle_bound(
            &close_request_id,
            &lease_id,
            &authenticated_caller,
            &authenticated_host,
            crate::automation::contracts::LeaseReasonCode::Completed,
            &active_response,
            &clock(&store, "2026-08-22T10:00:06Z", 104),
        )
        .unwrap_or_else(|error| panic!("close lifecycle: {error:?}"));

    let before_stop = project_graph(&store, lease_id.as_str());
    assert_eq!(before_stop.lease_status, "CLOSED");
    assert_eq!(before_stop.process_state, "STARTING");

    let stop = store
        .request_stop_starting(
            &mut starting,
            &ProcessStopDisposition::completed(),
            &clock(&store, "2026-08-22T10:00:07Z", 105),
        )
        .unwrap_or_else(|error| panic!("terminal stop intent: {error:?}"));
    assert!(stop.is_available());
    let after_stop = project_graph(&store, lease_id.as_str());
    assert_eq!(after_stop.lease_status, "CLOSED");
    assert_eq!(after_stop.lease_reason_code, Some("completed".to_owned()));
    assert_eq!(after_stop.process_state, "STOPPING");
    assert_eq!(
        after_stop.lease_row_version, before_stop.lease_row_version,
        "terminalization already advanced the lease CAS; stop must bind that exact row"
    );
    validate_leases_transactional(&mut store);
}

#[test]
fn running_process_with_service_recovery_disposition_revokes_lease_and_stops_process() {
    let fixture = Fixture::new();
    let mut store = fixture.ready();
    let request = fixture.request("01ARZ3NDEKTSV4RRFFQ69G5ST2");

    let (lease_id, requested_version) = begin(&mut store, &request, 100);
    let policy = effective_policy(
        &request,
        &caller(),
        &host(),
        AutomationConcurrencyMode::Exclusive,
        IsolationClassification::CredentialIsolated,
        None,
        [3, 4, 5, 6],
    );

    store
        .activate_requested(
            &AuthenticatedRequestControl::new(&lease_id, requested_version, &caller(), &host()),
            &policy,
            resolution('1', IsolationClassification::CredentialIsolated),
            &clock(&store, "2026-08-22T10:00:03Z", 101),
        )
        .unwrap_or_else(|error| panic!("activate: {error:?}"));

    let mut prepared = prepare_and_get_token(
        &mut store,
        lease_id.as_str(),
        requested_version + 1,
        &request,
        "stop-002",
    );

    let mut starting = record_starting(&mut store, &mut prepared);
    let mut running = record_running(&mut store, &mut starting, &request);

    let before = project_graph(&store, lease_id.as_str());

    let stop_clock = clock(&store, "2026-08-22T10:00:07Z", 105);
    let result = store
        .request_stop_running(
            &mut running,
            &ProcessStopDisposition::service_recovery(),
            &stop_clock,
        )
        .unwrap_or_else(|error| panic!("request_stop_running: {error:?}"));

    assert_eq!(result.lease(), lease_id.as_str());
    assert_eq!(result.session(), running.session());
    assert_eq!(result.process(), running.process());

    let after = project_graph(&store, lease_id.as_str());

    assert_eq!(
        after.lease_status, "REVOKED",
        "lease should be REVOKED for SERVICE_RECOVERY"
    );
    assert_eq!(
        after.lease_reason_code,
        Some("service-recovery".to_string())
    );
    assert_eq!(after.session_state, "CLOSING");
    assert_eq!(
        after.session_row_version,
        before.session_row_version + 1,
        "session rv should increment exactly once"
    );
    assert_eq!(after.process_state, "STOPPING");
    assert_eq!(
        after.process_row_version,
        before.process_row_version + 1,
        "process rv should increment exactly once"
    );

    assert!(
        after.process_started_tuple.0.is_some(),
        "heartbeat evidence preserved: started should be set"
    );
    assert!(
        after.process_heartbeat_tuple.0.is_some(),
        "heartbeat evidence preserved: heartbeat should be set"
    );

    assert_eq!(
        after.process_stop_requested_tuple.0,
        Some("2026-08-22T10:00:07Z".to_string()),
        "stop_requested utc should be set to request time"
    );
    assert_eq!(before.capacity_held_count, 4);
    assert_eq!(
        after.capacity_held_count, 4,
        "capacity reservation state unchanged"
    );

    validate_leases_transactional(&mut store);
}

#[test]
fn deadline_expiration_overrides_requested_stop_reason() {
    let fixture = Fixture::new();
    let mut store = fixture.ready();
    let request = fixture.request("01ARZ3NDEKTSV4RRFFQ69G5ST3");

    let (lease_id, requested_version) = begin(&mut store, &request, 100);
    let policy = effective_policy(
        &request,
        &caller(),
        &host(),
        AutomationConcurrencyMode::Exclusive,
        IsolationClassification::CredentialIsolated,
        None,
        [3, 4, 5, 6],
    );

    store
        .activate_requested(
            &AuthenticatedRequestControl::new(&lease_id, requested_version, &caller(), &host()),
            &policy,
            resolution('2', IsolationClassification::CredentialIsolated),
            &clock(&store, "2026-08-22T10:00:03Z", 101),
        )
        .unwrap_or_else(|error| panic!("activate: {error:?}"));

    let mut prepared = prepare_and_get_token(
        &mut store,
        lease_id.as_str(),
        requested_version + 1,
        &request,
        "stop-003",
    );

    let mut starting = record_starting(&mut store, &mut prepared);
    let mut running = record_running(&mut store, &mut starting, &request);

    let before = project_graph(&store, lease_id.as_str());

    let past_deadline_clock = clock(&store, "2026-08-24T10:00:07Z", 200);
    store
        .request_stop_running(
            &mut running,
            &ProcessStopDisposition::completed(),
            &past_deadline_clock,
        )
        .unwrap_or_else(|error| panic!("request_stop_running past deadline: {error:?}"));

    let after = project_graph(&store, lease_id.as_str());
    assert_eq!(after.lease_status, "EXPIRED");
    assert_eq!(
        after.lease_reason_code,
        Some("maximum-lifetime-reached".to_string()),
        "lease should be maximum-lifetime-reached due to deadline, not COMPLETED from disposition"
    );
    assert_eq!(after.session_state, "CLOSING");
    assert_eq!(after.process_state, "STOPPING");
    assert_eq!(before.capacity_held_count, 4);
    assert_eq!(after.capacity_held_count, 4);

    validate_leases_transactional(&mut store);
}

#[test]
fn stale_process_token_returns_concurrent_mutation_and_leaves_graph_intact() {
    let fixture = Fixture::new();
    let mut store = fixture.ready();
    let request = fixture.request("01ARZ3NDEKTSV4RRFFQ69G5ST4");

    let (lease_id, requested_version) = begin(&mut store, &request, 100);
    let policy = effective_policy(
        &request,
        &caller(),
        &host(),
        AutomationConcurrencyMode::Exclusive,
        IsolationClassification::CredentialIsolated,
        None,
        [3, 4, 5, 6],
    );

    store
        .activate_requested(
            &AuthenticatedRequestControl::new(&lease_id, requested_version, &caller(), &host()),
            &policy,
            resolution('3', IsolationClassification::CredentialIsolated),
            &clock(&store, "2026-08-22T10:00:03Z", 101),
        )
        .unwrap_or_else(|error| panic!("activate: {error:?}"));

    let mut prepared = prepare_and_get_token(
        &mut store,
        lease_id.as_str(),
        requested_version + 1,
        &request,
        "stop-004",
    );

    let mut starting = record_starting(&mut store, &mut prepared);
    let mut running = record_running(&mut store, &mut starting, &request);

    let initial_rv = running.process_row_version();

    let hb_clock = clock(&store, "2026-08-22T10:00:08Z", 106);
    let hb_evidence =
        crate::automation::store::process_journal_types::HarnessHeartbeatEvidence::new(
            Sha256Digest::from_str(
                "sha256:1111111111111111111111111111111111111111111111111111111111111111",
            )
            .unwrap_or_else(|_| panic!("digest")),
            running.observed_fencing_generation(),
        );

    store
        .record_heartbeat(&mut running, &hb_evidence, &hb_clock)
        .unwrap_or_else(|error| panic!("heartbeat: {error:?}"));

    assert_eq!(running.process_row_version(), initial_rv + 1);

    let mut stale = RunningExecution::new(
        running.lease().to_string(),
        running.session().to_string(),
        running.process().to_string(),
        running.execution_request().to_string(),
        running.committed_lease_row_version(),
        running.session_row_version(),
        initial_rv,
        running.observed_fencing_generation(),
        running.service_generation(),
    )
    .unwrap_or_else(|_| panic!("create stale running"));

    let before = project_graph(&store, lease_id.as_str());
    let stop_clock = clock(&store, "2026-08-22T10:00:09Z", 107);

    let result = store.request_stop_running(
        &mut stale,
        &ProcessStopDisposition::completed(),
        &stop_clock,
    );
    assert!(
        matches!(result, Err(StoreError::ConcurrentMutation)),
        "stale token should return ConcurrentMutation"
    );
    assert!(
        stale.is_available(),
        "stale token should remain available after ConcurrentMutation error"
    );

    let after = project_graph(&store, lease_id.as_str());
    assert_eq!(
        before, after,
        "full graph should be unchanged after stale token rejection"
    );

    let result_fresh = store
        .request_stop_running(
            &mut running,
            &ProcessStopDisposition::completed(),
            &stop_clock,
        )
        .unwrap_or_else(|error| panic!("fresh token stop should succeed: {error:?}"));
    assert!(result_fresh.is_available());

    validate_leases_transactional(&mut store);
}

#[test]
fn missing_profile_resource_guard_returns_recovery_required() {
    let fixture = Fixture::new();
    let mut store = fixture.ready();
    let request = fixture.request("01ARZ3NDEKTSV4RRFFQ69G5ST5");

    let (lease_id, requested_version) = begin(&mut store, &request, 100);
    let policy = effective_policy(
        &request,
        &caller(),
        &host(),
        AutomationConcurrencyMode::Exclusive,
        IsolationClassification::CredentialIsolated,
        None,
        [3, 4, 5, 6],
    );

    store
        .activate_requested(
            &AuthenticatedRequestControl::new(&lease_id, requested_version, &caller(), &host()),
            &policy,
            resolution('4', IsolationClassification::CredentialIsolated),
            &clock(&store, "2026-08-22T10:00:03Z", 101),
        )
        .unwrap_or_else(|error| panic!("activate: {error:?}"));

    let mut prepared = prepare_and_get_token(
        &mut store,
        lease_id.as_str(),
        requested_version + 1,
        &request,
        "stop-005",
    );

    let mut starting = record_starting(&mut store, &mut prepared);
    let mut running = record_running(&mut store, &mut starting, &request);

    let before = project_graph(&store, lease_id.as_str());

    store.core.release_resource(&lease_id);

    let stop_clock = clock(&store, "2026-08-22T10:00:10Z", 108);
    let result = store.request_stop_running(
        &mut running,
        &ProcessStopDisposition::completed(),
        &stop_clock,
    );

    assert!(
        matches!(result, Err(StoreError::RecoveryRequired)),
        "missing profile resource should return RecoveryRequired"
    );
    assert!(
        running.is_available(),
        "token should remain available after RecoveryRequired"
    );

    let after = project_graph(&store, lease_id.as_str());
    assert_eq!(
        before, after,
        "full graph should be unchanged after recovery guard rejection"
    );

    validate_leases_transactional(&mut store);
}

#[test]
fn commit_hook_failure_leaves_durability_uncertain_and_latches_cleanup() {
    let fixture = Fixture::new();
    let mut store = fixture.ready();
    let request = fixture.request("01ARZ3NDEKTSV4RRFFQ69G5ST6");

    let (lease_id, requested_version) = begin(&mut store, &request, 100);
    let policy = effective_policy(
        &request,
        &caller(),
        &host(),
        AutomationConcurrencyMode::Exclusive,
        IsolationClassification::CredentialIsolated,
        None,
        [3, 4, 5, 6],
    );

    store
        .activate_requested(
            &AuthenticatedRequestControl::new(&lease_id, requested_version, &caller(), &host()),
            &policy,
            resolution('5', IsolationClassification::CredentialIsolated),
            &clock(&store, "2026-08-22T10:00:03Z", 101),
        )
        .unwrap_or_else(|error| panic!("activate: {error:?}"));

    let mut prepared = prepare_and_get_token(
        &mut store,
        lease_id.as_str(),
        requested_version + 1,
        &request,
        "stop-006",
    );

    let mut starting = record_starting(&mut store, &mut prepared);
    let mut running = record_running(&mut store, &mut starting, &request);

    let before = project_graph(&store, lease_id.as_str());

    store
        .test_connection_mut()
        .commit_hook(Some(|| true))
        .unwrap_or_else(|_| panic!("set commit hook"));

    let stop_clock = clock(&store, "2026-08-22T10:00:11Z", 109);
    let result = store.request_stop_running(
        &mut running,
        &ProcessStopDisposition::completed(),
        &stop_clock,
    );

    assert!(
        matches!(result, Err(StoreError::DatabaseUnavailable)),
        "commit hook failure should return DatabaseUnavailable"
    );
    assert!(
        !running.is_available(),
        "token should be marked unavailable (commit_uncertain) after commit failure"
    );

    assert!(
        store.core.durability_uncertain,
        "durability_uncertain latch should be set after commit failure"
    );

    let after = project_graph(&store, lease_id.as_str());
    assert_eq!(after.capacity_held_count, before.capacity_held_count);
    assert_eq!(after.process_state, before.process_state);

    store
        .test_connection_mut()
        .commit_hook(None::<fn() -> bool>)
        .unwrap_or_else(|_| panic!("clear commit hook"));

    validate_leases_transactional(&mut store);
}

#[test]
fn regressed_monotonic_on_stop_from_running_is_invalid_request() {
    let fixture = Fixture::new();
    let mut store = fixture.ready();
    let request = fixture.request("01ARZ3NDEKTSV4RRFFQ69G5ST7");

    let (lease_id, requested_version) = begin(&mut store, &request, 100);
    let policy = effective_policy(
        &request,
        &caller(),
        &host(),
        AutomationConcurrencyMode::Exclusive,
        IsolationClassification::CredentialIsolated,
        None,
        [3, 4, 5, 6],
    );

    store
        .activate_requested(
            &AuthenticatedRequestControl::new(&lease_id, requested_version, &caller(), &host()),
            &policy,
            resolution('6', IsolationClassification::CredentialIsolated),
            &clock(&store, "2026-08-22T10:00:03Z", 101),
        )
        .unwrap_or_else(|error| panic!("activate: {error:?}"));

    let mut prepared = prepare_and_get_token(
        &mut store,
        lease_id.as_str(),
        requested_version + 1,
        &request,
        "stop-007",
    );

    let mut starting = record_starting(&mut store, &mut prepared);
    let mut running = record_running(&mut store, &mut starting, &request);

    let before = project_graph(&store, lease_id.as_str());

    let regressed_clock = clock(&store, "2026-08-22T10:00:12Z", 102);
    let result = store.request_stop_running(
        &mut running,
        &ProcessStopDisposition::completed(),
        &regressed_clock,
    );

    assert!(
        matches!(result, Err(StoreError::InvalidRequest)),
        "regressed monotonic should return InvalidRequest"
    );
    assert!(
        running.is_available(),
        "token should remain available after InvalidRequest"
    );

    let after = project_graph(&store, lease_id.as_str());
    assert_eq!(before, after, "graph unchanged after invalid monotonic");

    validate_leases_transactional(&mut store);
}

mod rollback;
