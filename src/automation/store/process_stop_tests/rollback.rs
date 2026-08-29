use crate::automation::{
    contracts::IsolationClassification, policy::test_support::effective_policy,
};
use crate::model::AutomationConcurrencyMode;

use super::super::activation_lifecycle_tests::{Fixture, begin, caller, clock, host, resolution};
use super::super::process_heartbeat_tests::{
    prepare_and_get_token, record_running, record_starting,
};
use super::super::process_journal_types::ProcessStopDisposition;
use super::super::{AuthenticatedRequestControl, StoreError};

#[derive(Debug, Clone, PartialEq)]
struct RollbackSnapshot {
    lease_rv: i64,
    lease_next_seq: i64,
    session_rv: i64,
    process_rv: i64,
    process_state: String,
    stop_req_utc: Option<String>,
    audit_count: i64,
    detail_count: i64,
    capacity_held: i64,
}

fn snapshot_rollback(store: &super::super::ReadyStore, lease_id: &str) -> RollbackSnapshot {
    let (lease_rv, lease_seq) = store
        .test_connection()
        .query_row(
            "SELECT row_version, next_audit_sequence FROM leases WHERE lease_id = ?1",
            [lease_id],
            |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)),
        )
        .unwrap_or_else(|_| panic!("lease snapshot"));

    let session_rv: i64 = store
        .test_connection()
        .query_row(
            "SELECT row_version FROM lease_sessions WHERE lease_id = ?1",
            [lease_id],
            |row| row.get(0),
        )
        .unwrap_or_else(|_| panic!("session rv"));

    let (process_rv, process_state, stop_utc) = store
        .test_connection()
        .query_row(
            "SELECT row_version, state, stop_requested_at_utc FROM lease_processes WHERE lease_id = ?1",
            [lease_id],
            |row| Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?, row.get::<_, Option<String>>(2)?)),
        )
        .unwrap_or_else(|_| panic!("process snapshot"));

    let audit_count: i64 = store
        .test_connection()
        .query_row(
            "SELECT COUNT(*) FROM audit_events WHERE lease_id = ?1",
            [lease_id],
            |row| row.get(0),
        )
        .unwrap_or_else(|_| panic!("audit count"));

    let detail_count: i64 = store
        .test_connection()
        .query_row(
            "SELECT COUNT(*) FROM process_event_details WHERE lease_id = ?1",
            [lease_id],
            |row| row.get(0),
        )
        .unwrap_or_else(|_| panic!("detail count"));

    let capacity_held: i64 = store
        .test_connection()
        .query_row(
            "SELECT COUNT(*) FROM capacity_reservations WHERE lease_id = ?1 AND state = 'HELD'",
            [lease_id],
            |row| row.get(0),
        )
        .unwrap_or_else(|_| panic!("capacity held"));

    RollbackSnapshot {
        lease_rv,
        lease_next_seq: lease_seq,
        session_rv,
        process_rv,
        process_state,
        stop_req_utc: stop_utc,
        audit_count,
        detail_count,
        capacity_held,
    }
}

#[test]
fn lease_update_statement_abort_leaves_graph_unchanged_and_retry_succeeds() {
    let fixture = Fixture::new();
    let mut store = fixture.ready();
    let request = fixture.request("01ARZ3NDEKTSV4RRFFQ69G5RB1");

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
        "rb-001",
    );

    let mut starting = record_starting(&mut store, &mut prepared);
    let mut running = record_running(&mut store, &mut starting, &request);

    let before = snapshot_rollback(&store, lease_id.as_str());

    store
        .test_connection_mut()
        .execute_batch(
            "CREATE TEMP TRIGGER abort_lease_update BEFORE UPDATE ON leases
             BEGIN SELECT RAISE(ABORT, 'injected lease update failure'); END",
        )
        .unwrap_or_else(|_| panic!("create trigger"));

    let stop_clock = clock(&store, "2026-08-22T10:00:10Z", 105);
    let result = store.request_stop_running(
        &mut running,
        &ProcessStopDisposition::completed(),
        &stop_clock,
    );

    assert!(matches!(result, Err(StoreError::DatabaseUnavailable)));
    assert!(running.is_available());

    let after_abort = snapshot_rollback(&store, lease_id.as_str());
    assert_eq!(
        before, after_abort,
        "graph should be byte-identical after statement abort"
    );

    store
        .test_connection_mut()
        .execute("DROP TRIGGER abort_lease_update", [])
        .unwrap_or_else(|_| panic!("drop trigger"));

    let result_retry = store
        .request_stop_running(
            &mut running,
            &ProcessStopDisposition::completed(),
            &stop_clock,
        )
        .unwrap_or_else(|error| panic!("retry: {error:?}"));

    assert!(result_retry.is_available());

    let after_retry = snapshot_rollback(&store, lease_id.as_str());
    assert_ne!(
        before, after_retry,
        "graph should change after successful retry"
    );
    assert_eq!(after_retry.process_state, "STOPPING");
}

#[test]
fn session_update_statement_abort_leaves_graph_unchanged_and_retry_succeeds() {
    let fixture = Fixture::new();
    let mut store = fixture.ready();
    let request = fixture.request("01ARZ3NDEKTSV4RRFFQ69G5RB2");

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
        "rb-002",
    );

    let mut starting = record_starting(&mut store, &mut prepared);
    let mut running = record_running(&mut store, &mut starting, &request);

    let before = snapshot_rollback(&store, lease_id.as_str());

    store
        .test_connection_mut()
        .execute_batch(
            "CREATE TEMP TRIGGER abort_session_update BEFORE UPDATE ON lease_sessions
             BEGIN SELECT RAISE(ABORT, 'injected session update failure'); END",
        )
        .unwrap_or_else(|_| panic!("create trigger"));

    let stop_clock = clock(&store, "2026-08-22T10:00:11Z", 106);
    let result = store.request_stop_running(
        &mut running,
        &ProcessStopDisposition::completed(),
        &stop_clock,
    );

    assert!(matches!(result, Err(StoreError::DatabaseUnavailable)));
    assert!(running.is_available());

    let after_abort = snapshot_rollback(&store, lease_id.as_str());
    assert_eq!(
        before, after_abort,
        "graph byte-identical after session update abort"
    );

    store
        .test_connection_mut()
        .execute("DROP TRIGGER abort_session_update", [])
        .unwrap_or_else(|_| panic!("drop trigger"));

    let result_retry = store
        .request_stop_running(
            &mut running,
            &ProcessStopDisposition::completed(),
            &stop_clock,
        )
        .unwrap_or_else(|error| panic!("retry: {error:?}"));

    assert!(result_retry.is_available());

    let after_retry = snapshot_rollback(&store, lease_id.as_str());
    assert_ne!(before, after_retry);
}

#[test]
fn process_update_statement_abort_leaves_graph_unchanged_and_retry_succeeds() {
    let fixture = Fixture::new();
    let mut store = fixture.ready();
    let request = fixture.request("01ARZ3NDEKTSV4RRFFQ69G5RB3");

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
        "rb-003",
    );

    let mut starting = record_starting(&mut store, &mut prepared);
    let mut running = record_running(&mut store, &mut starting, &request);

    let before = snapshot_rollback(&store, lease_id.as_str());

    store
        .test_connection_mut()
        .execute_batch(
            "CREATE TEMP TRIGGER abort_process_update BEFORE UPDATE ON lease_processes
             BEGIN SELECT RAISE(ABORT, 'injected process update failure'); END",
        )
        .unwrap_or_else(|_| panic!("create trigger"));

    let stop_clock = clock(&store, "2026-08-22T10:00:12Z", 107);
    let result = store.request_stop_running(
        &mut running,
        &ProcessStopDisposition::completed(),
        &stop_clock,
    );

    assert!(matches!(result, Err(StoreError::DatabaseUnavailable)));
    assert!(running.is_available());

    let after_abort = snapshot_rollback(&store, lease_id.as_str());
    assert_eq!(
        before, after_abort,
        "graph byte-identical after process update abort"
    );

    store
        .test_connection_mut()
        .execute("DROP TRIGGER abort_process_update", [])
        .unwrap_or_else(|_| panic!("drop trigger"));

    let result_retry = store
        .request_stop_running(
            &mut running,
            &ProcessStopDisposition::completed(),
            &stop_clock,
        )
        .unwrap_or_else(|error| panic!("retry: {error:?}"));

    assert!(result_retry.is_available());

    let after_retry = snapshot_rollback(&store, lease_id.as_str());
    assert_ne!(before, after_retry);
}

#[test]
fn terminal_audit_insert_statement_abort_leaves_graph_unchanged_and_retry_succeeds() {
    let fixture = Fixture::new();
    let mut store = fixture.ready();
    let request = fixture.request("01ARZ3NDEKTSV4RRFFQ69G5RB4");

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
        "rb-004",
    );

    let mut starting = record_starting(&mut store, &mut prepared);
    let mut running = record_running(&mut store, &mut starting, &request);

    let before = snapshot_rollback(&store, lease_id.as_str());

    store
        .test_connection_mut()
        .execute_batch(
            "CREATE TEMP TRIGGER abort_audit_insert BEFORE INSERT ON audit_events
             WHEN NEW.event_type = 'lease.closed' BEGIN
             SELECT RAISE(ABORT, 'injected audit insert failure'); END",
        )
        .unwrap_or_else(|_| panic!("create trigger"));

    let stop_clock = clock(&store, "2026-08-22T10:00:13Z", 108);
    let result = store.request_stop_running(
        &mut running,
        &ProcessStopDisposition::completed(),
        &stop_clock,
    );

    assert!(matches!(result, Err(StoreError::DatabaseUnavailable)));
    assert!(running.is_available());

    let after_abort = snapshot_rollback(&store, lease_id.as_str());
    assert_eq!(
        before, after_abort,
        "graph byte-identical after audit insert abort"
    );

    store
        .test_connection_mut()
        .execute("DROP TRIGGER abort_audit_insert", [])
        .unwrap_or_else(|_| panic!("drop trigger"));

    let result_retry = store
        .request_stop_running(
            &mut running,
            &ProcessStopDisposition::completed(),
            &stop_clock,
        )
        .unwrap_or_else(|error| panic!("retry: {error:?}"));

    assert!(result_retry.is_available());

    let after_retry = snapshot_rollback(&store, lease_id.as_str());
    assert_ne!(before, after_retry);
}

#[test]
fn session_revision_insert_statement_abort_leaves_graph_unchanged_and_retry_succeeds() {
    let fixture = Fixture::new();
    let mut store = fixture.ready();
    let request = fixture.request("01ARZ3NDEKTSV4RRFFQ69G5RB5");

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
        "rb-005",
    );

    let mut starting = record_starting(&mut store, &mut prepared);
    let mut running = record_running(&mut store, &mut starting, &request);

    let before = snapshot_rollback(&store, lease_id.as_str());

    store
        .test_connection_mut()
        .execute_batch(
            "CREATE TEMP TRIGGER abort_session_rev BEFORE INSERT ON lease_session_revisions
             BEGIN SELECT RAISE(ABORT, 'injected session revision failure'); END",
        )
        .unwrap_or_else(|_| panic!("create trigger"));

    let stop_clock = clock(&store, "2026-08-22T10:00:14Z", 109);
    let result = store.request_stop_running(
        &mut running,
        &ProcessStopDisposition::completed(),
        &stop_clock,
    );

    assert!(matches!(result, Err(StoreError::DatabaseUnavailable)));
    assert!(running.is_available());

    let after_abort = snapshot_rollback(&store, lease_id.as_str());
    assert_eq!(
        before, after_abort,
        "graph byte-identical after session revision insert abort"
    );

    store
        .test_connection_mut()
        .execute("DROP TRIGGER abort_session_rev", [])
        .unwrap_or_else(|_| panic!("drop trigger"));

    let result_retry = store
        .request_stop_running(
            &mut running,
            &ProcessStopDisposition::completed(),
            &stop_clock,
        )
        .unwrap_or_else(|error| panic!("retry: {error:?}"));

    assert!(result_retry.is_available());

    let after_retry = snapshot_rollback(&store, lease_id.as_str());
    assert_ne!(before, after_retry);
}

#[test]
fn process_revision_insert_statement_abort_leaves_graph_unchanged_and_retry_succeeds() {
    let fixture = Fixture::new();
    let mut store = fixture.ready();
    let request = fixture.request("01ARZ3NDEKTSV4RRFFQ69G5RB6");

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
        "rb-006",
    );

    let mut starting = record_starting(&mut store, &mut prepared);
    let mut running = record_running(&mut store, &mut starting, &request);

    let before = snapshot_rollback(&store, lease_id.as_str());

    store
        .test_connection_mut()
        .execute_batch(
            "CREATE TEMP TRIGGER abort_process_rev BEFORE INSERT ON lease_process_revisions
             BEGIN SELECT RAISE(ABORT, 'injected process revision failure'); END",
        )
        .unwrap_or_else(|_| panic!("create trigger"));

    let stop_clock = clock(&store, "2026-08-22T10:00:15Z", 110);
    let result = store.request_stop_running(
        &mut running,
        &ProcessStopDisposition::completed(),
        &stop_clock,
    );

    assert!(matches!(result, Err(StoreError::DatabaseUnavailable)));
    assert!(running.is_available());

    let after_abort = snapshot_rollback(&store, lease_id.as_str());
    assert_eq!(
        before, after_abort,
        "graph byte-identical after process revision insert abort"
    );

    store
        .test_connection_mut()
        .execute("DROP TRIGGER abort_process_rev", [])
        .unwrap_or_else(|_| panic!("drop trigger"));

    let result_retry = store
        .request_stop_running(
            &mut running,
            &ProcessStopDisposition::completed(),
            &stop_clock,
        )
        .unwrap_or_else(|error| panic!("retry: {error:?}"));

    assert!(result_retry.is_available());

    let after_retry = snapshot_rollback(&store, lease_id.as_str());
    assert_ne!(before, after_retry);
}
