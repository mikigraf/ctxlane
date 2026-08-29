use std::str::FromStr;

use super::StoreError;
use crate::automation::{
    contracts::{IsolationClassification, Sha256Digest},
    lease::LeaseDomainError,
    policy::test_support::effective_policy,
};
use crate::model::{AutomationConcurrencyMode, SharedStateIsolationRequirement};

use super::activation_lifecycle_tests::{Fixture, begin, caller, clock, control, host, resolution};
use super::process_journal_types::{
    ExecutionConfigBinding, ExecutionPreparationInput, ExecutionPreparationOutcome,
    ExecutionRequestId, HarnessHandshakeEvidence, ProcessBirthEvidence, ProtocolVersion,
};
use super::{AuthenticatedRequestControl, ServiceStartEvidence};

fn validate_leases_transactional(store: &mut super::ReadyStore) {
    let transaction = store
        .test_connection_mut()
        .unchecked_transaction()
        .unwrap_or_else(|_| panic!("transaction"));
    super::load::validate_all_leases(&transaction).unwrap_or_else(|_| panic!("load validate"));
}

fn binding_with_digests(
    request_digest: &str,
    harness_digest: &str,
    config_digest: &str,
    protocol_digest: &str,
    protocol_version: &str,
) -> ExecutionConfigBinding {
    ExecutionConfigBinding::new(
        Sha256Digest::from_str(&format!("sha256:{request_digest}"))
            .unwrap_or_else(|_| panic!("parse request digest")),
        Sha256Digest::from_str(&format!("sha256:{harness_digest}"))
            .unwrap_or_else(|_| panic!("parse harness digest")),
        Sha256Digest::from_str(&format!("sha256:{config_digest}"))
            .unwrap_or_else(|_| panic!("parse config digest")),
        Sha256Digest::from_str(&format!("sha256:{protocol_digest}"))
            .unwrap_or_else(|_| panic!("parse protocol digest")),
        ProtocolVersion::parse(protocol_version)
            .unwrap_or_else(|_| panic!("parse protocol version")),
    )
}

fn prepare_and_get_token(
    store: &mut super::ReadyStore,
    lease_id: &str,
    active_version: u64,
    request: &crate::automation::contracts::IdentityLeaseRequest,
    exec_id: &str,
) -> super::process_journal_types::PreparedExecution {
    let authenticated_caller = caller();
    let authenticated_host = host();
    let policy = effective_policy(
        request,
        &authenticated_caller,
        &authenticated_host,
        AutomationConcurrencyMode::Exclusive,
        IsolationClassification::CredentialIsolated,
        None,
        [3, 4, 5, 6],
    );

    let lease_control = control(request, &authenticated_caller, &authenticated_host, 1);
    let clock_sample = clock(store, "2026-08-22T10:00:04Z", 102);
    let execution_request_id =
        ExecutionRequestId::parse(exec_id).unwrap_or_else(|_| panic!("exec id"));
    let binding = binding_with_digests(
        "a000000000000000000000000000000000000000000000000000000000000001",
        "b000000000000000000000000000000000000000000000000000000000000001",
        "c000000000000000000000000000000000000000000000000000000000000001",
        "d000000000000000000000000000000000000000000000000000000000000001",
        "v1.0",
    );

    let lease_id_parsed: crate::automation::contracts::LeaseId = lease_id
        .parse()
        .unwrap_or_else(|_| panic!("lease id parse"));

    let input = ExecutionPreparationInput::new(
        &lease_id_parsed,
        active_version,
        &lease_control,
        &policy,
        &clock_sample,
        &execution_request_id,
        &binding,
    )
    .unwrap_or_else(|_| panic!("input construction"));

    let result = store
        .prepare_execution(&input)
        .unwrap_or_else(|error| panic!("prepare_execution: {error:?}"));

    assert!(result.domain_result().is_ok());
    let outcome = result
        .into_domain_result()
        .unwrap_or_else(|_| panic!("expected ok outcome"));

    match outcome {
        ExecutionPreparationOutcome::Prepared(exec) => exec,
        ExecutionPreparationOutcome::AlreadyJournaled => {
            panic!("expected Prepared, got AlreadyJournaled")
        }
    }
}

fn record_starting(
    store: &mut super::ReadyStore,
    token: &mut super::process_journal_types::PreparedExecution,
) -> super::process_journal_types::StartingExecution {
    let evidence = ProcessBirthEvidence::new(
        1234_u64,
        &ServiceStartEvidence::test_fixture(),
        5678_u64,
        Sha256Digest::from_str(
            "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        )
        .unwrap_or_else(|_| panic!("exec digest")),
        0_u64,
        999_u64,
        Sha256Digest::from_str(
            "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        )
        .unwrap_or_else(|_| panic!("cgroup digest")),
    )
    .unwrap_or_else(|_| panic!("birth evidence"));

    store
        .record_starting(token, &evidence)
        .unwrap_or_else(|error| panic!("record_starting: {error:?}"))
}

#[test]
fn happy_starting_to_running_advances_all_versions_exactly() {
    let fixture = Fixture::new();
    let mut store = fixture.ready();
    let request = fixture.request("01ARZ3NDEKTSV4RRFFQ69G5RU1");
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

    let activated = store
        .activate_requested(
            &request_control,
            &policy,
            resolution('1', IsolationClassification::CredentialIsolated),
            &clock(&store, "2026-08-22T10:00:03Z", 101),
        )
        .unwrap_or_else(|error| panic!("activate: {error:?}"));
    assert!(activated.domain_result().is_ok());

    let active_version = requested_version + 1;
    let mut prepared = prepare_and_get_token(
        &mut store,
        lease_id.as_str(),
        active_version,
        &request,
        "run-001",
    );

    let lease_version_after_prepare: i64 = store
        .test_connection()
        .query_row(
            "SELECT row_version FROM leases WHERE lease_id = ?1",
            [lease_id.as_str()],
            |row| row.get(0),
        )
        .unwrap_or_else(|_| panic!("lease version after prepare"));

    let mut starting = record_starting(&mut store, &mut prepared);
    assert_eq!(
        starting.committed_lease_row_version(),
        u64::try_from(lease_version_after_prepare)
            .unwrap_or_else(|_| panic!("lease version overflow"))
    );
    assert_eq!(starting.process_row_version(), 2);

    let lease_control = control(&request, &authenticated_caller, &authenticated_host, 1);
    let clock_running = clock(&store, "2026-08-22T10:00:05Z", 103);
    let handshake = HarnessHandshakeEvidence::new(
        Sha256Digest::from_str(
            "sha256:1111111111111111111111111111111111111111111111111111111111111111",
        )
        .unwrap_or_else(|_| panic!("session binding digest")),
    );

    let result = store
        .record_running(
            &mut starting,
            &lease_control,
            &policy,
            &handshake,
            &clock_running,
        )
        .unwrap_or_else(|error| panic!("record_running: {error:?}"));

    assert!(result.domain_result().is_ok());
    let running = result
        .into_domain_result()
        .unwrap_or_else(|error| panic!("expected successful outcome: {error:?}"));

    assert_eq!(running.lease(), lease_id.as_str());
    assert_eq!(running.session(), starting.session());
    assert_eq!(running.process(), starting.process());
    assert_eq!(running.execution_request(), starting.execution_request());
    assert_eq!(running.session_row_version(), 2);
    assert_eq!(running.process_row_version(), 3);
    assert_eq!(
        running.observed_fencing_generation().get(),
        lease_control.fencing_generation.get()
    );

    let (lease_rv, lease_seq): (i64, i64) = store
        .test_connection()
        .query_row(
            "SELECT row_version, next_audit_sequence FROM leases WHERE lease_id = ?1",
            [lease_id.as_str()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap_or_else(|_| panic!("lease query"));
    assert_eq!(
        running.committed_lease_row_version(),
        u64::try_from(lease_rv).unwrap_or_else(|_| panic!("lease rv overflow"))
    );
    assert_eq!(lease_seq, 5);

    let (session_state, session_rv): (String, i64) = store
        .test_connection()
        .query_row(
            "SELECT state, row_version FROM lease_sessions WHERE lease_id = ?1",
            [lease_id.as_str()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap_or_else(|_| panic!("session query"));
    assert_eq!(session_state, "OPEN");
    assert_eq!(session_rv, 2);

    let (process_state, process_rv): (String, i64) = store
        .test_connection()
        .query_row(
            "SELECT state, row_version FROM lease_processes WHERE lease_id = ?1",
            [lease_id.as_str()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap_or_else(|_| panic!("process query"));
    assert_eq!(process_state, "RUNNING");
    assert_eq!(process_rv, 3);

    let audit_count: i64 = store
        .test_connection()
        .query_row(
            "SELECT COUNT(*) FROM audit_events WHERE lease_id = ?1",
            [lease_id.as_str()],
            |row| row.get(0),
        )
        .unwrap_or_else(|_| panic!("audit count"));
    assert_eq!(audit_count, 4);

    let detail_count: i64 = store
        .test_connection()
        .query_row(
            "SELECT COUNT(*) FROM process_event_details WHERE lease_id = ?1",
            [lease_id.as_str()],
            |row| row.get(0),
        )
        .unwrap_or_else(|_| panic!("detail count"));
    assert_eq!(detail_count, 2);

    let latest_event: (String, String, i64, String) = store
        .test_connection()
        .query_row(
            "SELECT event_type, outcome, sequence, lease_status FROM audit_events
             WHERE lease_id = ?1 ORDER BY sequence DESC LIMIT 1",
            [lease_id.as_str()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .unwrap_or_else(|_| panic!("audit query"));
    assert_eq!(latest_event.0, "process.started");
    assert_eq!(latest_event.1, "succeeded");
    assert_eq!(latest_event.2, 4);
    assert_eq!(latest_event.3, "ACTIVE");

    validate_leases_transactional(&mut store);
}

#[test]
fn policy_mismatch_commits_error_maintains_starting_state() {
    let fixture = Fixture::new();
    let mut store = fixture.ready();
    let request = fixture.request("01ARZ3NDEKTSV4RRFFQ69G5RU2");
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
        "run-002",
    );

    let mut starting = record_starting(&mut store, &mut prepared);

    let bad_policy = effective_policy(
        &request,
        &authenticated_caller,
        &authenticated_host,
        AutomationConcurrencyMode::Shared,
        IsolationClassification::CopiedCredentialDevelopment,
        Some(SharedStateIsolationRequirement::Stateless),
        [3, 4, 5, 6],
    );

    let lease_control = control(&request, &authenticated_caller, &authenticated_host, 1);
    let clock_running = clock(&store, "2026-08-22T10:00:05Z", 103);
    let handshake = HarnessHandshakeEvidence::new(
        Sha256Digest::from_str(
            "sha256:1111111111111111111111111111111111111111111111111111111111111111",
        )
        .unwrap_or_else(|_| panic!("session binding digest")),
    );

    let before = (
        store
            .test_connection()
            .query_row(
                "SELECT row_version FROM leases WHERE lease_id = ?1",
                [lease_id.as_str()],
                |row| row.get::<_, i64>(0),
            )
            .unwrap_or_else(|_| panic!("lease rv before")),
        store
            .test_connection()
            .query_row(
                "SELECT state, row_version FROM lease_sessions WHERE lease_id = ?1",
                [lease_id.as_str()],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)),
            )
            .unwrap_or_else(|_| panic!("session before")),
        store
            .test_connection()
            .query_row(
                "SELECT state, row_version FROM lease_processes WHERE lease_id = ?1",
                [lease_id.as_str()],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)),
            )
            .unwrap_or_else(|_| panic!("process before")),
    );

    let result = store
        .record_running(
            &mut starting,
            &lease_control,
            &bad_policy,
            &handshake,
            &clock_running,
        )
        .unwrap_or_else(|error| panic!("record_running: {error:?}"));

    assert!(result.domain_result().is_err());
    if let Err(e) = result.domain_result() {
        match e {
            LeaseDomainError::PolicyBindingMismatch => {}
            _ => panic!("expected PolicyBindingMismatch, got {e:?}"),
        }
    }

    let after = (
        store
            .test_connection()
            .query_row(
                "SELECT row_version FROM leases WHERE lease_id = ?1",
                [lease_id.as_str()],
                |row| row.get::<_, i64>(0),
            )
            .unwrap_or_else(|_| panic!("lease rv after")),
        store
            .test_connection()
            .query_row(
                "SELECT state, row_version FROM lease_sessions WHERE lease_id = ?1",
                [lease_id.as_str()],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)),
            )
            .unwrap_or_else(|_| panic!("session after")),
        store
            .test_connection()
            .query_row(
                "SELECT state, row_version FROM lease_processes WHERE lease_id = ?1",
                [lease_id.as_str()],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)),
            )
            .unwrap_or_else(|_| panic!("process after")),
    );

    assert!(after.0 > before.0);
    assert_eq!(after.1.0, "OPEN");
    assert_eq!(after.1.1, 1);
    assert_eq!(after.2.0, "STARTING");
    assert_eq!(after.2.1, 2);

    let lease_status: String = store
        .test_connection()
        .query_row(
            "SELECT status FROM leases WHERE lease_id = ?1",
            [lease_id.as_str()],
            |row| row.get(0),
        )
        .unwrap_or_else(|_| panic!("lease status"));
    assert_eq!(lease_status, "ACTIVE");

    let capacity_rows: Vec<(String,)> = store
        .test_connection()
        .prepare("SELECT state FROM capacity_reservations WHERE lease_id = ?1")
        .and_then(|mut stmt| {
            stmt.query_map([lease_id.as_str()], |row| {
                row.get::<_, String>(0).map(|s| (s,))
            })?
            .collect()
        })
        .unwrap_or_else(|_| panic!("capacity rows"));
    for (state,) in capacity_rows {
        assert_eq!(state, "HELD");
    }

    let clock_retry = clock(&store, "2026-08-22T10:00:06Z", 104);
    let result2 = store
        .record_running(
            &mut starting,
            &lease_control,
            &policy,
            &handshake,
            &clock_retry,
        )
        .unwrap_or_else(|error| panic!("record_running retry: {error:?}"));

    assert!(result2.domain_result().is_ok());
    validate_leases_transactional(&mut store);
}

#[test]
fn deadline_exceeded_fails_without_running_state() {
    let fixture = Fixture::new();
    let mut store = fixture.ready();
    let request = fixture.request("01ARZ3NDEKTSV4RRFFQ69G5RU3");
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
        "run-003",
    );

    let mut starting = record_starting(&mut store, &mut prepared);

    let lease_control = control(&request, &authenticated_caller, &authenticated_host, 1);
    let clock_past_deadline = clock(&store, "2026-08-24T10:00:05Z", 103);
    let handshake = HarnessHandshakeEvidence::new(
        Sha256Digest::from_str(
            "sha256:1111111111111111111111111111111111111111111111111111111111111111",
        )
        .unwrap_or_else(|_| panic!("session binding digest")),
    );

    let before_process: (String, i64) = store
        .test_connection()
        .query_row(
            "SELECT state, row_version FROM lease_processes WHERE lease_id = ?1",
            [lease_id.as_str()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap_or_else(|_| panic!("process before"));

    let result = store
        .record_running(
            &mut starting,
            &lease_control,
            &policy,
            &handshake,
            &clock_past_deadline,
        )
        .unwrap_or_else(|error| panic!("record_running: {error:?}"));

    assert!(result.domain_result().is_err());

    let after_process: (String, i64) = store
        .test_connection()
        .query_row(
            "SELECT state, row_version FROM lease_processes WHERE lease_id = ?1",
            [lease_id.as_str()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap_or_else(|_| panic!("process after"));

    assert_eq!(after_process.0, before_process.0);
    assert_eq!(after_process.1, before_process.1);

    let capacity_rows: Vec<(String,)> = store
        .test_connection()
        .prepare("SELECT state FROM capacity_reservations WHERE lease_id = ?1")
        .and_then(|mut stmt| {
            stmt.query_map([lease_id.as_str()], |row| {
                row.get::<_, String>(0).map(|s| (s,))
            })?
            .collect()
        })
        .unwrap_or_else(|_| panic!("capacity rows"));
    assert_eq!(capacity_rows.len(), 4);
    for (state,) in capacity_rows {
        assert_eq!(state, "HELD");
    }

    validate_leases_transactional(&mut store);
}

#[derive(Debug, Clone, PartialEq)]
struct GraphSnapshot {
    lease_status: String,
    lease_row_version: i64,
    lease_next_seq: i64,
    lease_session_revisions: i64,
    lease_process_revisions: i64,
    audit_event_count: i64,
    event_detail_count: i64,
    capacity_held_count: i64,
}

fn snapshot_graph(store: &super::ReadyStore, lease_id: &str) -> GraphSnapshot {
    let (lease_status, lease_row_version, lease_next_seq) = store
        .test_connection()
        .query_row(
            "SELECT status, row_version, next_audit_sequence FROM leases WHERE lease_id = ?1",
            [lease_id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            },
        )
        .unwrap_or_else(|_| panic!("lease snapshot"));

    let lease_session_revisions: i64 = store
        .test_connection()
        .query_row(
            "SELECT COUNT(*) FROM lease_session_revisions WHERE lease_id = ?1",
            [lease_id],
            |row| row.get(0),
        )
        .unwrap_or_else(|_| panic!("session revisions"));

    let lease_process_revisions: i64 = store
        .test_connection()
        .query_row(
            "SELECT COUNT(*) FROM lease_process_revisions WHERE lease_id = ?1",
            [lease_id],
            |row| row.get(0),
        )
        .unwrap_or_else(|_| panic!("process revisions"));

    let audit_event_count: i64 = store
        .test_connection()
        .query_row(
            "SELECT COUNT(*) FROM audit_events WHERE lease_id = ?1",
            [lease_id],
            |row| row.get(0),
        )
        .unwrap_or_else(|_| panic!("audit count"));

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

    GraphSnapshot {
        lease_status,
        lease_row_version,
        lease_next_seq,
        lease_session_revisions,
        lease_process_revisions,
        audit_event_count,
        event_detail_count,
        capacity_held_count,
    }
}

#[test]
fn retry_after_statement_rollback_maintains_full_graph_consistency() {
    let fixture = Fixture::new();
    let mut store = fixture.ready();
    let request = fixture.request("01ARZ3NDEKTSV4RRFFQ69G5RU4");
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
        "run-004",
    );

    let mut starting = record_starting(&mut store, &mut prepared);

    let before = snapshot_graph(&store, lease_id.as_str());

    let lease_control = control(&request, &authenticated_caller, &authenticated_host, 1);
    let clock_running = clock(&store, "2026-08-22T10:00:05Z", 103);
    let handshake = HarnessHandshakeEvidence::new(
        Sha256Digest::from_str(
            "sha256:1111111111111111111111111111111111111111111111111111111111111111",
        )
        .unwrap_or_else(|_| panic!("session binding digest")),
    );

    store
        .test_connection_mut()
        .execute_batch(
            "CREATE TEMP TRIGGER abort_session_rev BEFORE INSERT ON lease_session_revisions
             WHEN NEW.row_version = 2 BEGIN SELECT RAISE(ABORT, 'injected running revision failure'); END",
        )
        .unwrap_or_else(|_| panic!("create trigger"));

    let result = store.record_running(
        &mut starting,
        &lease_control,
        &policy,
        &handshake,
        &clock_running,
    );

    assert!(matches!(result, Err(StoreError::DatabaseUnavailable)));
    assert!(starting.is_available());

    let after_rollback = snapshot_graph(&store, lease_id.as_str());
    assert_eq!(before, after_rollback, "graph state changed after rollback");

    store
        .test_connection_mut()
        .execute("DROP TRIGGER abort_session_rev", [])
        .unwrap_or_else(|_| panic!("drop trigger"));

    let result_retry = store
        .record_running(
            &mut starting,
            &lease_control,
            &policy,
            &handshake,
            &clock_running,
        )
        .unwrap_or_else(|error| panic!("record_running retry should succeed: {error:?}"));

    assert!(result_retry.domain_result().is_ok());

    let after_success = snapshot_graph(&store, lease_id.as_str());
    assert_ne!(
        before, after_success,
        "graph state should change after success"
    );

    let (process_state, process_rv): (String, i64) = store
        .test_connection()
        .query_row(
            "SELECT state, row_version FROM lease_processes WHERE lease_id = ?1",
            [lease_id.as_str()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap_or_else(|_| panic!("process state"));
    assert_eq!(process_state, "RUNNING");
    assert_eq!(process_rv, 3);

    validate_leases_transactional(&mut store);
}
