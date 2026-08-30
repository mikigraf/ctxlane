use std::str::FromStr;

use crate::automation::{
    contracts::{IsolationClassification, Sha256Digest},
    policy::test_support::effective_policy,
    store::{AuthenticatedRequestControl, StoreError},
};
#[cfg(target_os = "linux")]
use crate::automation::{
    lease::{ClockSample, MonotonicMoment},
    store::RecoveringStore,
};
use crate::model::AutomationConcurrencyMode;

use super::activation_lifecycle_tests::{Fixture, begin, caller, clock, control, host, resolution};
use super::process_journal_types::{
    ExecutionConfigBinding, ExecutionPreparationInput, ExecutionPreparationOutcome,
    ExecutionRequestId, ProtocolVersion,
};

#[cfg(target_os = "linux")]
#[test]
fn prior_generation_launch_intent_without_birth_is_aborted_before_supervisor() {
    let fixture = Fixture::new();
    let mut store = fixture.ready();
    let request = fixture.request("01ARZ3NDEKTSV4RRFFQ69G5FF0");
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
            resolution('7', IsolationClassification::CredentialIsolated),
            &clock(&store, "2026-08-22T10:00:03Z", 101),
        )
        .unwrap_or_else(|error| panic!("activate: {error:?}"));

    let lease_control = control(&request, &authenticated_caller, &authenticated_host, 1);
    let execution_request_id =
        ExecutionRequestId::parse("test-startup-abort-001").unwrap_or_else(|_| panic!("exec id"));
    let binding = binding_with_digests(
        "a000000000000000000000000000000000000000000000000000000000000007",
        "b000000000000000000000000000000000000000000000000000000000000007",
        "c000000000000000000000000000000000000000000000000000000000000007",
        "d000000000000000000000000000000000000000000000000000000000000007",
        "v1.0",
    );
    let preparation_clock = clock(&store, "2026-08-22T10:00:04Z", 102);
    let input = ExecutionPreparationInput::new(
        &lease_id,
        requested_version + 1,
        &lease_control,
        &policy,
        &preparation_clock,
        &execution_request_id,
        &binding,
    )
    .unwrap_or_else(|_| panic!("input construction"));
    let prepared = store
        .prepare_execution(&input)
        .unwrap_or_else(|error| panic!("prepare_execution: {error:?}"));
    assert!(matches!(
        prepared.domain_result(),
        Ok(ExecutionPreparationOutcome::Prepared(_))
    ));
    drop(store);

    let recovering = RecoveringStore::open(
        &fixture.paths,
        &fixture.profile.installation,
        &super::activation_lifecycle_tests::stamp("2026-08-22T10:01:00Z"),
        super::ServiceStartEvidence::test_fixture(),
    )
    .unwrap_or_else(|error| panic!("reopen: {error:?}"));
    let generation = recovering.service_clock_generation();
    let clock = ClockSample::new(
        super::activation_lifecycle_tests::stamp("2026-08-22T10:01:01Z"),
        MonotonicMoment::from_nanoseconds(200),
        generation,
    );
    let ready = recovering
        .into_ready_with_clock(&clock)
        .unwrap_or_else(|error| panic!("startup recovery: {error:?}"));

    let graph: (
        String,
        String,
        String,
        String,
        String,
        String,
        String,
        bool,
        i64,
    ) = ready
        .test_connection()
        .query_row(
            "SELECT p.state, p.exit_class, p.recovery_disposition,
                    s.state, s.closed_disposition, l.status, l.recovery_state,
                    l.quarantined,
                    (SELECT COUNT(*) FROM capacity_reservations c
                     WHERE c.lease_id = l.lease_id AND c.state = 'RELEASED')
             FROM lease_processes p
             JOIN lease_sessions s ON s.session_id = p.session_id
             JOIN leases l ON l.lease_id = p.lease_id
             WHERE p.lease_id = ?1",
            [lease_id.as_str()],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                    row.get(6)?,
                    row.get(7)?,
                    row.get(8)?,
                ))
            },
        )
        .unwrap_or_else(|error| panic!("startup graph: {error:?}"));
    assert_eq!(graph.0, "EXITED");
    assert_eq!(graph.1, "NEVER_STARTED");
    assert_eq!(graph.2, "VERIFIED_ABSENT");
    assert_eq!(graph.3, "CLOSED");
    assert_eq!(graph.4, "LEASE_TERMINAL");
    assert_eq!(graph.5, "REVOKED");
    assert_eq!(graph.6, "NONE");
    assert!(!graph.7);
    assert_eq!(graph.8, 4);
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

#[test]
fn happy_path_creates_exact_launch_intent_atomic_graph() {
    let fixture = Fixture::new();
    let mut store = fixture.ready();
    let request = fixture.request("01ARZ3NDEKTSV4RRFFQ69G5FE0");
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

    let clock_activate = clock(&store, "2026-08-22T10:00:03Z", 101);
    let _activated = store
        .activate_requested(
            &request_control,
            &policy,
            resolution('2', IsolationClassification::CredentialIsolated),
            &clock_activate,
        )
        .unwrap_or_else(|error| panic!("activate: {error:?}"));

    let active_version = requested_version + 1;
    let lease_control = control(&request, &authenticated_caller, &authenticated_host, 1);
    let clock_sample = clock(&store, "2026-08-22T10:00:04Z", 102);

    let execution_request_id =
        ExecutionRequestId::parse("test-execution-001").unwrap_or_else(|_| panic!("exec id"));
    let binding = binding_with_digests(
        "a000000000000000000000000000000000000000000000000000000000000001",
        "b000000000000000000000000000000000000000000000000000000000000001",
        "c000000000000000000000000000000000000000000000000000000000000001",
        "d000000000000000000000000000000000000000000000000000000000000001",
        "v1.0",
    );

    let input = ExecutionPreparationInput::new(
        &lease_id,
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
    let prepared = result
        .domain_result()
        .as_ref()
        .ok()
        .and_then(|outcome| match outcome {
            ExecutionPreparationOutcome::Prepared(exec) => Some(exec),
            ExecutionPreparationOutcome::AlreadyJournaled => None,
        })
        .unwrap_or_else(|| panic!("expected Prepared outcome"));

    assert_eq!(prepared.lease_id(), lease_id.as_str());
    assert_eq!(prepared.execution_request_id(), "test-execution-001");
    let committed_row_version = prepared.committed_lease_row_version();

    let session_row: (String, String, i64) = store
        .test_connection()
        .query_row(
            "SELECT session_id, state, row_version FROM lease_sessions WHERE lease_id = ?1",
            [lease_id.as_str()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap_or_else(|_| panic!("session query"));

    assert_eq!(session_row.0, prepared.session_id());
    assert_eq!(session_row.1, "OPEN");
    assert_eq!(session_row.2, 1);

    let process_row: (String, String, i64, String, String, String, i64) = store
        .test_connection()
        .query_row(
            "SELECT process_id, state, row_version, execution_handle, session_action,
                    recovery_disposition, record_format_version
             FROM lease_processes WHERE lease_id = ?1",
            [lease_id.as_str()],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                    row.get(6)?,
                ))
            },
        )
        .unwrap_or_else(|_| panic!("process query"));

    assert_eq!(process_row.0, prepared.process_id());
    assert_eq!(process_row.1, "LAUNCH_INTENT");
    assert_eq!(process_row.2, 1);
    assert_eq!(process_row.3, "exec_00000000000000000000000002");
    assert_eq!(process_row.4, "CREATE");
    assert_eq!(process_row.5, "NONE");
    assert_eq!(process_row.6, 2);

    let audit_row: (String, String, String) = store
        .test_connection()
        .query_row(
            "SELECT pd.process_id, ae.event_type, ae.outcome FROM audit_events ae
             JOIN process_event_details pd ON ae.audit_event_id = pd.audit_event_id
             WHERE ae.event_type = 'process.launch-intent'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap_or_else(|_| panic!("audit query"));

    assert_eq!(audit_row.0, prepared.process_id());
    assert_eq!(audit_row.1, "process.launch-intent");
    assert_eq!(audit_row.2, "recorded");

    let process_event: (String, String, String, String) = store
        .test_connection()
        .query_row(
            "SELECT process_id, session_id, execution_request_id, lease_id
             FROM process_event_details WHERE process_id = ?1",
            [prepared.process_id()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .unwrap_or_else(|_| panic!("process_event query"));

    assert_eq!(process_event.0, prepared.process_id());
    assert_eq!(process_event.1, prepared.session_id());
    assert_eq!(process_event.2, "test-execution-001");
    assert_eq!(process_event.3, lease_id.as_str());

    let lease_clock: (i64, i64) = store
        .test_connection()
        .query_row(
            "SELECT l.row_version, l.next_audit_sequence FROM leases l
             WHERE l.lease_id = ?1",
            [lease_id.as_str()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap_or_else(|_| panic!("lease clock query"));

    assert_eq!(
        lease_clock.0,
        i64::try_from(committed_row_version)
            .unwrap_or_else(|_| panic!("committed row version does not fit i64"))
    );
    assert!(lease_clock.1 > 2);
}

#[test]
fn retry_with_stale_row_version_returns_already_journaled_and_unchanged() {
    let fixture = Fixture::new();
    let mut store = fixture.ready();
    let request = fixture.request("01ARZ3NDEKTSV4RRFFQ69G5FE1");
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

    let clock_activate = clock(&store, "2026-08-22T10:00:03Z", 101);
    let _activated = store
        .activate_requested(
            &request_control,
            &policy,
            resolution('2', IsolationClassification::CredentialIsolated),
            &clock_activate,
        )
        .unwrap_or_else(|error| panic!("activate: {error:?}"));

    let active_version = requested_version + 1;
    let lease_control = control(&request, &authenticated_caller, &authenticated_host, 1);
    let execution_request_id =
        ExecutionRequestId::parse("test-retry-001").unwrap_or_else(|_| panic!("exec id"));
    let binding = binding_with_digests(
        "a000000000000000000000000000000000000000000000000000000000000002",
        "b000000000000000000000000000000000000000000000000000000000000002",
        "c000000000000000000000000000000000000000000000000000000000000002",
        "d000000000000000000000000000000000000000000000000000000000000002",
        "v1.0",
    );

    let clock_retry = clock(&store, "2026-08-22T10:00:04Z", 102);
    let input = ExecutionPreparationInput::new(
        &lease_id,
        active_version,
        &lease_control,
        &policy,
        &clock_retry,
        &execution_request_id,
        &binding,
    )
    .unwrap_or_else(|_| panic!("input construction"));

    let first_result = store
        .prepare_execution(&input)
        .unwrap_or_else(|error| panic!("first prepare: {error:?}"));

    let _first_prepared = first_result
        .domain_result()
        .as_ref()
        .ok()
        .and_then(|outcome| match outcome {
            ExecutionPreparationOutcome::Prepared(exec) => Some(exec),
            ExecutionPreparationOutcome::AlreadyJournaled => None,
        })
        .unwrap_or_else(|| panic!("expected first Prepared"));

    let first_count: i64 = store
        .test_connection()
        .query_row(
            "SELECT COUNT(*) FROM lease_processes WHERE lease_id = ?1",
            [lease_id.as_str()],
            |row| row.get(0),
        )
        .unwrap_or_else(|_| panic!("process count"));
    assert_eq!(first_count, 1);

    let retry_result = store
        .prepare_execution(&input)
        .unwrap_or_else(|error| panic!("retry prepare: {error:?}"));

    assert!(retry_result.domain_result().is_ok());
    assert!(matches!(
        retry_result.domain_result(),
        Ok(ExecutionPreparationOutcome::AlreadyJournaled)
    ));

    let retry_count: i64 = store
        .test_connection()
        .query_row(
            "SELECT COUNT(*) FROM lease_processes WHERE lease_id = ?1",
            [lease_id.as_str()],
            |row| row.get(0),
        )
        .unwrap_or_else(|_| panic!("retry count"));
    assert_eq!(retry_count, 1);

    let retry_sessions: i64 = store
        .test_connection()
        .query_row(
            "SELECT COUNT(*) FROM lease_sessions WHERE lease_id = ?1",
            [lease_id.as_str()],
            |row| row.get(0),
        )
        .unwrap_or_else(|_| panic!("session count"));
    assert_eq!(retry_sessions, 1);
}

#[test]
fn different_binding_returns_idempotency_conflict_and_unchanged() {
    let fixture = Fixture::new();
    let mut store = fixture.ready();
    let request = fixture.request("01ARZ3NDEKTSV4RRFFQ69G5FE2");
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

    let clock_activate = clock(&store, "2026-08-22T10:00:03Z", 101);
    let _activated = store
        .activate_requested(
            &request_control,
            &policy,
            resolution('2', IsolationClassification::CredentialIsolated),
            &clock_activate,
        )
        .unwrap_or_else(|error| panic!("activate: {error:?}"));

    let active_version = requested_version + 1;
    let lease_control = control(&request, &authenticated_caller, &authenticated_host, 1);
    let execution_request_id =
        ExecutionRequestId::parse("test-conflict-001").unwrap_or_else(|_| panic!("exec id"));
    let binding_a = binding_with_digests(
        "a000000000000000000000000000000000000000000000000000000000000003",
        "b000000000000000000000000000000000000000000000000000000000000003",
        "c000000000000000000000000000000000000000000000000000000000000003",
        "d000000000000000000000000000000000000000000000000000000000000003",
        "v1.0",
    );

    let clock_a = clock(&store, "2026-08-22T10:00:04Z", 102);
    let input_a = ExecutionPreparationInput::new(
        &lease_id,
        active_version,
        &lease_control,
        &policy,
        &clock_a,
        &execution_request_id,
        &binding_a,
    )
    .unwrap_or_else(|_| panic!("input construction"));

    let first_result = store
        .prepare_execution(&input_a)
        .unwrap_or_else(|error| panic!("first prepare: {error:?}"));

    assert!(first_result.domain_result().is_ok());
    assert!(matches!(
        first_result.domain_result(),
        Ok(ExecutionPreparationOutcome::Prepared(_))
    ));

    let binding_b = binding_with_digests(
        "a000000000000000000000000000000000000000000000000000000000000004",
        "b000000000000000000000000000000000000000000000000000000000000003",
        "c000000000000000000000000000000000000000000000000000000000000003",
        "d000000000000000000000000000000000000000000000000000000000000003",
        "v1.0",
    );

    let clock_b = clock(&store, "2026-08-22T10:00:04Z", 102);
    let input_b = ExecutionPreparationInput::new(
        &lease_id,
        active_version,
        &lease_control,
        &policy,
        &clock_b,
        &execution_request_id,
        &binding_b,
    )
    .unwrap_or_else(|_| panic!("input b construction"));

    let conflict_result = store.prepare_execution(&input_b);
    assert!(matches!(
        conflict_result,
        Err(StoreError::IdempotencyConflict)
    ));

    let process_count: i64 = store
        .test_connection()
        .query_row(
            "SELECT COUNT(*) FROM lease_processes WHERE lease_id = ?1",
            [lease_id.as_str()],
            |row| row.get(0),
        )
        .unwrap_or_else(|_| panic!("process count"));
    assert_eq!(process_count, 1);
}

#[test]
fn session_limit_returns_error_and_unchanged_graph() {
    let fixture = Fixture::new();
    let mut store = fixture.ready();
    let request = fixture.request("01ARZ3NDEKTSV4RRFFQ69G5FE3");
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

    let clock_activate = clock(&store, "2026-08-22T10:00:03Z", 101);
    let _activated = store
        .activate_requested(
            &request_control,
            &policy,
            resolution('2', IsolationClassification::CredentialIsolated),
            &clock_activate,
        )
        .unwrap_or_else(|error| panic!("activate: {error:?}"));

    let active_version = requested_version + 1;
    let lease_control = control(&request, &authenticated_caller, &authenticated_host, 1);
    let execution_request_id =
        ExecutionRequestId::parse("test-limit-001").unwrap_or_else(|_| panic!("exec id"));
    let binding = binding_with_digests(
        "a000000000000000000000000000000000000000000000000000000000000005",
        "b000000000000000000000000000000000000000000000000000000000000005",
        "c000000000000000000000000000000000000000000000000000000000000005",
        "d000000000000000000000000000000000000000000000000000000000000005",
        "v1.0",
    );

    let clock_input = clock(&store, "2026-08-22T10:00:04Z", 102);
    let input = ExecutionPreparationInput::new(
        &lease_id,
        active_version,
        &lease_control,
        &policy,
        &clock_input,
        &execution_request_id,
        &binding,
    )
    .unwrap_or_else(|_| panic!("input construction"));

    let first = store
        .prepare_execution(&input)
        .unwrap_or_else(|error| panic!("first: {error:?}"));
    assert!(first.domain_result().is_ok());

    let first_committed_version = first
        .domain_result()
        .as_ref()
        .ok()
        .and_then(|outcome| match outcome {
            ExecutionPreparationOutcome::Prepared(exec) => Some(exec.committed_lease_row_version()),
            ExecutionPreparationOutcome::AlreadyJournaled => None,
        })
        .unwrap_or_else(|| panic!("expected first Prepared with row version"));

    let execution_request_id_2 =
        ExecutionRequestId::parse("test-limit-002").unwrap_or_else(|_| panic!("exec id 2"));

    let clock_2 = clock(&store, "2026-08-22T10:00:05Z", 103);
    let input_2 = ExecutionPreparationInput::new(
        &lease_id,
        first_committed_version,
        &lease_control,
        &policy,
        &clock_2,
        &execution_request_id_2,
        &binding,
    )
    .unwrap_or_else(|_| panic!("input 2 construction"));

    let second = store
        .prepare_execution(&input_2)
        .unwrap_or_else(|error| panic!("second: {error:?}"));

    assert!(matches!(
        second.domain_result(),
        Err(crate::automation::lease::LeaseDomainError::SessionLimitReached)
    ));

    let session_count: i64 = store
        .test_connection()
        .query_row(
            "SELECT COUNT(*) FROM lease_sessions WHERE lease_id = ?1",
            [lease_id.as_str()],
            |row| row.get(0),
        )
        .unwrap_or_else(|_| panic!("session count"));
    assert_eq!(session_count, 1);

    let process_count: i64 = store
        .test_connection()
        .query_row(
            "SELECT COUNT(*) FROM lease_processes WHERE lease_id = ?1",
            [lease_id.as_str()],
            |row| row.get(0),
        )
        .unwrap_or_else(|_| panic!("process count"));
    assert_eq!(process_count, 1);
}
