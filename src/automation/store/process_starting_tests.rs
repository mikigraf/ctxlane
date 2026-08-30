use std::str::FromStr;

use crate::automation::{
    contracts::{IsolationClassification, Sha256Digest},
    policy::test_support::effective_policy,
    store::{AuthenticatedRequestControl, StoreError},
};
use crate::model::AutomationConcurrencyMode;

use super::ServiceStartEvidence;
use super::activation_lifecycle_tests::{Fixture, begin, caller, clock, control, host, resolution};
use super::process_journal_types::{
    ExecutionConfigBinding, ExecutionPreparationInput, ExecutionPreparationOutcome,
    ExecutionRequestId, ProcessBirthEvidence, ProtocolVersion,
};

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

struct GraphProjection {
    lease_row_version: u64,
    lease_next_audit_sequence: i64,
    session_current: String,
    session_revision: i64,
    process_current: String,
    process_revision: u64,
    audit_count: i64,
    detail_count: i64,
}

fn snapshot_graph(store: &super::ReadyStore, lease_id: &str) -> GraphProjection {
    let (lease_row_version, lease_next_audit_sequence): (i64, i64) = store
        .test_connection()
        .query_row(
            "SELECT row_version, next_audit_sequence FROM leases WHERE lease_id = ?1",
            [lease_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap_or_else(|_| panic!("lease query"));

    let (session_current, session_revision): (String, i64) = store
        .test_connection()
        .query_row(
            "SELECT state, row_version FROM lease_sessions WHERE lease_id = ?1",
            [lease_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap_or_else(|_| panic!("session query"));

    let (process_current, process_revision): (String, i64) = store
        .test_connection()
        .query_row(
            "SELECT state, row_version FROM lease_processes WHERE lease_id = ?1",
            [lease_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap_or_else(|_| panic!("process query"));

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
        .query_row("SELECT COUNT(*) FROM process_event_details", [], |row| {
            row.get(0)
        })
        .unwrap_or_else(|_| panic!("detail count"));

    GraphProjection {
        lease_row_version: u64::try_from(lease_row_version)
            .unwrap_or_else(|_| panic!("lease_row_version conversion")),
        lease_next_audit_sequence,
        session_current,
        session_revision,
        process_current,
        process_revision: u64::try_from(process_revision)
            .unwrap_or_else(|_| panic!("process_revision conversion")),
        audit_count,
        detail_count,
    }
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

#[test]
fn happy_starting_is_exact_revision_without_audit_or_lease_mutation() {
    let fixture = Fixture::new();
    let mut store = fixture.ready();
    let request = fixture.request("01ARZ3NDEKTSV4RRFFQ69G5SA1");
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
            resolution('1', IsolationClassification::CredentialIsolated),
            &clock_activate,
        )
        .unwrap_or_else(|error| panic!("activate: {error:?}"));

    let active_version = requested_version + 1;

    let mut token = prepare_and_get_token(
        &mut store,
        lease_id.as_str(),
        active_version,
        &request,
        "test-starting-001",
    );

    let before = snapshot_graph(&store, lease_id.as_str());
    assert_eq!(
        before.lease_row_version,
        token.committed_lease_row_version()
    );
    assert_eq!(before.process_current, "LAUNCH_INTENT");
    assert_eq!(before.process_revision, 1);
    assert_eq!(before.session_current, "OPEN");
    assert_eq!(before.session_revision, 1);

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
        .test_connection_mut()
        .execute_batch(
            "DROP TRIGGER lease_process_revisions_immutable_update;
             UPDATE lease_process_revisions SET session_action = 'RECONNECT'
             WHERE row_version = 1;
             CREATE TRIGGER lease_process_revisions_immutable_update
             BEFORE UPDATE ON lease_process_revisions
             BEGIN
                 SELECT RAISE(ABORT, 'lease_process_revisions cannot be updated');
             END;",
        )
        .unwrap_or_else(|_| panic!("tamper launch-intent revision"));
    assert!(matches!(
        store.read_back_exact_starting(&token, &evidence),
        Err(StoreError::IntegrityCheckFailed)
    ));
    store
        .test_connection_mut()
        .execute_batch(
            "DROP TRIGGER lease_process_revisions_immutable_update;
             UPDATE lease_process_revisions SET session_action = 'CREATE'
             WHERE row_version = 1;
             CREATE TRIGGER lease_process_revisions_immutable_update
             BEFORE UPDATE ON lease_process_revisions
             BEGIN
                 SELECT RAISE(ABORT, 'lease_process_revisions cannot be updated');
             END;",
        )
        .unwrap_or_else(|_| panic!("restore launch-intent revision"));
    assert!(matches!(
        store.read_back_exact_starting(&token, &evidence),
        Ok(None)
    ));

    let result = store
        .record_starting(&mut token, &evidence)
        .unwrap_or_else(|error| panic!("record_starting: {error:?}"));

    assert_eq!(
        result.committed_lease_row_version(),
        token.committed_lease_row_version()
    );
    assert_eq!(result.process_row_version(), 2);
    assert_eq!(
        result.service_generation(),
        store.service_clock_generation()
    );
    assert!(matches!(
        store.read_back_exact_starting(&token, &evidence),
        Ok(Some(ref read_back)) if read_back.process_row_version() == 2
    ));

    let mismatched_evidence = ProcessBirthEvidence::new(
        4321_u64,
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
    .unwrap_or_else(|_| panic!("mismatched birth evidence"));
    assert!(matches!(
        store.read_back_exact_starting(&token, &mismatched_evidence),
        Err(StoreError::ConcurrentMutation)
    ));

    assert!(!token.is_available());

    let after = snapshot_graph(&store, lease_id.as_str());
    assert_eq!(after.lease_row_version, before.lease_row_version);
    assert_eq!(
        after.lease_next_audit_sequence,
        before.lease_next_audit_sequence
    );
    assert_eq!(after.session_current, before.session_current);
    assert_eq!(after.session_revision, before.session_revision);
    assert_eq!(after.audit_count, before.audit_count);
    assert_eq!(after.detail_count, before.detail_count);

    let process_state: String = store
        .test_connection()
        .query_row(
            "SELECT state FROM lease_processes WHERE lease_id = ?1",
            [lease_id.as_str()],
            |row| row.get(0),
        )
        .unwrap_or_else(|_| panic!("process state query"));
    assert_eq!(process_state, "STARTING");

    let process_pid: i64 = store
        .test_connection()
        .query_row(
            "SELECT process_id_number FROM lease_processes WHERE lease_id = ?1",
            [lease_id.as_str()],
            |row| row.get(0),
        )
        .unwrap_or_else(|_| panic!("process pid query"));
    assert_eq!(process_pid, 1234);

    let revision_count: i64 = store
        .test_connection()
        .query_row(
            "SELECT COUNT(*) FROM lease_process_revisions WHERE lease_id = ?1",
            [lease_id.as_str()],
            |row| row.get(0),
        )
        .unwrap_or_else(|_| panic!("revision count"));
    assert_eq!(revision_count, 2);

    let (rv1_state, rv1_row_version): (String, i64) = store
        .test_connection()
        .query_row(
            "SELECT state, row_version FROM lease_process_revisions
             WHERE lease_id = ?1 AND row_version = 1",
            [lease_id.as_str()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap_or_else(|_| panic!("rv1 query"));
    assert_eq!(rv1_state, "LAUNCH_INTENT");
    assert_eq!(rv1_row_version, 1);

    let (rv2_state, rv2_row_version, rv2_pid): (String, i64, Option<i64>) = store
        .test_connection()
        .query_row(
            "SELECT state, row_version, process_id_number FROM lease_process_revisions
             WHERE lease_id = ?1 AND row_version = 2",
            [lease_id.as_str()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap_or_else(|_| panic!("rv2 query"));
    assert_eq!(rv2_state, "STARTING");
    assert_eq!(rv2_row_version, 2);
    assert_eq!(rv2_pid, Some(1234));

    let transaction = store
        .test_connection_mut()
        .unchecked_transaction()
        .unwrap_or_else(|_| panic!("read transaction"));
    super::load::validate_all_leases(&transaction)
        .unwrap_or_else(|error| panic!("validate_all_leases: {error:?}"));
    transaction
        .commit()
        .unwrap_or_else(|_| panic!("commit transaction"));
}

#[test]
fn consumed_token_cannot_transition_twice() {
    let fixture = Fixture::new();
    let mut store = fixture.ready();
    let request = fixture.request("01ARZ3NDEKTSV4RRFFQ69G5SA2");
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

    let mut token = prepare_and_get_token(
        &mut store,
        lease_id.as_str(),
        active_version,
        &request,
        "test-starting-002",
    );

    let before = snapshot_graph(&store, lease_id.as_str());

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

    let _result = store
        .record_starting(&mut token, &evidence)
        .unwrap_or_else(|error| panic!("first record_starting: {error:?}"));

    assert!(!token.is_available());

    let second_error = store.record_starting(&mut token, &evidence);
    assert!(matches!(second_error, Err(StoreError::InvalidTransition)));

    let after = snapshot_graph(&store, lease_id.as_str());
    assert_eq!(after.lease_row_version, before.lease_row_version);
    assert_eq!(after.session_current, before.session_current);
    assert_eq!(after.audit_count, before.audit_count);
    assert_eq!(after.detail_count, before.detail_count);
}

#[test]
fn wrong_boot_is_read_only_and_token_remains_available() {
    let fixture = Fixture::new();
    let mut store = fixture.ready();
    let request = fixture.request("01ARZ3NDEKTSV4RRFFQ69G5SA3");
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
            resolution('3', IsolationClassification::CredentialIsolated),
            &clock_activate,
        )
        .unwrap_or_else(|error| panic!("activate: {error:?}"));

    let active_version = requested_version + 1;

    let mut token = prepare_and_get_token(
        &mut store,
        lease_id.as_str(),
        active_version,
        &request,
        "test-starting-003",
    );

    let before = snapshot_graph(&store, lease_id.as_str());

    let different_boot = ServiceStartEvidence::new("fedcba98-7654-3210-abcd-ef0123456789")
        .unwrap_or_else(|_| panic!("different boot evidence"));
    let wrong_evidence = ProcessBirthEvidence::new(
        5555_u64,
        &different_boot,
        6666_u64,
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

    let error = store.record_starting(&mut token, &wrong_evidence);
    assert!(matches!(error, Err(StoreError::InvalidBootIdentity)));

    assert!(token.is_available());

    let after = snapshot_graph(&store, lease_id.as_str());
    assert_eq!(after.lease_row_version, before.lease_row_version);
    assert_eq!(after.session_current, before.session_current);
    assert_eq!(after.process_current, before.process_current);
    assert_eq!(after.process_revision, before.process_revision);
    assert_eq!(after.audit_count, before.audit_count);
    assert_eq!(after.detail_count, before.detail_count);
}

#[test]
fn revision_insert_abort_rolls_back_and_token_can_retry() {
    let fixture = Fixture::new();
    let mut store = fixture.ready();
    let request = fixture.request("01ARZ3NDEKTSV4RRFFQ69G5SA4");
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
            resolution('4', IsolationClassification::CredentialIsolated),
            &clock_activate,
        )
        .unwrap_or_else(|error| panic!("activate: {error:?}"));

    let active_version = requested_version + 1;

    let mut token = prepare_and_get_token(
        &mut store,
        lease_id.as_str(),
        active_version,
        &request,
        "test-starting-004",
    );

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
        .test_connection_mut()
        .execute(
            "CREATE TEMP TRIGGER trigger_abort_on_revision_insert
             BEFORE INSERT ON main.lease_process_revisions
             BEGIN SELECT RAISE(ABORT, 'revision insert prevented'); END",
            [],
        )
        .unwrap_or_else(|_| panic!("create trigger"));

    let result = store.record_starting(&mut token, &evidence);
    assert!(matches!(result, Err(StoreError::DatabaseUnavailable)));

    assert!(token.is_available());

    let before = snapshot_graph(&store, lease_id.as_str());
    assert_eq!(before.process_current, "LAUNCH_INTENT");
    assert_eq!(before.process_revision, 1);

    let revision_count_before: i64 = store
        .test_connection()
        .query_row(
            "SELECT COUNT(*) FROM lease_process_revisions WHERE lease_id = ?1",
            [lease_id.as_str()],
            |row| row.get(0),
        )
        .unwrap_or_else(|_| panic!("revision count"));
    assert_eq!(revision_count_before, 1);

    store
        .test_connection_mut()
        .execute("DROP TRIGGER temp.trigger_abort_on_revision_insert", [])
        .unwrap_or_else(|_| panic!("drop trigger"));

    let retry_result = store
        .record_starting(&mut token, &evidence)
        .unwrap_or_else(|error| panic!("retry record_starting: {error:?}"));

    assert_eq!(retry_result.process_row_version(), 2);
    assert!(!token.is_available());

    let after = snapshot_graph(&store, lease_id.as_str());
    assert_eq!(after.process_current, "STARTING");
    assert_eq!(after.process_revision, 2);

    let revision_count_after: i64 = store
        .test_connection()
        .query_row(
            "SELECT COUNT(*) FROM lease_process_revisions WHERE lease_id = ?1",
            [lease_id.as_str()],
            |row| row.get(0),
        )
        .unwrap_or_else(|_| panic!("revision count"));
    assert_eq!(revision_count_after, 2);
}
