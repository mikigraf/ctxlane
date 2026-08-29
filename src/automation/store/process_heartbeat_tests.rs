use std::str::FromStr;

use crate::automation::{
    contracts::{IsolationClassification, Sha256Digest},
    policy::test_support::effective_policy,
};
use crate::model::AutomationConcurrencyMode;

use super::activation_lifecycle_tests::{Fixture, begin, caller, clock, control, host, resolution};
use super::process_journal_types::{
    ExecutionConfigBinding, ExecutionPreparationInput, ExecutionPreparationOutcome,
    ExecutionRequestId, HarnessHandshakeEvidence, HarnessHeartbeatEvidence, ProcessBirthEvidence,
    ProtocolVersion, RunningExecution,
};
use super::{AuthenticatedRequestControl, ServiceStartEvidence, StoreError};

type ProcessProjection = (
    i64,
    Option<String>,
    Option<i64>,
    Option<i64>,
    Option<Vec<u8>>,
    Option<i64>,
);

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

pub(super) fn prepare_and_get_token(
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

pub(super) fn record_starting(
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

fn make_heartbeat_evidence() -> HarnessHeartbeatEvidence {
    HarnessHeartbeatEvidence::new(
        Sha256Digest::from_str(
            "sha256:1111111111111111111111111111111111111111111111111111111111111111",
        )
        .unwrap_or_else(|_| panic!("session binding digest")),
        crate::automation::contracts::FencingGeneration::from_value(1)
            .unwrap_or_else(|_| panic!("fencing gen")),
    )
}

pub(super) fn record_running(
    store: &mut super::ReadyStore,
    starting: &mut super::process_journal_types::StartingExecution,
    request: &crate::automation::contracts::IdentityLeaseRequest,
) -> RunningExecution {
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

    let handshake = HarnessHandshakeEvidence::new(
        Sha256Digest::from_str(
            "sha256:1111111111111111111111111111111111111111111111111111111111111111",
        )
        .unwrap_or_else(|_| panic!("session binding digest")),
    );

    let result = store
        .record_running(
            starting,
            &control(request, &authenticated_caller, &authenticated_host, 1),
            &policy,
            &handshake,
            &clock(store, "2026-08-22T10:00:05Z", 103),
        )
        .unwrap_or_else(|error| panic!("record_running: {error:?}"));

    assert!(result.domain_result().is_ok());
    result
        .into_domain_result()
        .unwrap_or_else(|error| panic!("expected successful outcome: {error:?}"))
}

fn read_process_projection(store: &super::ReadyStore, lease_id: &str) -> ProcessProjection {
    store
        .test_connection()
        .query_row(
            "SELECT row_version, heartbeat_at_utc, heartbeat_at_seconds, heartbeat_at_nanos,
                    heartbeat_monotonic_nanos, heartbeat_service_generation
             FROM lease_processes WHERE lease_id = ?1",
            [lease_id],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                ))
            },
        )
        .unwrap_or_else(|_| panic!("read process projection"))
}

#[test]
fn successful_heartbeat_from_running_process_advances_exactly() {
    let fixture = Fixture::new();
    let mut store = fixture.ready();
    let request = fixture.request("01ARZ3NDEKTSV4RRFFQ69G5HB1");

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
        "hb-001",
    );

    let mut starting = record_starting(&mut store, &mut prepared);
    let mut running = record_running(&mut store, &mut starting, &request);

    let before_projection = read_process_projection(&store, lease_id.as_str());
    let before_rv = before_projection.0;

    let heartbeat_evidence = HarnessHeartbeatEvidence::new(
        Sha256Digest::from_str(
            "sha256:1111111111111111111111111111111111111111111111111111111111111111",
        )
        .unwrap_or_else(|_| panic!("session binding digest")),
        running.observed_fencing_generation(),
    );

    let result = store
        .record_heartbeat(
            &mut running,
            &heartbeat_evidence,
            &clock(&store, "2026-08-22T10:00:06Z", 105),
        )
        .unwrap_or_else(|error| panic!("record_heartbeat: {error:?}"));

    assert!(result.is_advanced());
    assert_eq!(
        result.process_row_version(),
        u64::try_from(before_rv).unwrap_or_else(|_| panic!("before_rv to u64")) + 1
    );
    assert_eq!(
        running.process_row_version(),
        u64::try_from(before_rv).unwrap_or_else(|_| panic!("before_rv to u64")) + 1
    );

    let after_projection = read_process_projection(&store, lease_id.as_str());
    assert_eq!(after_projection.0, before_rv + 1);
    assert_eq!(after_projection.1, Some("2026-08-22T10:00:06Z".to_string()));
    assert_eq!(after_projection.2, Some(1_787_392_806));
    assert_eq!(after_projection.3, Some(0));

    let mono_bytes = after_projection
        .4
        .as_ref()
        .unwrap_or_else(|| panic!("monotonic bytes missing"));
    assert_eq!(mono_bytes.len(), 16);
    assert_eq!(
        u128::from_be_bytes(
            <[u8; 16]>::try_from(mono_bytes.as_slice())
                .unwrap_or_else(|_| panic!("convert monotonic bytes to array"))
        ),
        105u128
    );
    assert_eq!(after_projection.5, Some(1));

    let (lease_status, session_rv, capacity_count): (String, i64, i64) = store
        .test_connection()
        .query_row(
            "SELECT l.status, s.row_version, COUNT(c.lease_id)
             FROM leases l JOIN lease_sessions s USING (lease_id)
             LEFT JOIN capacity_reservations c USING (lease_id)
             WHERE l.lease_id = ?1",
            [lease_id.as_str()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap_or_else(|_| panic!("status query"));

    assert_eq!(lease_status, "ACTIVE");
    assert_eq!(session_rv, 2);
    assert_eq!(capacity_count, 4);
}

#[test]
fn exact_replay_is_already_recorded_with_same_token_version() {
    let fixture = Fixture::new();
    let mut store = fixture.ready();
    let request = fixture.request("01ARZ3NDEKTSV4RRFFQ69G5HB2");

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
        "hb-002",
    );
    let mut starting = record_starting(&mut store, &mut prepared);
    let mut running = record_running(&mut store, &mut starting, &request);

    let hb_clock = clock(&store, "2026-08-22T10:00:06Z", 105);
    let hb_evidence = HarnessHeartbeatEvidence::new(
        Sha256Digest::from_str(
            "sha256:1111111111111111111111111111111111111111111111111111111111111111",
        )
        .unwrap_or_else(|_| panic!("session binding digest")),
        running.observed_fencing_generation(),
    );

    let result1 = store
        .record_heartbeat(&mut running, &hb_evidence, &hb_clock)
        .unwrap_or_else(|error| panic!("record_heartbeat 1: {error:?}"));
    assert!(result1.is_advanced());
    let advanced_rv = result1.process_row_version();

    let before_projection = read_process_projection(&store, lease_id.as_str());
    let result2 = store
        .record_heartbeat(&mut running, &hb_evidence, &hb_clock)
        .unwrap_or_else(|error| panic!("record_heartbeat 2: {error:?}"));
    assert!(result2.is_already_recorded());
    assert_eq!(result2.process_row_version(), advanced_rv);
    assert_eq!(running.process_row_version(), advanced_rv);
    assert_eq!(
        before_projection,
        read_process_projection(&store, lease_id.as_str())
    );
}

#[test]
fn stale_token_advance_on_already_recorded_replay() {
    let fixture = Fixture::new();
    let mut store = fixture.ready();
    let request = fixture.request("01ARZ3NDEKTSV4RRFFQ69G5HB3");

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
        "hb-003",
    );
    let mut starting = record_starting(&mut store, &mut prepared);
    let mut running = record_running(&mut store, &mut starting, &request);

    let initial_rv = running.process_row_version();
    let hb_clock = clock(&store, "2026-08-22T10:00:06Z", 105);
    let hb_evidence = HarnessHeartbeatEvidence::new(
        Sha256Digest::from_str(
            "sha256:1111111111111111111111111111111111111111111111111111111111111111",
        )
        .unwrap_or_else(|_| panic!("session binding digest")),
        running.observed_fencing_generation(),
    );

    store
        .record_heartbeat(&mut running, &hb_evidence, &hb_clock)
        .unwrap_or_else(|error| panic!("record_heartbeat 1: {error:?}"));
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

    let before_projection = read_process_projection(&store, lease_id.as_str());
    let result = store
        .record_heartbeat(&mut stale, &hb_evidence, &hb_clock)
        .unwrap_or_else(|error| panic!("record_heartbeat with stale token: {error:?}"));

    assert!(result.is_already_recorded());
    assert_eq!(result.process_row_version(), initial_rv + 1);
    assert_eq!(stale.process_row_version(), initial_rv + 1);
    assert_eq!(
        before_projection,
        read_process_projection(&store, lease_id.as_str())
    );
}

#[test]
fn wrong_session_binding_digest_is_concurrent_mutation() {
    let fixture = Fixture::new();
    let mut store = fixture.ready();
    let request = fixture.request("01ARZ3NDEKTSV4RRFFQ69G5HB4");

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
        "hb-004",
    );
    let mut starting = record_starting(&mut store, &mut prepared);
    let mut running = record_running(&mut store, &mut starting, &request);

    let before_projection = read_process_projection(&store, lease_id.as_str());
    let wrong_evidence = HarnessHeartbeatEvidence::new(
        Sha256Digest::from_str(
            "sha256:2222222222222222222222222222222222222222222222222222222222222222",
        )
        .unwrap_or_else(|_| panic!("wrong session binding digest")),
        running.observed_fencing_generation(),
    );

    let result = store.record_heartbeat(
        &mut running,
        &wrong_evidence,
        &clock(&store, "2026-08-22T10:00:06Z", 105),
    );
    assert!(matches!(result, Err(StoreError::ConcurrentMutation)));
    assert!(running.is_available());
    assert_eq!(
        before_projection,
        read_process_projection(&store, lease_id.as_str())
    );
}

#[test]
fn wrong_fencing_generation_is_concurrent_mutation() {
    let fixture = Fixture::new();
    let mut store = fixture.ready();
    let request = fixture.request("01ARZ3NDEKTSV4RRFFQ69G5HB5");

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
        "hb-005",
    );
    let mut starting = record_starting(&mut store, &mut prepared);
    let mut running = record_running(&mut store, &mut starting, &request);

    let before_projection = read_process_projection(&store, lease_id.as_str());
    let wrong_fencing = crate::automation::contracts::FencingGeneration::from_value(999)
        .unwrap_or_else(|_| panic!("wrong fencing"));
    let evidence = HarnessHeartbeatEvidence::new(
        Sha256Digest::from_str(
            "sha256:1111111111111111111111111111111111111111111111111111111111111111",
        )
        .unwrap_or_else(|_| panic!("session binding digest")),
        wrong_fencing,
    );

    let result = store.record_heartbeat(
        &mut running,
        &evidence,
        &clock(&store, "2026-08-22T10:00:06Z", 105),
    );
    assert!(matches!(result, Err(StoreError::ConcurrentMutation)));
    assert!(running.is_available());
    assert_eq!(
        before_projection,
        read_process_projection(&store, lease_id.as_str())
    );
}

#[test]
fn equal_monotonic_with_different_wall_tuple_is_invalid_request() {
    let fixture = Fixture::new();
    let mut store = fixture.ready();
    let request = fixture.request("01ARZ3NDEKTSV4RRFFQ69G5HB6");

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
        "hb-006",
    );
    let mut starting = record_starting(&mut store, &mut prepared);
    let mut running = record_running(&mut store, &mut starting, &request);

    let hb_clock = clock(&store, "2026-08-22T10:00:06Z", 105);
    let hb_evidence = HarnessHeartbeatEvidence::new(
        Sha256Digest::from_str(
            "sha256:1111111111111111111111111111111111111111111111111111111111111111",
        )
        .unwrap_or_else(|_| panic!("session binding digest")),
        running.observed_fencing_generation(),
    );

    store
        .record_heartbeat(&mut running, &hb_evidence, &hb_clock)
        .unwrap_or_else(|error| panic!("record_heartbeat 1: {error:?}"));

    let before_projection = read_process_projection(&store, lease_id.as_str());
    let result = store.record_heartbeat(
        &mut running,
        &hb_evidence,
        &clock(&store, "2026-08-22T10:00:07Z", 105),
    );
    assert!(matches!(result, Err(StoreError::InvalidRequest)));
    assert!(running.is_available());
    assert_eq!(
        before_projection,
        read_process_projection(&store, lease_id.as_str())
    );
}

#[test]
fn regressed_monotonic_is_invalid_request() {
    let fixture = Fixture::new();
    let mut store = fixture.ready();
    let request = fixture.request("01ARZ3NDEKTSV4RRFFQ69G5HB7");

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
        "hb-007",
    );
    let mut starting = record_starting(&mut store, &mut prepared);
    let mut running = record_running(&mut store, &mut starting, &request);

    let hb_clock = clock(&store, "2026-08-22T10:00:06Z", 105);
    let hb_evidence = HarnessHeartbeatEvidence::new(
        Sha256Digest::from_str(
            "sha256:1111111111111111111111111111111111111111111111111111111111111111",
        )
        .unwrap_or_else(|_| panic!("session binding digest")),
        running.observed_fencing_generation(),
    );

    store
        .record_heartbeat(&mut running, &hb_evidence, &hb_clock)
        .unwrap_or_else(|error| panic!("record_heartbeat 1: {error:?}"));

    let before_projection = read_process_projection(&store, lease_id.as_str());
    let result = store.record_heartbeat(
        &mut running,
        &hb_evidence,
        &clock(&store, "2026-08-22T10:00:07Z", 104),
    );
    assert!(matches!(result, Err(StoreError::InvalidRequest)));
    assert!(running.is_available());
    assert_eq!(
        before_projection,
        read_process_projection(&store, lease_id.as_str())
    );
}

mod rollback;
