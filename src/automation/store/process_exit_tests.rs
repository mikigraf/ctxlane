use std::str::FromStr;

use crate::automation::{
    contracts::{IsolationClassification, Sha256Digest},
    policy::test_support::effective_policy,
};
use crate::model::AutomationConcurrencyMode;

use super::activation_lifecycle_tests::{Fixture, begin, caller, clock, host, resolution, stamp};
use super::process_heartbeat_tests::{prepare_and_get_token, record_running, record_starting};
use super::process_journal_types::ProcessStopDisposition;
use super::process_journal_types::exit::VerifiedProcessExit;
use super::{AuthenticatedRequestControl, ServiceStartEvidence};

mod support;
use support::*;

#[test]
fn starting_stop_to_graceful_exit_is_durable_and_exactly_replays() {
    let fixture = Fixture::new();
    let mut store = fixture.ready();
    let request = fixture.request("01ARZ3NDEKTSV4RRFFQ69G5EX1");

    let (lease_id, requested_version) = begin(&mut store, &request, 100);
    let authenticated_caller = caller();
    let authenticated_host = host();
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
        "exit-001",
    );

    let mut starting = record_starting(&mut store, &mut prepared);

    let stop_clock = clock(&store, "2026-08-22T10:00:06Z", 104);
    let mut stop = store
        .request_stop_starting(
            &mut starting,
            &ProcessStopDisposition::completed(),
            &stop_clock,
        )
        .unwrap_or_else(|error| panic!("request_stop_starting: {error:?}"));

    let stop_committed_lease_rv = stop.committed_lease_row_version();
    let stop_session_rv = stop.session_row_version();
    let stop_process_rv = stop.process_row_version();
    let stop_fencing_gen = stop.observed_fencing_generation();
    let stop_session = stop.session().to_string();
    let stop_process = stop.process().to_string();
    let stop_execution_request = stop.execution_request().to_string();

    let proof = VerifiedProcessExit::test_new_graceful(
        stamp("2026-08-22T10:00:06Z"),
        store.core.service_generation,
        lease_id.to_string(),
        stop_session.clone(),
        stop_process.clone(),
        stop_execution_request.clone(),
        stop_committed_lease_rv,
        stop_session_rv,
        stop_process_rv,
        stop_fencing_gen,
        1234_u64,
        ServiceStartEvidence::test_fixture().canonical().to_string(),
        5678_u64,
        Sha256Digest::from_str(
            "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        )
        .unwrap_or_else(|_| panic!("failed to parse test digest a")),
        0_u64,
        999_u64,
        Sha256Digest::from_str(
            "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        )
        .unwrap_or_else(|_| panic!("failed to parse test digest b")),
        None,
        1000_u128,
    )
    .unwrap_or_else(|error| panic!("construct proof: {error:?}"));

    let result_first = store
        .record_verified_exit(&mut stop, &proof)
        .unwrap_or_else(|error| panic!("record_verified_exit first: {error:?}"));

    assert!(result_first.is_recorded(), "first call should be Recorded");
    assert_eq!(
        result_first.released_reservations(),
        4,
        "first call should release 4"
    );
    assert!(
        !result_first.cleanup_deferred(),
        "first call cleanup should not defer"
    );
    assert_eq!(
        result_first.new_lease_row_version(),
        stop_committed_lease_rv + 1
    );
    assert_eq!(result_first.new_session_row_version(), stop_session_rv + 1);
    assert_eq!(result_first.new_process_row_version(), stop_process_rv + 1);
    assert!(
        !stop.is_available(),
        "stop should be consumed after first call"
    );

    let before_replay = snapshot_exit_state(&store, lease_id.as_str());

    assert_capacity_releases(&store, lease_id.as_str(), 4, 4, 0, &proof);
    assert_session_closed(
        &store,
        lease_id.as_str(),
        stop_session_rv + 1,
        "GRACEFUL",
        &proof,
        Some(stop_fencing_gen),
        None::<&String>,
    );
    assert_process_exited(
        &store,
        lease_id.as_str(),
        stop_process_rv + 1,
        "GRACEFUL",
        &proof,
    );
    assert_process_starting_origin(&store, lease_id.as_str());
    assert_audit_and_details(
        &store,
        lease_id.as_str(),
        1,
        1,
        "GRACEFUL",
        stop_process_rv + 1,
        stop_session_rv + 1,
        &proof,
    );
    assert_successor_revisions(
        &store,
        &stop_session,
        &stop_process,
        stop_session_rv + 1,
        stop_process_rv + 1,
    );

    let result_replay = store
        .record_verified_exit(&mut stop, &proof)
        .unwrap_or_else(|error| panic!("record_verified_exit replay: {error:?}"));

    assert!(
        result_replay.is_already_recorded(),
        "replay call should be AlreadyRecorded"
    );
    assert_eq!(
        result_replay.released_reservations(),
        4,
        "replay should return actual released count of 4"
    );
    assert!(
        !result_replay.cleanup_deferred(),
        "replay cleanup should not defer"
    );
    assert_eq!(
        result_replay.new_lease_row_version(),
        result_first.new_lease_row_version()
    );
    assert_eq!(
        result_replay.new_session_row_version(),
        result_first.new_session_row_version()
    );
    assert_eq!(
        result_replay.new_process_row_version(),
        result_first.new_process_row_version()
    );
    assert!(
        !stop.is_available(),
        "stop should remain consumed after replay"
    );

    let after_replay = snapshot_exit_state(&store, lease_id.as_str());
    assert_eq!(
        before_replay, after_replay,
        "snapshot should be identical after replay"
    );
}

#[test]
fn running_stop_to_graceful_exit_is_durable_and_exactly_replays() {
    let fixture = Fixture::new();
    let mut store = fixture.ready();
    let request = fixture.request("01ARZ3NDEKTSV4RRFFQ69G5EX2");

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
        "exit-002",
    );

    let mut starting = record_starting(&mut store, &mut prepared);
    let mut running = record_running(&mut store, &mut starting, &request);

    let stop_clock = clock(&store, "2026-08-22T10:00:07Z", 105);
    let mut stop = store
        .request_stop_running(
            &mut running,
            &ProcessStopDisposition::completed(),
            &stop_clock,
        )
        .unwrap_or_else(|error| panic!("request_stop_running: {error:?}"));

    let stop_committed_lease_rv = stop.committed_lease_row_version();
    let stop_session_rv = stop.session_row_version();
    let stop_process_rv = stop.process_row_version();
    let stop_fencing_gen = stop.observed_fencing_generation();
    let stop_session = stop.session().to_string();
    let stop_process = stop.process().to_string();
    let stop_execution_request = stop.execution_request().to_string();

    let proof = VerifiedProcessExit::test_new(
        stamp("2026-08-22T10:00:07Z"),
        1000_u128,
        store.core.service_generation,
        lease_id.to_string(),
        stop_session.clone(),
        stop_process.clone(),
        stop_execution_request.clone(),
        stop_committed_lease_rv,
        stop_session_rv,
        stop_process_rv,
        stop_fencing_gen,
        1234_u64,
        ServiceStartEvidence::test_fixture().canonical().to_string(),
        5678_u64,
        Sha256Digest::from_str(
            "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        )
        .unwrap_or_else(|_| panic!("failed to parse test digest a")),
        0_u64,
        999_u64,
        Sha256Digest::from_str(
            "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        )
        .unwrap_or_else(|_| panic!("failed to parse test digest b")),
        Some(
            Sha256Digest::from_str(
                "sha256:1111111111111111111111111111111111111111111111111111111111111111",
            )
            .unwrap_or_else(|_| panic!("failed to parse test digest 1")),
        ),
        super::process_journal_types::exit::ExitClass::Graceful,
        None,
        Some(stamp("2026-08-22T10:00:05Z")),
        Some(1_787_392_805),
        Some(0),
        Some(103_u128),
        Some(1),
    )
    .unwrap_or_else(|error| panic!("construct proof: {error:?}"));

    let result_first = store
        .record_verified_exit(&mut stop, &proof)
        .unwrap_or_else(|error| panic!("record_verified_exit first: {error:?}"));

    assert!(result_first.is_recorded(), "first call should be Recorded");
    assert_eq!(
        result_first.released_reservations(),
        4,
        "first call should release 4"
    );
    assert!(
        !result_first.cleanup_deferred(),
        "first call cleanup should not defer"
    );
    assert_eq!(
        result_first.new_lease_row_version(),
        stop_committed_lease_rv + 1
    );
    assert_eq!(result_first.new_session_row_version(), stop_session_rv + 1);
    assert_eq!(result_first.new_process_row_version(), stop_process_rv + 1);
    assert!(
        !stop.is_available(),
        "stop should be consumed after first call"
    );

    let before_replay = snapshot_exit_state(&store, lease_id.as_str());

    assert_capacity_releases(&store, lease_id.as_str(), 4, 4, 0, &proof);
    let binding_digest =
        "sha256:1111111111111111111111111111111111111111111111111111111111111111".to_string();
    assert_session_closed(
        &store,
        lease_id.as_str(),
        stop_session_rv + 1,
        "GRACEFUL",
        &proof,
        Some(stop_fencing_gen),
        Some(&binding_digest),
    );
    assert_process_exited(
        &store,
        lease_id.as_str(),
        stop_process_rv + 1,
        "GRACEFUL",
        &proof,
    );
    assert_process_running_state(&store, lease_id.as_str());
    assert_audit_and_details(
        &store,
        lease_id.as_str(),
        1,
        1,
        "GRACEFUL",
        stop_process_rv + 1,
        stop_session_rv + 1,
        &proof,
    );
    assert_successor_revisions(
        &store,
        &stop_session,
        &stop_process,
        stop_session_rv + 1,
        stop_process_rv + 1,
    );

    let result_replay = store
        .record_verified_exit(&mut stop, &proof)
        .unwrap_or_else(|error| panic!("record_verified_exit replay: {error:?}"));

    assert!(
        result_replay.is_already_recorded(),
        "replay call should be AlreadyRecorded"
    );
    assert_eq!(
        result_replay.released_reservations(),
        4,
        "replay should return actual released count of 4"
    );
    assert!(
        !result_replay.cleanup_deferred(),
        "replay cleanup should not defer"
    );
    assert_eq!(
        result_replay.new_lease_row_version(),
        result_first.new_lease_row_version()
    );
    assert_eq!(
        result_replay.new_session_row_version(),
        result_first.new_session_row_version()
    );
    assert_eq!(
        result_replay.new_process_row_version(),
        result_first.new_process_row_version()
    );
    assert!(
        !stop.is_available(),
        "stop should remain consumed after replay"
    );

    let after_replay = snapshot_exit_state(&store, lease_id.as_str());
    assert_eq!(
        before_replay, after_replay,
        "snapshot should be identical after replay"
    );
}

#[test]
fn heartbeat_mismatch_rejection_prevents_exit_commit() {
    let fixture = Fixture::new();
    let mut store = fixture.ready();
    let request = fixture.request("01ARZ3NDEKTSV4RRFFQ69G5EX3");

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
        "exit-003",
    );

    let mut starting = record_starting(&mut store, &mut prepared);
    let mut running = record_running(&mut store, &mut starting, &request);

    let stop_clock = clock(&store, "2026-08-22T10:00:07Z", 105);
    let mut stop = store
        .request_stop_running(
            &mut running,
            &ProcessStopDisposition::completed(),
            &stop_clock,
        )
        .unwrap_or_else(|error| panic!("request_stop_running: {error:?}"));

    let stop_committed_lease_rv = stop.committed_lease_row_version();
    let stop_session_rv = stop.session_row_version();
    let stop_process_rv = stop.process_row_version();
    let stop_fencing_gen = stop.observed_fencing_generation();
    let stop_session = stop.session().to_string();
    let stop_process = stop.process().to_string();
    let stop_execution_request = stop.execution_request().to_string();

    let before_mismatch = snapshot_exit_state(&store, lease_id.as_str());

    let proof_with_mismatch = VerifiedProcessExit::test_new(
        stamp("2026-08-22T10:00:07Z"),
        2000_u128,
        store.core.service_generation,
        lease_id.to_string(),
        stop_session.clone(),
        stop_process.clone(),
        stop_execution_request.clone(),
        stop_committed_lease_rv,
        stop_session_rv,
        stop_process_rv,
        stop_fencing_gen,
        1234_u64,
        ServiceStartEvidence::test_fixture().canonical().to_string(),
        5678_u64,
        Sha256Digest::from_str(
            "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        )
        .unwrap_or_else(|_| panic!("failed to parse test digest a")),
        0_u64,
        999_u64,
        Sha256Digest::from_str(
            "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        )
        .unwrap_or_else(|_| panic!("failed to parse test digest b")),
        Some(
            Sha256Digest::from_str(
                "sha256:1111111111111111111111111111111111111111111111111111111111111111",
            )
            .unwrap_or_else(|_| panic!("failed to parse test digest 1")),
        ),
        super::process_journal_types::exit::ExitClass::Graceful,
        None,
        Some(stamp("2026-08-22T10:00:05Z")),
        Some(1_787_392_805),
        Some(0),
        Some(104_u128),
        Some(1),
    )
    .unwrap_or_else(|error| panic!("construct proof: {error:?}"));

    let result = store.record_verified_exit(&mut stop, &proof_with_mismatch);
    assert!(
        result.is_err(),
        "exit should be rejected when heartbeat monotonic differs"
    );

    let after_mismatch = snapshot_exit_state(&store, lease_id.as_str());
    assert_eq!(
        before_mismatch, after_mismatch,
        "state should remain unchanged after rejection"
    );
}

#[test]
fn exact_retry_returns_actual_released_count() {
    let fixture = Fixture::new();
    let mut store = fixture.ready();
    let request = fixture.request("01ARZ3NDEKTSV4RRFFQ69G5RETRY");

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
        "exact-retry-001",
    );

    let mut starting = record_starting(&mut store, &mut prepared);

    let stop_clock = clock(&store, "2026-08-22T10:00:06Z", 104);
    let mut stop = store
        .request_stop_starting(
            &mut starting,
            &ProcessStopDisposition::completed(),
            &stop_clock,
        )
        .unwrap_or_else(|error| panic!("request_stop_starting: {error:?}"));

    let stop_committed_lease_rv = stop.committed_lease_row_version();
    let stop_session_rv = stop.session_row_version();
    let stop_process_rv = stop.process_row_version();
    let stop_fencing_gen = stop.observed_fencing_generation();
    let stop_session = stop.session().to_string();
    let stop_process = stop.process().to_string();
    let stop_execution_request = stop.execution_request().to_string();

    let proof = VerifiedProcessExit::test_new_graceful(
        stamp("2026-08-22T10:00:06Z"),
        store.core.service_generation,
        lease_id.to_string(),
        stop_session.clone(),
        stop_process.clone(),
        stop_execution_request.clone(),
        stop_committed_lease_rv,
        stop_session_rv,
        stop_process_rv,
        stop_fencing_gen,
        1234_u64,
        ServiceStartEvidence::test_fixture().canonical().to_string(),
        5678_u64,
        Sha256Digest::from_str(
            "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        )
        .unwrap_or_else(|_| panic!("failed to parse test digest a")),
        0_u64,
        999_u64,
        Sha256Digest::from_str(
            "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        )
        .unwrap_or_else(|_| panic!("failed to parse test digest b")),
        None,
        1000_u128,
    )
    .unwrap_or_else(|error| panic!("construct proof: {error:?}"));

    let result_first = store
        .record_verified_exit(&mut stop, &proof)
        .unwrap_or_else(|error| panic!("record_verified_exit first: {error:?}"));

    assert!(result_first.is_recorded(), "first call should be Recorded");
    assert_eq!(
        result_first.released_reservations(),
        4,
        "first call should release 4"
    );

    let result_replay = store
        .record_verified_exit(&mut stop, &proof)
        .unwrap_or_else(|error| panic!("record_verified_exit replay: {error:?}"));

    assert!(
        result_replay.is_already_recorded(),
        "replay call should be AlreadyRecorded"
    );
    assert_eq!(
        result_replay.released_reservations(),
        4,
        "replay should return actual released count of 4, not 0"
    );
}

#[test]
fn contradictory_terminal_state_rejected_before_writes() {
    let fixture = Fixture::new();
    let mut store = fixture.ready();
    let request = fixture.request("01ARZ3NDEKTSV4RRFFQ69G5CONTRA");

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
        "contra-001",
    );

    let mut starting = record_starting(&mut store, &mut prepared);

    let stop_clock = clock(&store, "2026-08-22T10:00:06Z", 104);
    let mut stop = store
        .request_stop_starting(
            &mut starting,
            &ProcessStopDisposition::completed(),
            &stop_clock,
        )
        .unwrap_or_else(|error| panic!("request_stop_starting: {error:?}"));

    let stop_committed_lease_rv = stop.committed_lease_row_version();
    let stop_session_rv = stop.session_row_version();
    let stop_process_rv = stop.process_row_version();
    let stop_fencing_gen = stop.observed_fencing_generation();
    let stop_session = stop.session().to_string();
    let stop_process = stop.process().to_string();
    let stop_execution_request = stop.execution_request().to_string();

    let initial_state = snapshot_exit_state(&store, lease_id.as_str());

    let proof = VerifiedProcessExit::test_new_graceful(
        stamp("2026-08-22T10:00:06Z"),
        store.core.service_generation,
        lease_id.to_string(),
        stop_session.clone(),
        stop_process.clone(),
        stop_execution_request.clone(),
        stop_committed_lease_rv,
        stop_session_rv,
        stop_process_rv,
        stop_fencing_gen,
        1234_u64,
        ServiceStartEvidence::test_fixture().canonical().to_string(),
        5678_u64,
        Sha256Digest::from_str(
            "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        )
        .unwrap_or_else(|_| panic!("failed to parse test digest a")),
        0_u64,
        999_u64,
        Sha256Digest::from_str(
            "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        )
        .unwrap_or_else(|_| panic!("failed to parse test digest b")),
        None,
        1000_u128,
    )
    .unwrap_or_else(|error| panic!("construct proof: {error:?}"));

    let _ = store
        .record_verified_exit(&mut stop, &proof)
        .unwrap_or_else(|error| panic!("record_verified_exit: {error:?}"));

    let state_after_first = snapshot_exit_state(&store, lease_id.as_str());
    assert_ne!(
        initial_state, state_after_first,
        "state should change after successful exit"
    );

    let proof_with_wrong_exit_code = VerifiedProcessExit::test_new_graceful(
        stamp("2026-08-22T10:00:06Z"),
        store.core.service_generation,
        lease_id.to_string(),
        stop_session.clone(),
        stop_process.clone(),
        stop_execution_request.clone(),
        stop_committed_lease_rv,
        stop_session_rv,
        stop_process_rv,
        stop_fencing_gen,
        1234_u64,
        ServiceStartEvidence::test_fixture().canonical().to_string(),
        5678_u64,
        Sha256Digest::from_str(
            "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        )
        .unwrap_or_else(|_| panic!("failed to parse test digest a")),
        127_u64,
        999_u64,
        Sha256Digest::from_str(
            "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        )
        .unwrap_or_else(|_| panic!("failed to parse test digest b")),
        None,
        1000_u128,
    )
    .unwrap_or_else(|error| panic!("construct proof: {error:?}"));

    let result_contradictory = store.record_verified_exit(&mut stop, &proof_with_wrong_exit_code);
    assert!(
        result_contradictory.is_err(),
        "contradictory proof with different exit code should be rejected"
    );

    let final_state = snapshot_exit_state(&store, lease_id.as_str());
    assert_eq!(
        state_after_first, final_state,
        "state should not change after contradictory proof rejection (fail-closed)"
    );
}
