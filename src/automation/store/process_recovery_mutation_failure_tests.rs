//! Contradiction/staleness/out-of-scope negative tests for
//! `RecoveringStore::record_process_recovery_proof`. Every case here must
//! reject without ever writing a `process_recovery_proofs` row or touching
//! the predecessor process/session rows.

use crate::automation::lease::ServiceClockGeneration;

use super::StoreError;
use super::activation_lifecycle_tests::{Fixture, stamp};
use super::process_journal_types::recovery::RecoveryProofKind;
use super::process_recovery_mutation_tests::{
    absent_proof, read_predecessor, reopen_as_recovering, terminated_proof,
};
use super::v4_process_recovery_proof_tests::{
    quarantine, row_version, seed_starting, stop_and_verify_live,
};

fn proof_count(recovering: &super::RecoveringStore, process_id: &str) -> i64 {
    recovering
        .test_connection()
        .query_row(
            "SELECT COUNT(*) FROM process_recovery_proofs WHERE process_id = ?1",
            [process_id],
            |row| row.get(0),
        )
        .unwrap_or_else(|error| panic!("count proofs: {error}"))
}

#[test]
fn live_recovery_moves_to_stopping_and_replays_without_release() {
    let fixture = Fixture::new();
    let mut store = fixture.ready();
    let seed = seed_starting(
        &mut store,
        &fixture,
        "01ARZ3NDEKTSV4RRFFQ69G5NL1",
        "recover-live",
    );
    quarantine(&mut store, &seed);
    let predecessor = read_predecessor(&store, &seed);
    let origin = store.service_clock_generation();
    drop(store);

    let mut recovering = reopen_as_recovering(&fixture, "10");
    let proof = super::process_journal_types::recovery::RecoveryInspectionProof::test_new(
        seed.lease_id.clone(),
        seed.session_id.clone(),
        seed.process_id.clone(),
        "recover-live".to_string(),
        origin,
        recovering.service_clock_generation(),
        recovering.core.boot_identity.canonical().to_string(),
        predecessor.lease_row_version,
        predecessor.session_row_version,
        predecessor.process_row_version,
        predecessor.fencing,
        stamp("2026-08-22T11:00:05Z"),
        5_000_000_000u128,
        super::process_recovery_mutation_tests::test_only_clone_birth(&predecessor.birth),
        predecessor.session_binding_digest,
        None,
        RecoveryProofKind::Live,
    )
    .unwrap_or_else(|error| panic!("live proof: {error:?}"));

    let result = recovering
        .record_process_recovery_proof(&proof)
        .unwrap_or_else(|error| panic!("live recovery: {error:?}"));
    assert!(result.is_recorded());
    assert_eq!(result.released_reservations(), 0);
    assert_eq!(proof_count(&recovering, &seed.process_id), 1);

    let (process_state, disposition, process_stop_requested): (String, String, bool) = recovering
        .test_connection()
        .query_row(
            "SELECT state, recovery_disposition, stop_requested_at_utc IS NOT NULL
             FROM lease_processes WHERE process_id = ?1",
            [&seed.process_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap_or_else(|error| panic!("read process state: {error}"));
    assert_eq!(process_state, "STOPPING");
    assert_eq!(disposition, "VERIFIED_LIVE");
    assert!(process_stop_requested);

    let (session_state, reconnect_permitted): (String, bool) = recovering
        .test_connection()
        .query_row(
            "SELECT state, reconnect_permitted FROM lease_sessions WHERE session_id = ?1",
            [&seed.session_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap_or_else(|error| panic!("read session state: {error}"));
    assert_eq!(session_state, "CLOSING");
    assert!(!reconnect_permitted);

    let held: i64 = recovering
        .test_connection()
        .query_row(
            "SELECT COUNT(*) FROM capacity_reservations WHERE lease_id = ?1 AND state = 'HELD'",
            [&seed.lease_id],
            |row| row.get(0),
        )
        .unwrap_or_else(|error| panic!("count held capacity: {error}"));
    assert_eq!(held, 4);

    let replay = recovering
        .record_process_recovery_proof(&proof)
        .unwrap_or_else(|error| panic!("live replay: {error:?}"));
    assert!(replay.is_already_recorded());
    assert_eq!(replay.released_reservations(), 0);
    assert_eq!(proof_count(&recovering, &seed.process_id), 1);

    // A later recovery-generation observation may terminate the exact
    // STOPPING/CLOSING predecessor. It clears REQUIRED only after the
    // proof-bound transition; the still-active lease retains capacity.
    let terminated_predecessor = read_predecessor_from_recovering(&recovering, &seed);
    let terminated = terminated_proof(
        &seed,
        "recover-live",
        origin,
        &recovering,
        &terminated_predecessor,
        137,
    );
    let terminated_result = recovering
        .record_process_recovery_proof(&terminated)
        .unwrap_or_else(|error| panic!("terminated recovery: {error:?}"));
    assert!(terminated_result.is_recorded());
    assert_eq!(terminated_result.released_reservations(), 4);

    let (recovery_state, final_process_state, final_session_state): (String, String, String) =
        recovering
            .test_connection()
            .query_row(
                "SELECT l.recovery_state, p.state, s.state
                 FROM leases l
                 JOIN lease_processes p ON p.lease_id = l.lease_id
                 JOIN lease_sessions s ON s.session_id = p.session_id
                 WHERE l.lease_id = ?1",
                [&seed.lease_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap_or_else(|error| panic!("read terminated recovery state: {error}"));
    assert_eq!(recovery_state, "NONE");
    assert_eq!(final_process_state, "EXITED");
    assert_eq!(final_session_state, "CLOSED");

    let terminated_replay = recovering
        .record_process_recovery_proof(&terminated)
        .unwrap_or_else(|error| panic!("terminated replay: {error:?}"));
    assert!(terminated_replay.is_already_recorded());
    assert_eq!(terminated_replay.released_reservations(), 4);
}

fn read_predecessor_from_recovering(
    recovering: &super::RecoveringStore,
    seed: &super::v4_process_recovery_proof_tests::Seed,
) -> super::process_recovery_mutation_tests::Predecessor {
    let conn = recovering.test_connection();
    let (fencing, pid, boot_identity, start_ticks, exe_digest, exe_device, exe_inode, cgroup): (
        i64,
        i64,
        String,
        i64,
        String,
        i64,
        i64,
        String,
    ) = conn
        .query_row(
            "SELECT observed_fencing_generation, process_id_number, process_boot_identity,
                    process_start_ticks, executable_digest, executable_device, executable_inode,
                    cgroup_digest
             FROM lease_processes WHERE process_id = ?1",
            [&seed.process_id],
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
                ))
            },
        )
        .unwrap_or_else(|error| panic!("read terminated birth: {error}"));
    let binding: Option<String> = conn
        .query_row(
            "SELECT session_binding_digest FROM lease_sessions WHERE session_id = ?1",
            [&seed.session_id],
            |row| row.get(0),
        )
        .unwrap_or_else(|error| panic!("read terminated binding: {error}"));
    let boot = super::ServiceStartEvidence::new(&boot_identity[5..])
        .unwrap_or_else(|error| panic!("read terminated boot: {error:?}"));
    let birth = super::process_journal_types::ProcessBirthEvidence::new(
        u64::try_from(pid).unwrap_or_else(|_| panic!("pid overflow")),
        &boot,
        u64::try_from(start_ticks).unwrap_or_else(|_| panic!("start ticks overflow")),
        exe_digest
            .parse()
            .unwrap_or_else(|error| panic!("exe digest: {error:?}")),
        u64::try_from(exe_device).unwrap_or_else(|_| panic!("device overflow")),
        u64::try_from(exe_inode).unwrap_or_else(|_| panic!("inode overflow")),
        cgroup
            .parse()
            .unwrap_or_else(|error| panic!("cgroup digest: {error:?}")),
    )
    .unwrap_or_else(|error| panic!("terminated birth: {error:?}"));
    super::process_recovery_mutation_tests::Predecessor {
        lease_row_version: row_version(conn, "leases", "lease_id", &seed.lease_id),
        session_row_version: row_version(conn, "lease_sessions", "session_id", &seed.session_id),
        process_row_version: row_version(conn, "lease_processes", "process_id", &seed.process_id),
        fencing: crate::automation::contracts::FencingGeneration::from_value(
            u64::try_from(fencing).unwrap_or_else(|_| panic!("fence overflow")),
        )
        .unwrap_or_else(|error| panic!("fence: {error:?}")),
        birth,
        session_binding_digest: binding.map(|value| {
            value
                .parse()
                .unwrap_or_else(|error| panic!("binding digest: {error:?}"))
        }),
    }
}

#[test]
fn stale_predecessor_process_row_version_is_rejected() {
    let fixture = Fixture::new();
    let mut store = fixture.ready();
    let seed = seed_starting(
        &mut store,
        &fixture,
        "01ARZ3NDEKTSV4RRFFQ69G5NS1",
        "recover-stale",
    );
    quarantine(&mut store, &seed);
    let mut predecessor = read_predecessor(&store, &seed);
    let origin = store.service_clock_generation();
    drop(store);

    // No such row_version has ever existed for this process, so the store
    // cannot find any predecessor to bind against.
    predecessor.process_row_version += 1;

    let mut recovering = reopen_as_recovering(&fixture, "11");
    let proof = absent_proof(&seed, "recover-stale", origin, &recovering, &predecessor);
    let result = recovering.record_process_recovery_proof(&proof);
    assert_eq!(result.err(), Some(StoreError::ConcurrentMutation));
    assert_eq!(proof_count(&recovering, &seed.process_id), 0);

    let state: String = recovering
        .test_connection()
        .query_row(
            "SELECT state FROM lease_processes WHERE process_id = ?1",
            [&seed.process_id],
            |row| row.get(0),
        )
        .unwrap_or_else(|error| panic!("read process state: {error}"));
    assert_eq!(
        state, "QUARANTINED",
        "rejected proof must not mutate the predecessor"
    );
}

#[test]
fn contradictory_proof_after_successful_commit_is_rejected() {
    let fixture = Fixture::new();
    let mut store = fixture.ready();
    let seed = seed_starting(
        &mut store,
        &fixture,
        "01ARZ3NDEKTSV4RRFFQ69G5NC1",
        "recover-contradict",
    );
    quarantine(&mut store, &seed);
    let predecessor = read_predecessor(&store, &seed);
    let origin = store.service_clock_generation();
    drop(store);

    let mut recovering = reopen_as_recovering(&fixture, "12");
    let first = absent_proof(
        &seed,
        "recover-contradict",
        origin,
        &recovering,
        &predecessor,
    );
    recovering
        .record_process_recovery_proof(&first)
        .unwrap_or_else(|error| panic!("first proof: {error:?}"));
    assert_eq!(proof_count(&recovering, &seed.process_id), 1);

    // Same predecessor process row version, but a different observation —
    // the ticket_binding_digest differs, so this cannot be an exact replay.
    let contradiction = super::process_journal_types::recovery::RecoveryInspectionProof::test_new(
        seed.lease_id.clone(),
        seed.session_id.clone(),
        seed.process_id.clone(),
        "recover-contradict".to_string(),
        origin,
        recovering.service_clock_generation(),
        recovering.core.boot_identity.canonical().to_string(),
        predecessor.lease_row_version,
        predecessor.session_row_version,
        predecessor.process_row_version,
        predecessor.fencing,
        stamp("2026-08-22T11:30:00Z"),
        9_000_000_000u128,
        super::process_recovery_mutation_tests::test_only_clone_birth(&predecessor.birth),
        predecessor.session_binding_digest,
        None,
        RecoveryProofKind::Absent,
    )
    .unwrap_or_else(|error| panic!("contradiction proof: {error:?}"));

    let result = recovering.record_process_recovery_proof(&contradiction);
    assert_eq!(result.err(), Some(StoreError::IntegrityCheckFailed));
    assert_eq!(
        proof_count(&recovering, &seed.process_id),
        1,
        "a contradicting proof must never be written"
    );
}

#[test]
fn terminated_kind_rejects_quarantined_predecessor() {
    let fixture = Fixture::new();
    let mut store = fixture.ready();
    let seed = seed_starting(
        &mut store,
        &fixture,
        "01ARZ3NDEKTSV4RRFFQ69G5NQ1",
        "recover-wrong-state",
    );
    // Quarantine (not stop-and-verify-live) leaves the process
    // QUARANTINED/NONE, which is a legal ABSENT predecessor but not a legal
    // TERMINATED one.
    quarantine(&mut store, &seed);
    let predecessor = read_predecessor(&store, &seed);
    let origin = store.service_clock_generation();
    drop(store);

    let mut recovering = reopen_as_recovering(&fixture, "13");
    let proof = terminated_proof(
        &seed,
        "recover-wrong-state",
        origin,
        &recovering,
        &predecessor,
        1,
    );
    let result = recovering.record_process_recovery_proof(&proof);
    assert_eq!(result.err(), Some(StoreError::IntegrityCheckFailed));
    assert_eq!(proof_count(&recovering, &seed.process_id), 0);
}

#[test]
fn absent_kind_rejects_stopping_verified_live_predecessor() {
    let fixture = Fixture::new();
    let mut store = fixture.ready();
    let seed = seed_starting(
        &mut store,
        &fixture,
        "01ARZ3NDEKTSV4RRFFQ69G5NR1",
        "recover-wrong-state-2",
    );
    stop_and_verify_live(&mut store, &seed);
    let predecessor = read_predecessor(&store, &seed);
    let origin = store.service_clock_generation();
    drop(store);

    let mut recovering = reopen_as_recovering(&fixture, "14");
    let proof = absent_proof(
        &seed,
        "recover-wrong-state-2",
        origin,
        &recovering,
        &predecessor,
    );
    let result = recovering.record_process_recovery_proof(&proof);
    assert_eq!(result.err(), Some(StoreError::IntegrityCheckFailed));
    assert_eq!(proof_count(&recovering, &seed.process_id), 0);
}

#[test]
fn resolver_generation_mismatch_with_current_service_is_rejected() {
    let fixture = Fixture::new();
    let mut store = fixture.ready();
    let seed = seed_starting(
        &mut store,
        &fixture,
        "01ARZ3NDEKTSV4RRFFQ69G5NG1",
        "recover-wrong-gen",
    );
    quarantine(&mut store, &seed);
    let predecessor = read_predecessor(&store, &seed);
    let origin = store.service_clock_generation();
    drop(store);

    let mut recovering = reopen_as_recovering(&fixture, "15");
    // A resolver generation strictly greater than origin, but not the
    // generation this actual running service instance is on.
    let wrong_resolver_generation = ServiceClockGeneration::from_value(origin.get() + 100);
    let proof = super::process_journal_types::recovery::RecoveryInspectionProof::test_new(
        seed.lease_id.clone(),
        seed.session_id.clone(),
        seed.process_id.clone(),
        "recover-wrong-gen".to_string(),
        origin,
        wrong_resolver_generation,
        recovering.core.boot_identity.canonical().to_string(),
        predecessor.lease_row_version,
        predecessor.session_row_version,
        predecessor.process_row_version,
        predecessor.fencing,
        stamp("2026-08-22T11:00:05Z"),
        5_000_000_000u128,
        super::process_recovery_mutation_tests::test_only_clone_birth(&predecessor.birth),
        predecessor.session_binding_digest,
        None,
        RecoveryProofKind::Absent,
    )
    .unwrap_or_else(|error| panic!("wrong-generation proof: {error:?}"));

    let result = recovering.record_process_recovery_proof(&proof);
    assert_eq!(result.err(), Some(StoreError::IntegrityCheckFailed));
    assert_eq!(proof_count(&recovering, &seed.process_id), 0);
}

#[test]
fn resolver_boot_identity_mismatch_with_current_service_is_rejected() {
    let fixture = Fixture::new();
    let mut store = fixture.ready();
    let seed = seed_starting(
        &mut store,
        &fixture,
        "01ARZ3NDEKTSV4RRFFQ69G5NB1",
        "recover-wrong-boot",
    );
    quarantine(&mut store, &seed);
    let predecessor = read_predecessor(&store, &seed);
    let origin = store.service_clock_generation();
    drop(store);

    let mut recovering = reopen_as_recovering(&fixture, "16");
    let wrong_boot = super::ServiceStartEvidence::new("99999999-9999-4999-8999-999999999999")
        .unwrap_or_else(|error| panic!("wrong boot evidence: {error:?}"));
    let proof = super::process_journal_types::recovery::RecoveryInspectionProof::test_new(
        seed.lease_id.clone(),
        seed.session_id.clone(),
        seed.process_id.clone(),
        "recover-wrong-boot".to_string(),
        origin,
        recovering.service_clock_generation(),
        wrong_boot.canonical().to_string(),
        predecessor.lease_row_version,
        predecessor.session_row_version,
        predecessor.process_row_version,
        predecessor.fencing,
        stamp("2026-08-22T11:00:05Z"),
        5_000_000_000u128,
        super::process_recovery_mutation_tests::test_only_clone_birth(&predecessor.birth),
        predecessor.session_binding_digest,
        None,
        RecoveryProofKind::Absent,
    )
    .unwrap_or_else(|error| panic!("wrong-boot proof: {error:?}"));

    let result = recovering.record_process_recovery_proof(&proof);
    assert_eq!(result.err(), Some(StoreError::IntegrityCheckFailed));
    assert_eq!(proof_count(&recovering, &seed.process_id), 0);
}

#[test]
fn cleanup_deferred_is_respected_before_writing() {
    let fixture = Fixture::new();
    let mut store = fixture.ready();
    let seed = seed_starting(
        &mut store,
        &fixture,
        "01ARZ3NDEKTSV4RRFFQ69G5ND1",
        "recover-deferred",
    );
    quarantine(&mut store, &seed);
    let predecessor = read_predecessor(&store, &seed);
    let origin = store.service_clock_generation();
    drop(store);

    let mut recovering = reopen_as_recovering(&fixture, "17");
    recovering
        .core
        .latch_profile_cleanup(recovering_profile_uid(&recovering, &seed));

    let proof = absent_proof(&seed, "recover-deferred", origin, &recovering, &predecessor);
    let result = recovering.record_process_recovery_proof(&proof);
    assert_eq!(result.err(), Some(StoreError::RecoveryRequired));
    assert_eq!(proof_count(&recovering, &seed.process_id), 0);
}

fn recovering_profile_uid(
    recovering: &super::RecoveringStore,
    seed: &super::v4_process_recovery_proof_tests::Seed,
) -> crate::model::ProfileUid {
    let raw: String = recovering
        .test_connection()
        .query_row(
            "SELECT profile_uid FROM leases WHERE lease_id = ?1",
            [&seed.lease_id],
            |row| row.get(0),
        )
        .unwrap_or_else(|error| panic!("read profile_uid: {error}"));
    raw.parse()
        .unwrap_or_else(|error| panic!("parse profile_uid: {error:?}"))
}
