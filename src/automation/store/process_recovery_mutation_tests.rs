//! Positive-path and idempotent-replay tests for
//! `RecoveringStore::record_process_recovery_proof`.
//!
//! Every fixture here reopens the store as a *new* `RecoveringStore`
//! generation (mirroring a real restart) against the same on-disk database a
//! `ReadyStore` generation already quarantined a process in, so the writer
//! under test runs exactly where it is scoped to run: during recovery,
//! before the store becomes `Ready`.

use crate::automation::contracts::{FencingGeneration, Sha256Digest};
use crate::automation::lease::ServiceClockGeneration;

use super::activation_lifecycle_tests::{Fixture, stamp};
use super::process_journal_types::ProcessBirthEvidence;
use super::process_journal_types::recovery::{RecoveryInspectionProof, RecoveryProofKind};
use super::v4_process_recovery_proof_tests::{
    Seed, quarantine, row_version, seed_starting, stop_and_verify_live,
};
use super::{RecoveringStore, ServiceStartEvidence};

pub(super) struct Predecessor {
    pub(super) lease_row_version: u64,
    pub(super) session_row_version: u64,
    pub(super) process_row_version: u64,
    pub(super) fencing: FencingGeneration,
    pub(super) birth: ProcessBirthEvidence,
    pub(super) session_binding_digest: Option<Sha256Digest>,
}

pub(super) fn read_predecessor(store: &super::ReadyStore, seed: &Seed) -> Predecessor {
    let conn = store.test_connection();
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
        .unwrap_or_else(|error| panic!("read process birth: {error}"));
    let session_binding_digest: Option<String> = conn
        .query_row(
            "SELECT session_binding_digest FROM lease_sessions WHERE session_id = ?1",
            [&seed.session_id],
            |row| row.get(0),
        )
        .unwrap_or_else(|error| panic!("read session binding: {error}"));

    let service_start = ServiceStartEvidence::new(&boot_identity[5..])
        .unwrap_or_else(|error| panic!("boot identity: {error:?}"));
    let birth = ProcessBirthEvidence::new(
        u64::try_from(pid).unwrap_or_else(|_| panic!("pid overflow")),
        &service_start,
        u64::try_from(start_ticks).unwrap_or_else(|_| panic!("start_ticks overflow")),
        exe_digest
            .parse()
            .unwrap_or_else(|error| panic!("executable digest: {error:?}")),
        u64::try_from(exe_device).unwrap_or_else(|_| panic!("executable_device overflow")),
        u64::try_from(exe_inode).unwrap_or_else(|_| panic!("executable_inode overflow")),
        cgroup
            .parse()
            .unwrap_or_else(|error| panic!("cgroup digest: {error:?}")),
    )
    .unwrap_or_else(|error| panic!("birth evidence: {error:?}"));

    Predecessor {
        lease_row_version: row_version(conn, "leases", "lease_id", &seed.lease_id),
        session_row_version: row_version(conn, "lease_sessions", "session_id", &seed.session_id),
        process_row_version: row_version(conn, "lease_processes", "process_id", &seed.process_id),
        fencing: FencingGeneration::from_value(
            u64::try_from(fencing).unwrap_or_else(|_| panic!("fencing overflow")),
        )
        .unwrap_or_else(|error| panic!("fencing: {error:?}")),
        birth,
        session_binding_digest: session_binding_digest.map(|value| {
            value
                .parse()
                .unwrap_or_else(|error| panic!("session binding: {error:?}"))
        }),
    }
}

pub(super) fn reopen_as_recovering(fixture: &Fixture, tag: &str) -> RecoveringStore {
    let boot = format!("22222222-2222-4222-8222-2222222222{tag}");
    let evidence =
        ServiceStartEvidence::new(&boot).unwrap_or_else(|error| panic!("resolver boot: {error:?}"));
    RecoveringStore::open(
        &fixture.paths,
        &fixture.profile.installation,
        &stamp("2026-08-22T11:00:00Z"),
        evidence,
    )
    .unwrap_or_else(|error| panic!("reopen as recovering: {error:?}"))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn absent_proof(
    seed: &Seed,
    execution_request_id: &str,
    origin: ServiceClockGeneration,
    recovering: &RecoveringStore,
    predecessor: &Predecessor,
) -> RecoveryInspectionProof {
    RecoveryInspectionProof::test_new(
        seed.lease_id.clone(),
        seed.session_id.clone(),
        seed.process_id.clone(),
        execution_request_id.to_string(),
        origin,
        recovering.service_clock_generation(),
        recovering.core.boot_identity.canonical().to_string(),
        predecessor.lease_row_version,
        predecessor.session_row_version,
        predecessor.process_row_version,
        predecessor.fencing,
        stamp("2026-08-22T11:00:05Z"),
        5_000_000_000u128,
        test_only_clone_birth(&predecessor.birth),
        predecessor.session_binding_digest,
        None,
        RecoveryProofKind::Absent,
    )
    .unwrap_or_else(|error| panic!("absent proof: {error:?}"))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn terminated_proof(
    seed: &Seed,
    execution_request_id: &str,
    origin: ServiceClockGeneration,
    recovering: &RecoveringStore,
    predecessor: &Predecessor,
    exit_code: i32,
) -> RecoveryInspectionProof {
    RecoveryInspectionProof::test_new(
        seed.lease_id.clone(),
        seed.session_id.clone(),
        seed.process_id.clone(),
        execution_request_id.to_string(),
        origin,
        recovering.service_clock_generation(),
        recovering.core.boot_identity.canonical().to_string(),
        predecessor.lease_row_version,
        predecessor.session_row_version,
        predecessor.process_row_version,
        predecessor.fencing,
        stamp("2026-08-22T11:00:05Z"),
        5_000_000_000u128,
        test_only_clone_birth(&predecessor.birth),
        predecessor.session_binding_digest,
        Some(exit_code),
        RecoveryProofKind::Terminated,
    )
    .unwrap_or_else(|error| panic!("terminated proof: {error:?}"))
}

/// `ProcessBirthEvidence` deliberately has no `Clone`; every proof built from
/// the same predecessor snapshot re-derives its own copy the same way
/// production code would (from durable, re-readable evidence), rather than
/// smuggling one instance across two logically distinct proof objects.
pub(super) fn test_only_clone_birth(birth: &ProcessBirthEvidence) -> ProcessBirthEvidence {
    let service_start = ServiceStartEvidence::new(&birth.boot_identity()[5..])
        .unwrap_or_else(|error| panic!("boot identity: {error:?}"));
    ProcessBirthEvidence::new(
        birth.pid(),
        &service_start,
        birth.start_ticks(),
        birth.executable_digest(),
        birth.executable_device(),
        birth.executable_inode(),
        birth.cgroup_digest(),
    )
    .unwrap_or_else(|error| panic!("birth evidence: {error:?}"))
}

#[test]
fn prior_process_quarantine_is_cas_revision_audited_and_idempotent() {
    let fixture = Fixture::new();
    let mut ready = fixture.ready();
    let seed = seed_starting(
        &mut ready,
        &fixture,
        "01ARZ3NDEKTSV4RRFFQ69G5PB1",
        "recover-quarantine",
    );
    let lease_row_version: i64 = ready
        .test_connection()
        .query_row(
            "SELECT row_version FROM leases WHERE lease_id = ?1",
            [&seed.lease_id],
            |row| row.get(0),
        )
        .unwrap_or_else(|error| panic!("lease row version: {error}"));
    drop(ready);

    let mut recovering = reopen_as_recovering(&fixture, "03");
    let result = recovering
        .quarantine_prior_process(&seed.process_id, &stamp("2026-08-22T11:00:05Z"))
        .unwrap_or_else(|error| panic!("quarantine prior process: {error:?}"));
    assert!(result.changed());
    assert_eq!(
        result.row_version(),
        u64::try_from(lease_row_version)
            .unwrap_or_else(|error| panic!("lease row version conversion: {error}"))
            + 1
    );

    let (lease_state, session_state, process_state, disposition, quarantined): (
        String,
        String,
        String,
        String,
        bool,
    ) = recovering
        .test_connection()
        .query_row(
            "SELECT l.recovery_state, s.state, p.state, p.recovery_disposition, l.quarantined
             FROM leases l
             JOIN lease_sessions s ON s.lease_id = l.lease_id
             JOIN lease_processes p ON p.process_id = ?1
             WHERE l.lease_id = p.lease_id",
            [&seed.process_id],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            },
        )
        .unwrap_or_else(|error| panic!("quarantine state: {error}"));
    assert_eq!(lease_state, "REQUIRED");
    assert_eq!(session_state, "QUARANTINED");
    assert_eq!(process_state, "QUARANTINED");
    assert_eq!(disposition, "UNVERIFIABLE");
    assert!(quarantined);

    let revision_counts: (i64, i64) = recovering
        .test_connection()
        .query_row(
            "SELECT
                (SELECT COUNT(*) FROM lease_session_revisions WHERE session_id = ?1),
                (SELECT COUNT(*) FROM lease_process_revisions WHERE process_id = ?2)",
            rusqlite::params![seed.session_id, seed.process_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap_or_else(|error| panic!("revision counts: {error}"));
    assert!(revision_counts.0 >= 1);
    assert!(revision_counts.1 >= 1);
    assert_eq!(
        recovering
            .test_connection()
            .query_row(
                "SELECT COUNT(*) FROM audit_events
                 WHERE lease_id = ?1 AND event_type = 'lease.recovery-required'",
                [&seed.lease_id],
                |row| row.get::<_, i64>(0),
            )
            .unwrap_or_else(|error| panic!("audit count: {error}")),
        1
    );

    let replay = recovering
        .quarantine_prior_process(&seed.process_id, &stamp("2026-08-22T11:00:06Z"))
        .unwrap_or_else(|error| panic!("quarantine replay: {error:?}"));
    assert!(!replay.changed());
    assert_eq!(replay.row_version(), result.row_version());
}

fn held_capacity_count(store: &super::ReadyStore, lease_id: &str) -> i64 {
    store
        .test_connection()
        .query_row(
            "SELECT COUNT(*) FROM capacity_reservations WHERE lease_id = ?1 AND state = 'HELD'",
            [lease_id],
            |row| row.get(0),
        )
        .unwrap_or_else(|error| panic!("count held capacity: {error}"))
}

#[test]
fn absent_recovery_proof_records_and_replays_idempotently() {
    let fixture = Fixture::new();
    let mut store = fixture.ready();
    let seed = seed_starting(
        &mut store,
        &fixture,
        "01ARZ3NDEKTSV4RRFFQ69G5PA1",
        "recover-absent",
    );
    quarantine(&mut store, &seed);
    let predecessor = read_predecessor(&store, &seed);
    let origin = store.service_clock_generation();
    let held_before = held_capacity_count(&store, &seed.lease_id);
    assert_eq!(
        held_before, 4,
        "capacity must still be held before recovery"
    );
    drop(store);

    let mut recovering = reopen_as_recovering(&fixture, "01");

    let proof = absent_proof(&seed, "recover-absent", origin, &recovering, &predecessor);
    let result = recovering
        .record_process_recovery_proof(&proof)
        .unwrap_or_else(|error| panic!("record_process_recovery_proof: {error:?}"));
    assert!(result.is_recorded());
    assert_eq!(
        result.new_process_row_version(),
        predecessor.process_row_version + 1
    );
    assert_eq!(
        result.new_session_row_version(),
        predecessor.session_row_version + 1
    );
    assert_eq!(
        result.new_lease_row_version(),
        predecessor.lease_row_version + 1
    );
    // A terminal recovery proof ends the prior-generation lease authority;
    // only after process/session exit does the four-dimensional reservation
    // graph become releasable.
    assert_eq!(result.released_reservations(), 4);
    assert!(!result.cleanup_deferred());

    let proof_count: i64 = recovering
        .test_connection()
        .query_row(
            "SELECT COUNT(*) FROM process_recovery_proofs WHERE process_id = ?1",
            [&seed.process_id],
            |row| row.get(0),
        )
        .unwrap_or_else(|error| panic!("count proofs: {error}"));
    assert_eq!(proof_count, 1);

    let replay_proof = absent_proof(&seed, "recover-absent", origin, &recovering, &predecessor);
    let replay = recovering
        .record_process_recovery_proof(&replay_proof)
        .unwrap_or_else(|error| panic!("replay record_process_recovery_proof: {error:?}"));
    assert!(replay.is_already_recorded());
    assert_eq!(
        replay.new_process_row_version(),
        result.new_process_row_version()
    );
    assert_eq!(
        replay.new_session_row_version(),
        result.new_session_row_version()
    );
    assert_eq!(
        replay.new_lease_row_version(),
        result.new_lease_row_version()
    );
    assert_eq!(replay.released_reservations(), 4);

    let proof_count_after_replay: i64 = recovering
        .test_connection()
        .query_row(
            "SELECT COUNT(*) FROM process_recovery_proofs WHERE process_id = ?1",
            [&seed.process_id],
            |row| row.get(0),
        )
        .unwrap_or_else(|error| panic!("count proofs after replay: {error}"));
    assert_eq!(
        proof_count_after_replay, 1,
        "replay must not insert a second proof row"
    );

    // A terminal recovery proof must clear the lease authority and recovery
    // latch far enough for the conservative readiness gate to complete.
    recovering
        .into_ready(&stamp("2026-08-22T11:00:06Z"))
        .unwrap_or_else(|error| panic!("terminal recovery should reach ready: {error:?}"));
}

#[test]
fn terminated_recovery_proof_records_and_replays_idempotently() {
    let fixture = Fixture::new();
    let mut store = fixture.ready();
    let seed = seed_starting(
        &mut store,
        &fixture,
        "01ARZ3NDEKTSV4RRFFQ69G5PT1",
        "recover-terminated",
    );
    stop_and_verify_live(&mut store, &seed);
    let predecessor = read_predecessor(&store, &seed);
    let origin = store.service_clock_generation();
    drop(store);

    let mut recovering = reopen_as_recovering(&fixture, "02");

    let proof = terminated_proof(
        &seed,
        "recover-terminated",
        origin,
        &recovering,
        &predecessor,
        137,
    );
    let result = recovering
        .record_process_recovery_proof(&proof)
        .unwrap_or_else(|error| panic!("record_process_recovery_proof: {error:?}"));
    assert!(result.is_recorded());
    assert_eq!(
        result.new_process_row_version(),
        predecessor.process_row_version + 1
    );
    assert_eq!(
        result.new_session_row_version(),
        predecessor.session_row_version + 1
    );

    let replay_proof = terminated_proof(
        &seed,
        "recover-terminated",
        origin,
        &recovering,
        &predecessor,
        137,
    );
    let replay = recovering
        .record_process_recovery_proof(&replay_proof)
        .unwrap_or_else(|error| panic!("replay record_process_recovery_proof: {error:?}"));
    assert!(replay.is_already_recorded());
    assert_eq!(
        replay.new_process_row_version(),
        result.new_process_row_version()
    );

    let exit_code: Option<i64> = recovering
        .test_connection()
        .query_row(
            "SELECT exit_code FROM lease_processes WHERE process_id = ?1",
            [&seed.process_id],
            |row| row.get(0),
        )
        .unwrap_or_else(|error| panic!("read exit_code: {error}"));
    assert_eq!(exit_code, Some(137));
}
