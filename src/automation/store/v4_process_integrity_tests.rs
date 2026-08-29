use std::path::PathBuf;

use rusqlite::Connection;

use crate::automation::{
    contracts::LeaseStatus,
    store::{ReadyStore, RecoveringStore, StoreError},
};

use super::load_tests::{self, Fixture, resolved_status, stamp};

fn scalar<T: rusqlite::types::FromSql>(connection: &Connection, sql: &str) -> T {
    connection
        .query_row(sql, [], |row| row.get(0))
        .unwrap_or_else(|error| panic!("query scalar: {error}"))
}

fn sidecar(path: PathBuf, suffix: &str) -> PathBuf {
    let mut value = path.into_os_string();
    value.push(suffix);
    PathBuf::from(value)
}

fn reopen(fixture: &Fixture) -> Connection {
    Connection::open(fixture.paths.automation_lease_store())
        .unwrap_or_else(|error| panic!("reopen: {error}"))
}

fn assert_no_sidecars(fixture: &Fixture) {
    let database = fixture.paths.automation_lease_store();
    for suffix in ["-journal", "-wal", "-shm"] {
        let path = sidecar(database.clone(), suffix);
        assert!(
            !path.exists(),
            "{suffix} should not exist after integrity failure"
        );
    }
}

fn assert_open_rejected_with_integrity_failure(fixture: &Fixture) {
    let result = RecoveringStore::open(
        &fixture.paths,
        &fixture.installation,
        &stamp("2026-08-22T10:01:00Z"),
        super::ServiceStartEvidence::test_fixture(),
    );
    assert!(
        matches!(result, Err(StoreError::IntegrityCheckFailed)),
        "open should return IntegrityCheckFailed"
    );
}

fn seed_active_process_v4(ready: &mut ReadyStore, fixture: &Fixture) -> String {
    let lease_id = load_tests::seed(ready, &fixture.request());
    resolved_status(ready.test_connection(), LeaseStatus::Active);

    let conn = ready.test_connection_mut();
    let tx = conn
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .unwrap_or_else(|error| panic!("begin immediate: {error}"));

    let session_id = "session_00000000000000000000000000".to_string();
    let process_id = "process_00000000000000000000000000".to_string();
    let (service_generation, fencing_generation): (i64, i64) = tx
        .query_row(
            "SELECT service_generation, fencing_generation FROM leases LIMIT 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap_or_else(|error| panic!("lease query: {error}"));

    tx.execute(
        "INSERT INTO lease_sessions (
            session_id, lease_id, service_generation, state, reconnect_permitted,
            session_binding_digest, observed_fencing_generation, row_version,
            created_at_utc, created_at_seconds, created_at_nanos,
            closed_at_utc, closed_at_seconds, closed_at_nanos, closed_disposition
         ) VALUES (?, ?, ?, 'OPEN', 0, NULL, ?, 1,
            '2026-08-22T10:00:04Z', 1787392804, 0, NULL, NULL, NULL, NULL)",
        rusqlite::params![
            &session_id,
            lease_id.as_str(),
            service_generation,
            fencing_generation
        ],
    )
    .unwrap_or_else(|error| panic!("insert lease_sessions: {error}"));

    tx.execute(
        "INSERT INTO lease_session_revisions (
            session_id, lease_id, service_generation, state, reconnect_permitted,
            session_binding_digest, observed_fencing_generation, row_version,
            created_at_utc, created_at_seconds, created_at_nanos,
            closed_at_utc, closed_at_seconds, closed_at_nanos, closed_disposition
         ) VALUES (?, ?, ?, 'OPEN', 0, NULL, ?, 1,
            '2026-08-22T10:00:04Z', 1787392804, 0, NULL, NULL, NULL, NULL)",
        rusqlite::params![
            &session_id,
            lease_id.as_str(),
            service_generation,
            fencing_generation
        ],
    )
    .unwrap_or_else(|error| panic!("insert lease_session_revisions: {error}"));

    let execution_handle: String = tx
        .query_row("SELECT execution_handle FROM leases LIMIT 1", [], |row| {
            row.get(0)
        })
        .unwrap_or_else(|error| panic!("execution_handle query: {error}"));

    let worker_identity: Option<String> = tx
        .query_row("SELECT worker_identity FROM leases LIMIT 1", [], |row| {
            row.get(0)
        })
        .unwrap_or_else(|error| panic!("worker_identity query: {error}"));

    let boot_identity: String = tx
        .query_row(
            "SELECT boot_identity FROM service_generations WHERE service_generation = ? LIMIT 1",
            [service_generation],
            |row| row.get(0),
        )
        .unwrap_or_else(|error| panic!("boot_identity query: {error}"));

    let digest_request = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let digest_config = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let digest_harness = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
    let digest_protocol = "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
    let protocol_version = "v1";

    tx.execute(
        "INSERT INTO lease_processes (
            process_id, lease_id, service_generation, state, execution_handle,
            worker_identity, observed_fencing_generation,
            launch_intent_at_utc, launch_intent_at_seconds, launch_intent_at_nanos,
            record_format_version, execution_request_id, execution_request_digest,
            session_id, session_action, row_version,
            harness_digest, config_digest, protocol_digest, protocol_version,
            recovery_disposition
         ) VALUES (?, ?, ?, 'LAUNCH_INTENT', ?, ?, ?,
            '2026-08-22T10:00:04Z', 1787392804, 0,
            2, 'exec-req-001', ?, ?, 'CREATE', 1,
            ?, ?, ?, ?, 'NONE')",
        rusqlite::params![
            &process_id,
            lease_id.as_str(),
            service_generation,
            &execution_handle,
            &worker_identity,
            fencing_generation,
            digest_request,
            &session_id,
            digest_harness,
            digest_config,
            digest_protocol,
            protocol_version
        ],
    )
    .unwrap_or_else(|error| panic!("insert lease_processes: {error}"));

    tx.execute(
        "INSERT INTO lease_process_revisions (
            process_id, lease_id, service_generation, state, execution_handle,
            worker_identity, observed_fencing_generation,
            launch_intent_at_utc, launch_intent_at_seconds, launch_intent_at_nanos,
            record_format_version, execution_request_id, execution_request_digest,
            session_id, session_row_version, session_action, row_version,
            harness_digest, config_digest, protocol_digest, protocol_version,
            recovery_disposition
         ) VALUES (?, ?, ?, 'LAUNCH_INTENT', ?, ?, ?,
            '2026-08-22T10:00:04Z', 1787392804, 0,
            2, 'exec-req-001', ?, ?, 1, 'CREATE', 1,
            ?, ?, ?, ?, 'NONE')",
        rusqlite::params![
            &process_id,
            lease_id.as_str(),
            service_generation,
            &execution_handle,
            &worker_identity,
            fencing_generation,
            digest_request,
            &session_id,
            digest_harness,
            digest_config,
            digest_protocol,
            protocol_version
        ],
    )
    .unwrap_or_else(|error| panic!("insert lease_process_revisions rv1: {error}"));

    tx.execute(
        "INSERT INTO process_event_details (
            audit_event_id, lease_id, process_id, record_format_version,
            session_id, execution_request_id, process_row_version,
            session_row_version, exit_class
         ) VALUES (?, ?, ?, 2, ?, 'exec-req-001', 1, 1, NULL)",
        rusqlite::params![
            "audit_00000000000000000000000003",
            lease_id.as_str(),
            &process_id,
            &session_id
        ],
    )
    .unwrap_or_else(|error| panic!("insert process_event_details launch: {error}"));

    tx.execute(
        "UPDATE leases SET next_audit_sequence = 4, row_version = row_version + 1",
        [],
    )
    .unwrap_or_else(|error| panic!("update lease for launch audit: {error}"));

    tx.execute(
        "INSERT INTO audit_events (
            audit_event_id, lease_id, sequence, service_generation, event_type,
            outcome, lease_status, recovery_state, quarantined,
            event_at_utc, event_at_seconds, event_at_nanos, actor,
            client_request_id, tenant_id, work_order_id, work_order_digest,
            run_id, attempt_id, role, provider, profile_uid, profile_ref,
            repository_id, workspace_id, environment, authenticated_caller,
            host_identity, fencing_generation, effective_policy_digest
         ) SELECT 'audit_00000000000000000000000003', l.lease_id, 3,
            l.service_generation, 'process.launch-intent', 'recorded', 'ACTIVE',
            'NONE', 0, '2026-08-22T10:00:04Z', 1787392804, 0,
            'service', r.client_request_id, l.tenant_id, l.work_order_id,
            l.work_order_digest, l.run_id, l.attempt_id, l.role, l.provider,
            l.profile_uid, l.profile_ref, l.repository_id, l.workspace_id,
            l.environment, l.authenticated_caller, l.host_identity,
            l.fencing_generation, l.effective_policy_digest
         FROM leases l JOIN lease_requests r
           ON r.request_record_id = l.request_record_id",
        [],
    )
    .unwrap_or_else(|error| panic!("insert launch audit: {error}"));

    tx.execute(
        "UPDATE lease_processes SET state = 'STARTING', row_version = 2,
            process_id_number = 4242,
            process_boot_identity = ?,
            process_start_ticks = 1000,
            executable_digest = 'sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee',
            executable_device = 2049,
            executable_inode = 12345,
            cgroup_digest = 'sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff'
         WHERE process_id = ?",
        rusqlite::params![&boot_identity, &process_id],
    )
    .unwrap_or_else(|error| panic!("update lease_processes to STARTING: {error}"));

    tx.execute(
        "INSERT INTO lease_process_revisions (
            process_id, lease_id, service_generation, state, process_id_number,
            process_boot_identity, process_start_ticks,
            executable_digest, executable_device, executable_inode, cgroup_digest,
            execution_handle, worker_identity, observed_fencing_generation,
            launch_intent_at_utc, launch_intent_at_seconds, launch_intent_at_nanos,
            record_format_version, execution_request_id, execution_request_digest,
            session_id, session_row_version, session_action, row_version,
            harness_digest, config_digest, protocol_digest, protocol_version,
            recovery_disposition
         ) VALUES (?, ?, ?, 'STARTING', 4242,
            ?, 1000,
            'sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee',
            2049, 12345, 'sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff',
            ?, ?, ?,
            '2026-08-22T10:00:04Z', 1787392804, 0,
            2, 'exec-req-001', ?, ?, 1, 'CREATE', 2,
            ?, ?, ?, ?, 'NONE')",
        rusqlite::params![
            &process_id,
            lease_id.as_str(),
            service_generation,
            &boot_identity,
            &execution_handle,
            &worker_identity,
            fencing_generation,
            digest_request,
            &session_id,
            digest_harness,
            digest_config,
            digest_protocol,
            protocol_version
        ],
    )
    .unwrap_or_else(|error| panic!("insert lease_process_revisions rv2: {error}"));

    tx.execute(
        "UPDATE lease_sessions SET row_version = 2, session_binding_digest = 'sha256:1111111111111111111111111111111111111111111111111111111111111111'
         WHERE session_id = ?",
        [&session_id],
    )
    .unwrap_or_else(|error| panic!("update lease_sessions to rv2: {error}"));

    tx.execute(
        "INSERT INTO lease_session_revisions (
            session_id, lease_id, service_generation, state, reconnect_permitted,
            session_binding_digest, observed_fencing_generation, row_version,
            created_at_utc, created_at_seconds, created_at_nanos,
            closed_at_utc, closed_at_seconds, closed_at_nanos, closed_disposition
         ) VALUES (?, ?, ?, 'OPEN', 0, 'sha256:1111111111111111111111111111111111111111111111111111111111111111', ?, 2,
            '2026-08-22T10:00:04Z', 1787392804, 0, NULL, NULL, NULL, NULL)",
        rusqlite::params![
            &session_id,
            lease_id.as_str(),
            service_generation,
            fencing_generation
        ],
    )
    .unwrap_or_else(|error| panic!("insert lease_session_revisions rv2: {error}"));

    tx.execute(
        "UPDATE lease_processes SET state = 'RUNNING', row_version = 3,
            started_at_utc = '2026-08-22T10:00:05Z',
            started_at_seconds = 1787392805, started_at_nanos = 0
         WHERE process_id = ?",
        [&process_id],
    )
    .unwrap_or_else(|error| panic!("update lease_processes to RUNNING: {error}"));

    tx.execute(
        "INSERT INTO lease_process_revisions (
            process_id, lease_id, service_generation, state, process_id_number,
            process_boot_identity, process_start_ticks,
            executable_digest, executable_device, executable_inode, cgroup_digest,
            execution_handle, worker_identity, observed_fencing_generation,
            launch_intent_at_utc, launch_intent_at_seconds, launch_intent_at_nanos,
            started_at_utc, started_at_seconds, started_at_nanos,
            record_format_version, execution_request_id, execution_request_digest,
            session_id, session_row_version, session_action, row_version,
            harness_digest, config_digest, protocol_digest, protocol_version,
            recovery_disposition
         ) VALUES (?, ?, ?, 'RUNNING', 4242,
            ?, 1000,
            'sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee',
            2049, 12345, 'sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff',
            ?, ?, ?,
            '2026-08-22T10:00:04Z', 1787392804, 0,
            '2026-08-22T10:00:05Z', 1787392805, 0,
            2, 'exec-req-001', ?, ?, 2, 'CREATE', 3,
            ?, ?, ?, ?, 'NONE')",
        rusqlite::params![
            &process_id,
            lease_id.as_str(),
            service_generation,
            &boot_identity,
            &execution_handle,
            &worker_identity,
            fencing_generation,
            digest_request,
            &session_id,
            digest_harness,
            digest_config,
            digest_protocol,
            protocol_version
        ],
    )
    .unwrap_or_else(|error| panic!("insert lease_process_revisions rv3: {error}"));

    tx.execute(
        "INSERT INTO process_event_details (
            audit_event_id, lease_id, process_id, record_format_version,
            session_id, execution_request_id, process_row_version,
            session_row_version, exit_class
         ) VALUES (?, ?, ?, 2, ?, 'exec-req-001', 3, 2, NULL)",
        rusqlite::params![
            "audit_00000000000000000000000004",
            lease_id.as_str(),
            &process_id,
            &session_id
        ],
    )
    .unwrap_or_else(|error| panic!("insert process_event_details started: {error}"));

    tx.execute(
        "UPDATE leases SET next_audit_sequence = 5, row_version = row_version + 1",
        [],
    )
    .unwrap_or_else(|error| panic!("update lease for started audit: {error}"));

    tx.execute(
        "INSERT INTO audit_events (
            audit_event_id, lease_id, sequence, service_generation, event_type,
            outcome, lease_status, recovery_state, quarantined,
            event_at_utc, event_at_seconds, event_at_nanos, actor,
            client_request_id, tenant_id, work_order_id, work_order_digest,
            run_id, attempt_id, role, provider, profile_uid, profile_ref,
            repository_id, workspace_id, environment, authenticated_caller,
            host_identity, fencing_generation, effective_policy_digest
         ) SELECT 'audit_00000000000000000000000004', l.lease_id, 4,
            l.service_generation, 'process.started', 'succeeded', 'ACTIVE',
            'NONE', 0, '2026-08-22T10:00:05Z', 1787392805, 0,
            'service', r.client_request_id, l.tenant_id, l.work_order_id,
            l.work_order_digest, l.run_id, l.attempt_id, l.role, l.provider,
            l.profile_uid, l.profile_ref, l.repository_id, l.workspace_id,
            l.environment, l.authenticated_caller, l.host_identity,
            l.fencing_generation, l.effective_policy_digest
         FROM leases l JOIN lease_requests r
           ON r.request_record_id = l.request_record_id",
        [],
    )
    .unwrap_or_else(|error| panic!("insert started audit: {error}"));

    tx.commit()
        .unwrap_or_else(|error| panic!("commit process: {error}"));

    process_id
}

#[test]
fn valid_format2_process_revision_graph_qualifies_before_recovery_gate() {
    let fixture = Fixture::new();
    let mut ready = fixture.ready();
    seed_active_process_v4(&mut ready, &fixture);

    ready
        .test_connection()
        .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
        .unwrap_or_else(|error| panic!("checkpoint: {error}"));

    drop(ready);

    let gen_before: i64 = {
        let tmp_conn = Connection::open(fixture.paths.automation_lease_store())
            .unwrap_or_else(|error| panic!("reopen: {error}"));
        tmp_conn
            .query_row("SELECT COUNT(*) FROM service_generations", [], |row| {
                row.get(0)
            })
            .unwrap_or_else(|error| panic!("count before: {error}"))
    };

    let result = RecoveringStore::open(
        &fixture.paths,
        &fixture.installation,
        &stamp("2026-08-22T10:01:00Z"),
        super::ServiceStartEvidence::test_fixture(),
    );

    let recovering = result.unwrap_or_else(|error| panic!("open should succeed: {error:?}"));

    let gen_after: i64 = scalar(
        recovering.test_connection(),
        "SELECT COUNT(*) FROM service_generations",
    );
    assert_eq!(
        gen_after,
        gen_before + 1,
        "generation count incremented exactly once"
    );

    let user_version: i64 = scalar(recovering.test_connection(), "PRAGMA user_version");
    assert_eq!(user_version, 4, "user_version should be 4");

    let ready_result = recovering.into_ready(&stamp("2026-08-22T10:01:01Z"));
    assert!(
        matches!(ready_result, Err(StoreError::RecoveryRequired)),
        "into_ready should return RecoveryRequired"
    );
}

#[test]
fn corrupt_process_state_transition_is_rejected_before_generation_write() {
    let fixture = Fixture::new();
    let mut ready = fixture.ready();
    seed_active_process_v4(&mut ready, &fixture);

    let conn = ready.test_connection_mut();
    conn.execute_batch(
        "DROP TRIGGER lease_process_revisions_immutable_update;
         UPDATE lease_process_revisions SET state = 'QUARANTINED' WHERE row_version = 2;
         CREATE TRIGGER lease_process_revisions_immutable_update
         BEFORE UPDATE ON lease_process_revisions
         BEGIN
             SELECT RAISE(ABORT, 'lease_process_revisions cannot be updated');
         END;",
    )
    .unwrap_or_else(|error| panic!("corrupt: {error}"));

    conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
        .unwrap_or_else(|error| panic!("checkpoint: {error}"));

    let gen_before: i64 = scalar(conn, "SELECT COUNT(*) FROM service_generations");
    let state_before: String = scalar(
        conn,
        "SELECT state FROM lease_process_revisions WHERE row_version = 2",
    );

    drop(ready);

    let result = RecoveringStore::open(
        &fixture.paths,
        &fixture.installation,
        &stamp("2026-08-22T10:01:00Z"),
        super::ServiceStartEvidence::test_fixture(),
    );

    assert!(
        matches!(result, Err(StoreError::IntegrityCheckFailed)),
        "open should return IntegrityCheckFailed"
    );

    let conn = Connection::open(fixture.paths.automation_lease_store())
        .unwrap_or_else(|error| panic!("reopen: {error}"));

    let gen_after: i64 = scalar(&conn, "SELECT COUNT(*) FROM service_generations");
    assert_eq!(gen_after, gen_before, "generation count unchanged");

    let state_after: String = scalar(
        &conn,
        "SELECT state FROM lease_process_revisions WHERE row_version = 2",
    );
    assert_eq!(state_after, state_before, "process state unchanged");

    let user_version: i64 = scalar(&conn, "PRAGMA user_version");
    assert_eq!(user_version, 4, "user_version should be 4");

    let trigger_exists: bool = scalar(
        &conn,
        "SELECT EXISTS(SELECT 1 FROM sqlite_master
                      WHERE type='trigger' AND name='lease_process_revisions_immutable_update')",
    );
    assert!(trigger_exists, "trigger should exist");

    drop(conn);

    let database = fixture.paths.automation_lease_store();
    let journal = sidecar(database.clone(), "-journal");
    let wal = sidecar(database.clone(), "-wal");
    let shm = sidecar(database.clone(), "-shm");

    assert!(
        !journal.exists(),
        "journal should not exist after integrity failure"
    );
    assert!(
        !wal.exists(),
        "wal should not exist after integrity failure"
    );
    assert!(
        !shm.exists(),
        "shm should not exist after integrity failure"
    );
}

#[test]
fn corrupt_process_id_number_divergence_is_rejected_before_generation_write() {
    let fixture = Fixture::new();
    let mut ready = fixture.ready();
    seed_active_process_v4(&mut ready, &fixture);

    let conn = ready.test_connection_mut();
    conn.execute_batch(
        "DROP TRIGGER lease_process_revisions_immutable_update;
         UPDATE lease_process_revisions SET process_id_number = 4243 WHERE row_version = 2;
         CREATE TRIGGER lease_process_revisions_immutable_update
         BEFORE UPDATE ON lease_process_revisions
         BEGIN
             SELECT RAISE(ABORT, 'lease_process_revisions cannot be updated');
         END;",
    )
    .unwrap_or_else(|error| panic!("corrupt: {error}"));

    conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
        .unwrap_or_else(|error| panic!("checkpoint: {error}"));

    let gen_before: i64 = scalar(conn, "SELECT COUNT(*) FROM service_generations");
    let pid_before: i64 = scalar(
        conn,
        "SELECT process_id_number FROM lease_process_revisions WHERE row_version = 2",
    );

    drop(ready);

    let result = RecoveringStore::open(
        &fixture.paths,
        &fixture.installation,
        &stamp("2026-08-22T10:01:00Z"),
        super::ServiceStartEvidence::test_fixture(),
    );

    assert!(
        matches!(result, Err(StoreError::IntegrityCheckFailed)),
        "open should return IntegrityCheckFailed"
    );

    let conn = Connection::open(fixture.paths.automation_lease_store())
        .unwrap_or_else(|error| panic!("reopen: {error}"));

    let gen_after: i64 = scalar(&conn, "SELECT COUNT(*) FROM service_generations");
    assert_eq!(gen_after, gen_before, "generation count unchanged");

    let pid_after: i64 = scalar(
        &conn,
        "SELECT process_id_number FROM lease_process_revisions WHERE row_version = 2",
    );
    assert_eq!(pid_after, pid_before, "process_id_number unchanged");

    let user_version: i64 = scalar(&conn, "PRAGMA user_version");
    assert_eq!(user_version, 4, "user_version should be 4");

    drop(conn);

    let database = fixture.paths.automation_lease_store();
    let journal = sidecar(database.clone(), "-journal");
    let wal = sidecar(database.clone(), "-wal");
    let shm = sidecar(database.clone(), "-shm");

    assert!(
        !journal.exists(),
        "journal should not exist after integrity failure"
    );
    assert!(
        !wal.exists(),
        "wal should not exist after integrity failure"
    );
    assert!(
        !shm.exists(),
        "shm should not exist after integrity failure"
    );
}

#[test]
fn missing_format2_event_detail_is_rejected_before_generation_write() {
    let fixture = Fixture::new();
    let mut ready = fixture.ready();
    seed_active_process_v4(&mut ready, &fixture);

    let conn = ready.test_connection_mut();
    conn.execute(
        "DELETE FROM process_event_details WHERE audit_event_id = 'audit_00000000000000000000000004'",
        [],
    )
    .unwrap_or_else(|error| panic!("delete event detail: {error}"));

    conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
        .unwrap_or_else(|error| panic!("checkpoint: {error}"));

    let gen_before: i64 = scalar(conn, "SELECT COUNT(*) FROM service_generations");
    let detail_before: i64 = scalar(conn, "SELECT COUNT(*) FROM process_event_details");

    drop(ready);

    let result = RecoveringStore::open(
        &fixture.paths,
        &fixture.installation,
        &stamp("2026-08-22T10:01:00Z"),
        super::ServiceStartEvidence::test_fixture(),
    );

    assert!(
        matches!(result, Err(StoreError::IntegrityCheckFailed)),
        "open should return IntegrityCheckFailed"
    );

    let conn = Connection::open(fixture.paths.automation_lease_store())
        .unwrap_or_else(|error| panic!("reopen: {error}"));

    let gen_after: i64 = scalar(&conn, "SELECT COUNT(*) FROM service_generations");
    assert_eq!(gen_after, gen_before, "generation count unchanged");

    let detail_after: i64 = scalar(&conn, "SELECT COUNT(*) FROM process_event_details");
    assert_eq!(detail_after, detail_before, "detail count unchanged");

    let user_version: i64 = scalar(&conn, "PRAGMA user_version");
    assert_eq!(user_version, 4, "user_version should be 4");

    drop(conn);

    let database = fixture.paths.automation_lease_store();
    let journal = sidecar(database.clone(), "-journal");
    let wal = sidecar(database.clone(), "-wal");
    let shm = sidecar(database.clone(), "-shm");

    assert!(
        !journal.exists(),
        "journal should not exist after integrity failure"
    );
    assert!(
        !wal.exists(),
        "wal should not exist after integrity failure"
    );
    assert!(
        !shm.exists(),
        "shm should not exist after integrity failure"
    );
}

#[test]
fn format2_event_detail_wrong_existing_revision_is_rejected_before_generation_write() {
    let fixture = Fixture::new();
    let mut ready = fixture.ready();
    seed_active_process_v4(&mut ready, &fixture);

    let conn = ready.test_connection_mut();
    conn.execute_batch(
        "DROP TRIGGER process_event_details_immutable;
         UPDATE process_event_details SET process_row_version = 2
             WHERE audit_event_id = 'audit_00000000000000000000000004';
         CREATE TRIGGER process_event_details_immutable
         BEFORE UPDATE ON process_event_details
         BEGIN
             SELECT RAISE(ABORT, 'process_event_details cannot be updated');
         END;",
    )
    .unwrap_or_else(|error| panic!("corrupt: {error}"));

    conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
        .unwrap_or_else(|error| panic!("checkpoint: {error}"));

    let gen_before: i64 = scalar(conn, "SELECT COUNT(*) FROM service_generations");
    let process_row_version_before: i64 = scalar(
        conn,
        "SELECT process_row_version FROM process_event_details
         WHERE audit_event_id = 'audit_00000000000000000000000004'",
    );
    assert_eq!(
        process_row_version_before, 2,
        "precondition: corrupted value staged"
    );

    drop(ready);

    assert_open_rejected_with_integrity_failure(&fixture);

    let conn = reopen(&fixture);

    let gen_after: i64 = scalar(&conn, "SELECT COUNT(*) FROM service_generations");
    assert_eq!(gen_after, gen_before, "generation count unchanged");

    let process_row_version_after: i64 = scalar(
        &conn,
        "SELECT process_row_version FROM process_event_details
         WHERE audit_event_id = 'audit_00000000000000000000000004'",
    );
    assert_eq!(process_row_version_after, 2, "corrupt value unchanged");

    let trigger_exists: bool = scalar(
        &conn,
        "SELECT EXISTS(SELECT 1 FROM sqlite_master
                      WHERE type='trigger' AND name='process_event_details_immutable')",
    );
    assert!(trigger_exists, "trigger should exist");

    drop(conn);
    assert_no_sidecars(&fixture);
}
