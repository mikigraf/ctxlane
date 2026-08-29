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

fn seed_active_session(ready: &mut ReadyStore, fixture: &Fixture) -> String {
    let lease_id = load_tests::seed(ready, &fixture.request());

    resolved_status(ready.test_connection(), LeaseStatus::Active);

    let conn = ready.test_connection_mut();
    let tx = conn
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .unwrap_or_else(|error| panic!("begin immediate: {error}"));

    let session_id = "session_00000000000000000000000000".to_string();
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

    tx.commit()
        .unwrap_or_else(|error| panic!("commit session: {error}"));

    session_id
}

#[test]
fn valid_session_revision_chain_qualifies_before_recovery_gate() {
    let fixture = Fixture::new();
    let mut ready = fixture.ready();
    seed_active_session(&mut ready, &fixture);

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
fn corrupt_session_revision_is_rejected_before_generation_write() {
    let fixture = Fixture::new();
    let mut ready = fixture.ready();
    seed_active_session(&mut ready, &fixture);

    let conn = ready.test_connection_mut();
    conn.execute_batch(
        "DROP TRIGGER lease_session_revisions_immutable_update;
         UPDATE lease_session_revisions SET created_at_seconds = 1787392805;
         CREATE TRIGGER lease_session_revisions_immutable_update
         BEFORE UPDATE ON lease_session_revisions
         BEGIN
             SELECT RAISE(ABORT, 'lease_session_revisions cannot be updated');
         END;",
    )
    .unwrap_or_else(|error| panic!("corrupt: {error}"));

    conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
        .unwrap_or_else(|error| panic!("checkpoint: {error}"));

    let gen_before: i64 = scalar(conn, "SELECT COUNT(*) FROM service_generations");
    let revision_value_before: i64 = scalar(
        conn,
        "SELECT created_at_seconds FROM lease_session_revisions",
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

    let revision_value_after: i64 = scalar(
        &conn,
        "SELECT created_at_seconds FROM lease_session_revisions",
    );
    assert_eq!(
        revision_value_after, revision_value_before,
        "revision value unchanged"
    );

    let user_version: i64 = scalar(&conn, "PRAGMA user_version");
    assert_eq!(user_version, 4, "user_version should be 4");

    let trigger_exists: bool = scalar(
        &conn,
        "SELECT EXISTS(SELECT 1 FROM sqlite_master
                      WHERE type='trigger' AND name='lease_session_revisions_immutable_update')",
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
