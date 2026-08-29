use std::{fmt::Debug, fs, path::PathBuf, str::FromStr};

use rusqlite::Connection;
use tempfile::TempDir;

use crate::{
    automation::{
        contracts::{LeaseStatus, UtcTimestamp},
        store::{ReadyStore, RecoveringStore, StoreError},
    },
    config::AppPaths,
    model::InstallationUid,
};

use super::test_support::TestAutomationProfile;

struct Fixture {
    _temporary: TempDir,
    paths: AppPaths,
    installation: InstallationUid,
    profile: TestAutomationProfile,
}

impl Fixture {
    fn new() -> Self {
        let temporary = TempDir::new().unwrap_or_else(|error| panic!("tempdir: {error}"));
        let root = temporary
            .path()
            .canonicalize()
            .unwrap_or_else(|error| panic!("canonical tempdir: {error}"));
        let paths = AppPaths::for_root(root.join("ctxlane"));
        let profile = TestAutomationProfile::install(&paths);
        Self {
            paths,
            installation: profile.installation.clone(),
            profile,
            _temporary: temporary,
        }
    }

    fn ready(&self) -> ReadyStore {
        RecoveringStore::open(
            &self.paths,
            &self.installation,
            &stamp("2026-08-22T10:00:00Z"),
            super::ServiceStartEvidence::test_fixture(),
        )
        .unwrap_or_else(|error| panic!("open: {error:?}"))
        .into_ready(&stamp("2026-08-22T10:00:01Z"))
        .unwrap_or_else(|error| panic!("ready: {error:?}"))
    }
}

fn parsed<T>(value: &str) -> T
where
    T: FromStr,
    T::Err: Debug,
{
    value
        .parse()
        .unwrap_or_else(|error| panic!("parse {value}: {error:?}"))
}

fn stamp(value: &str) -> UtcTimestamp {
    parsed(value)
}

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

mod helpers {
    use rusqlite::Connection;

    pub fn frozen_process_projection(conn: &Connection) -> Vec<rusqlite::types::Value> {
        conn.query_row(
            "SELECT process_id, lease_id, service_generation, state, process_id_number,
                    process_identity, execution_handle, worker_identity,
                    observed_fencing_generation, launch_intent_at_utc,
                    launch_intent_at_seconds, launch_intent_at_nanos,
                    started_at_utc, started_at_seconds, started_at_nanos,
                    stop_requested_at_utc, stop_requested_at_seconds, stop_requested_at_nanos,
                    ended_at_utc, ended_at_seconds, ended_at_nanos, exit_code
             FROM lease_processes",
            [],
            |row| {
                Ok(vec![
                    row.get::<_, rusqlite::types::Value>(0)?,
                    row.get::<_, rusqlite::types::Value>(1)?,
                    row.get::<_, rusqlite::types::Value>(2)?,
                    row.get::<_, rusqlite::types::Value>(3)?,
                    row.get::<_, rusqlite::types::Value>(4)?,
                    row.get::<_, rusqlite::types::Value>(5)?,
                    row.get::<_, rusqlite::types::Value>(6)?,
                    row.get::<_, rusqlite::types::Value>(7)?,
                    row.get::<_, rusqlite::types::Value>(8)?,
                    row.get::<_, rusqlite::types::Value>(9)?,
                    row.get::<_, rusqlite::types::Value>(10)?,
                    row.get::<_, rusqlite::types::Value>(11)?,
                    row.get::<_, rusqlite::types::Value>(12)?,
                    row.get::<_, rusqlite::types::Value>(13)?,
                    row.get::<_, rusqlite::types::Value>(14)?,
                    row.get::<_, rusqlite::types::Value>(15)?,
                    row.get::<_, rusqlite::types::Value>(16)?,
                    row.get::<_, rusqlite::types::Value>(17)?,
                    row.get::<_, rusqlite::types::Value>(18)?,
                    row.get::<_, rusqlite::types::Value>(19)?,
                    row.get::<_, rusqlite::types::Value>(20)?,
                    row.get::<_, rusqlite::types::Value>(21)?,
                ])
            },
        )
        .unwrap_or_else(|error| panic!("query frozen projection: {error}"))
    }
}

#[test]
fn v4_ddl_failure_rolls_back_byte_identically() {
    let fixture = Fixture::new();
    let mut ready = fixture.ready();
    super::migration_tests::downgrade_to_frozen_v3(ready.test_connection());
    ready
        .test_connection()
        .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
        .unwrap_or_else(|error| panic!("checkpoint before failure: {error}"));
    let database = fixture.paths.automation_lease_store();
    let before = fs::read(&database).unwrap_or_else(|error| panic!("read before: {error}"));

    ready
        .test_connection()
        .execute_batch(
            "CREATE TEMP TRIGGER fail_v4_migration
             BEFORE INSERT ON main.schema_migrations WHEN NEW.version = 4
             BEGIN SELECT RAISE(ABORT, 'injected v4 migration failure'); END;",
        )
        .unwrap_or_else(|error| panic!("install migration-row failure: {error}"));
    let installation = fixture.installation.clone();
    assert_eq!(
        super::migrations::test_apply_v4(
            ready.test_connection_mut(),
            &installation,
            &stamp("2026-08-22T10:01:00Z"),
        ),
        Err(StoreError::DatabaseUnavailable)
    );
    ready
        .test_connection()
        .execute_batch("DROP TRIGGER temp.fail_v4_migration;")
        .unwrap_or_else(|error| panic!("drop migration failure: {error}"));
    assert_eq!(
        scalar::<i64>(ready.test_connection(), "PRAGMA user_version"),
        3
    );
    assert_eq!(
        scalar::<i64>(
            ready.test_connection(),
            "SELECT count(*) FROM schema_migrations"
        ),
        3
    );
    assert_eq!(
        scalar::<i64>(
            ready.test_connection(),
            "SELECT count(*) FROM sqlite_schema
             WHERE name IN (
                'lease_sessions',
                'lease_sessions_insert_validation',
                'lease_sessions_recovery',
                'lease_sessions_advance_only',
                'lease_session_revisions',
                'lease_session_revisions_lease',
                'lease_session_revisions_snapshot_insert',
                'lease_session_revisions_immutable_update',
                'lease_session_revisions_delete_guard',
                'lease_processes_format1_legacy_transition',
                'lease_processes_format2_transition_only',
                'lease_processes_format2_binding_insert',
                'lease_processes_format2_binding_update',
                'lease_processes_execution_request',
                'lease_processes_session_history',
                'lease_processes_session_create',
                'lease_process_revisions',
                'lease_process_revisions_lease',
                'lease_process_revisions_session',
                'lease_process_revisions_snapshot_insert',
                'lease_process_revisions_immutable_update',
                'lease_process_revisions_delete_guard',
                'service_generations_boot_identity_insert_validation',
                'service_generations_boot_identity_update_immutable',
                'service_generations_boot_identity_ready_validation',
                'process_event_details',
                'process_event_details_process',
                'process_event_details_session',
                'process_event_details_format_insert',
                'process_event_details_immutable',
                'audit_events_process_detail_required',
                'audit_events_process_fencing_validation',
                'audit_events_process_binding_validation',
                'audit_events_process_exited_closed_required',
                'audit_events_process_launch_start_closed_null',
                'audit_events_non_process_detail_rejection',
                'service_generations_generation_boot',
                'process_recovery_proofs',
                'process_recovery_proofs_process_committed',
                'process_recovery_proofs_lease_observed',
                'process_recovery_proofs_resolver_phase',
                'process_recovery_proofs_insert_validation',
                'process_recovery_proofs_immutable_update'
             )"
        ),
        0
    );
    drop(ready);
    let after = fs::read(&database).unwrap_or_else(|error| panic!("read after: {error}"));
    assert_eq!(after, before);
    assert!(!sidecar(database.clone(), "-journal").exists());
    assert!(!sidecar(database.clone(), "-wal").exists());
    assert!(!sidecar(database, "-shm").exists());
}

#[test]
fn semantic_corrupt_v3_is_rejected_before_v4_or_generation_write() {
    let fixture = Fixture::new();
    let ready = fixture.ready();
    ready
        .test_connection()
        .execute_batch(
            "INSERT INTO audit_events (
                audit_event_id, service_generation, event_type, outcome,
                event_at_utc, event_at_seconds, event_at_nanos, actor
             ) VALUES (
                'audit_00000000000000000000000008',
                (SELECT max(service_generation) FROM service_generations),
                'caller.authentication-failed', 'failed',
                '2026-08-22T10:00:02Z', 1787392802, 0, 'service'
             )",
        )
        .unwrap_or_else(|error| panic!("insert valid audit: {error}"));
    super::migration_tests::downgrade_to_frozen_v3(ready.test_connection());

    // Query the exact SQL for the audit_events_immutable trigger before dropping it
    let trigger_sql: String = scalar(
        ready.test_connection(),
        "SELECT sql FROM sqlite_schema
         WHERE type = 'trigger' AND name = 'audit_events_immutable'",
    );

    // Drop the trigger to allow corruption, perform the update, then recreate it
    ready
        .test_connection()
        .execute_batch("DROP TRIGGER audit_events_immutable;")
        .unwrap_or_else(|error| panic!("drop trigger: {error}"));

    ready
        .test_connection()
        .execute_batch(
            "UPDATE audit_events
             SET actor = 'caller:attacker'
             WHERE audit_event_id = 'audit_00000000000000000000000008';",
        )
        .unwrap_or_else(|error| panic!("corrupt actor field: {error}"));

    // Recreate the exact trigger
    ready
        .test_connection()
        .execute_batch(&trigger_sql)
        .unwrap_or_else(|error| panic!("recreate trigger: {error}"));

    // Verify the trigger was recreated
    let trigger_exists: i64 = scalar(
        ready.test_connection(),
        "SELECT count(*) FROM sqlite_schema
         WHERE type = 'trigger' AND name = 'audit_events_immutable'",
    );
    assert_eq!(trigger_exists, 1);

    // Checkpoint and capture the corrupted-but-schema-exact v3 state
    ready
        .test_connection()
        .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
        .unwrap_or_else(|error| panic!("checkpoint after corrupt: {error}"));
    let database = fixture.paths.automation_lease_store();
    let before =
        fs::read(&database).unwrap_or_else(|error| panic!("read corrupted state: {error}"));
    let audit_count_before =
        scalar::<i64>(ready.test_connection(), "SELECT count(*) FROM audit_events");
    let lease_count_before = scalar::<i64>(ready.test_connection(), "SELECT count(*) FROM leases");
    let gen_count_before = scalar::<i64>(
        ready.test_connection(),
        "SELECT count(*) FROM service_generations",
    );
    drop(ready);

    assert!(
        matches!(
            RecoveringStore::open(
                &fixture.paths,
                &fixture.installation,
                &stamp("2026-08-22T10:01:00Z"),
                super::ServiceStartEvidence::test_fixture(),
            ),
            Err(StoreError::IntegrityCheckFailed)
        ),
        "open must reject corrupted v3 with IntegrityCheckFailed"
    );
    let after = fs::read(&database).unwrap_or_else(|error| panic!("read after reject: {error}"));
    assert_eq!(after, before);

    // Single final inspection connection for all remaining assertions
    let connection =
        Connection::open(&database).unwrap_or_else(|error| panic!("inspect rejected: {error}"));

    assert_eq!(scalar::<i64>(&connection, "PRAGMA user_version"), 3);
    assert_eq!(
        scalar::<i64>(&connection, "SELECT count(*) FROM schema_migrations"),
        3
    );
    assert_eq!(
        scalar::<i64>(
            &connection,
            "SELECT count(*) FROM sqlite_schema
             WHERE name IN (
                'lease_sessions',
                'lease_session_revisions',
                'lease_session_revisions_lease',
                'lease_session_revisions_snapshot_insert',
                'lease_session_revisions_immutable_update',
                'lease_session_revisions_delete_guard',
                'lease_process_revisions',
                'lease_process_revisions_lease',
                'lease_process_revisions_session',
                'lease_process_revisions_snapshot_insert',
                'lease_process_revisions_immutable_update',
                'lease_process_revisions_delete_guard',
                'process_event_details',
                'audit_events_process_detail_required',
                'audit_events_process_fencing_validation',
                'audit_events_process_binding_validation',
                'audit_events_process_exited_closed_required',
                'audit_events_process_launch_start_closed_null',
                'audit_events_non_process_detail_rejection',
                'service_generations_generation_boot',
                'process_recovery_proofs',
                'process_recovery_proofs_process_committed',
                'process_recovery_proofs_lease_observed',
                'process_recovery_proofs_resolver_phase',
                'process_recovery_proofs_insert_validation',
                'process_recovery_proofs_immutable_update'
             )"
        ),
        0
    );
    assert_eq!(
        scalar::<i64>(&connection, "SELECT count(*) FROM audit_events"),
        audit_count_before
    );
    assert_eq!(
        scalar::<i64>(&connection, "SELECT count(*) FROM leases"),
        lease_count_before
    );
    assert_eq!(
        scalar::<i64>(&connection, "SELECT count(*) FROM service_generations"),
        gen_count_before
    );
    drop(connection);

    assert!(!sidecar(database.clone(), "-journal").exists());
    assert!(!sidecar(database.clone(), "-wal").exists());
    assert!(!sidecar(database, "-shm").exists());
}

#[test]
fn legal_v3_running_process_migrates_losslessly_and_remains_recovery_only() {
    let fixture = Fixture::new();
    let mut ready = fixture.ready();

    let request = {
        let mut r = super::load_tests::request();
        fixture.profile.bind_request(&mut r);
        r
    };

    let caller = super::load_tests::caller();
    let host = super::load_tests::host();
    let issuance = super::load_tests::clock(&ready, 10);

    ready
        .begin_acquire(&request, &caller, &host, &issuance)
        .unwrap_or_else(|error| panic!("seed: {error:?}"));

    super::load_tests::resolved_status(ready.test_connection(), LeaseStatus::Active);
    super::recovery_tests::insert_running_evidence(ready.test_connection());

    let before_projection = helpers::frozen_process_projection(ready.test_connection());

    super::migration_tests::downgrade_to_frozen_v3(ready.test_connection());

    let after_downgrade_projection = helpers::frozen_process_projection(ready.test_connection());

    assert_eq!(before_projection, after_downgrade_projection);
    assert_eq!(
        scalar::<i64>(ready.test_connection(), "PRAGMA user_version"),
        3
    );

    ready
        .test_connection()
        .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
        .unwrap_or_else(|error| panic!("checkpoint: {error}"));
    drop(ready);

    let recovering = RecoveringStore::open(
        &fixture.paths,
        &fixture.installation,
        &stamp("2026-08-22T10:01:00Z"),
        super::ServiceStartEvidence::test_fixture(),
    )
    .unwrap_or_else(|error| panic!("reopen: {error:?}"));

    let conn = recovering.test_connection();
    assert_eq!(scalar::<i64>(conn, "PRAGMA user_version"), 4);

    let after_migration_projection = helpers::frozen_process_projection(conn);

    assert_eq!(after_migration_projection, before_projection);

    assert_eq!(
        scalar::<i64>(
            conn,
            "SELECT count(*) FROM lease_processes WHERE record_format_version = 1"
        ),
        1
    );

    assert_eq!(
        scalar::<i64>(
            conn,
            "SELECT count(*) FROM lease_processes WHERE record_format_version = 1
              AND execution_request_id IS NULL AND execution_request_digest IS NULL
              AND session_id IS NULL AND session_action IS NULL AND row_version IS NULL
              AND harness_digest IS NULL AND config_digest IS NULL
              AND protocol_digest IS NULL AND protocol_version IS NULL
              AND process_boot_identity IS NULL AND process_start_ticks IS NULL
              AND executable_digest IS NULL AND executable_device IS NULL
              AND executable_inode IS NULL AND cgroup_digest IS NULL
              AND heartbeat_at_utc IS NULL AND heartbeat_at_seconds IS NULL
              AND heartbeat_at_nanos IS NULL AND heartbeat_monotonic_nanos IS NULL
              AND heartbeat_service_generation IS NULL AND exit_class IS NULL
              AND recovery_disposition IS NULL"
        ),
        1
    );

    assert_eq!(
        scalar::<i64>(conn, "SELECT count(*) FROM lease_sessions"),
        0
    );

    assert_eq!(
        scalar::<i64>(conn, "SELECT count(*) FROM process_event_details"),
        0
    );

    assert!(matches!(
        recovering.into_ready(&stamp("2026-08-22T10:02:00Z")),
        Err(StoreError::RecoveryRequired)
    ));
}
