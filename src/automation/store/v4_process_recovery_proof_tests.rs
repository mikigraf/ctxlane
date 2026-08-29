use super::activation_lifecycle_tests::{Fixture, begin, caller, clock, host, resolution, stamp};
use super::process_heartbeat_tests::{prepare_and_get_token, record_starting};
use super::process_journal_types::{ProcessStopDisposition, StartingExecution};
use super::records::StoredTimestamp;
use super::{AuthenticatedRequestControl, ReadyStore, ServiceStartEvidence, StoreError};
use crate::automation::contracts::{IsolationClassification, UtcTimestamp};
use crate::automation::policy::test_support::effective_policy;
use crate::model::AutomationConcurrencyMode;
use rusqlite::{Connection, TransactionBehavior, params};
#[allow(clippy::struct_field_names)]
pub(super) struct Seed {
    pub(super) lease_id: String,
    pub(super) session_id: String,
    pub(super) process_id: String,
}
pub(super) fn seed_starting(
    store: &mut ReadyStore,
    fixture: &Fixture,
    suffix: &str,
    exec_id: &str,
) -> Seed {
    let request = fixture.request(suffix);
    let (lease_id, requested_version) = begin(store, &request, 100);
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
            &clock(store, "2026-08-22T10:00:03Z", 101),
        )
        .unwrap_or_else(|error| panic!("activate: {error:?}"));
    let active_version = requested_version + 1;
    let mut prepared =
        prepare_and_get_token(store, lease_id.as_str(), active_version, &request, exec_id);
    let starting = record_starting(store, &mut prepared);
    Seed {
        lease_id: starting.lease().to_string(),
        session_id: starting.session().to_string(),
        process_id: starting.process().to_string(),
    }
}
pub(super) fn snapshot_process(conn: &Connection, process_id: &str) {
    conn.execute(
        "INSERT INTO lease_process_revisions (
            process_id, lease_id, service_generation, state, process_id_number, execution_handle,
            worker_identity, observed_fencing_generation, launch_intent_at_utc, launch_intent_at_seconds,
            launch_intent_at_nanos, started_at_utc, started_at_seconds, started_at_nanos,
            stop_requested_at_utc, stop_requested_at_seconds, stop_requested_at_nanos,
            ended_at_utc, ended_at_seconds, ended_at_nanos, exit_code, record_format_version,
            execution_request_id, execution_request_digest, session_id, session_row_version, session_action,
            row_version, harness_digest, config_digest, protocol_digest, protocol_version,
            process_boot_identity, process_start_ticks, executable_digest, executable_device, executable_inode,
            cgroup_digest, heartbeat_at_utc, heartbeat_at_seconds, heartbeat_at_nanos, heartbeat_monotonic_nanos,
            heartbeat_service_generation, exit_class, recovery_disposition
         )
         SELECT
            p.process_id, p.lease_id, p.service_generation, p.state, p.process_id_number, p.execution_handle,
            p.worker_identity, p.observed_fencing_generation, p.launch_intent_at_utc, p.launch_intent_at_seconds,
            p.launch_intent_at_nanos, p.started_at_utc, p.started_at_seconds, p.started_at_nanos,
            p.stop_requested_at_utc, p.stop_requested_at_seconds, p.stop_requested_at_nanos,
            p.ended_at_utc, p.ended_at_seconds, p.ended_at_nanos, p.exit_code, p.record_format_version,
            p.execution_request_id, p.execution_request_digest, p.session_id,
            (SELECT s.row_version FROM lease_sessions s WHERE s.session_id = p.session_id), p.session_action,
            p.row_version, p.harness_digest, p.config_digest, p.protocol_digest, p.protocol_version,
            p.process_boot_identity, p.process_start_ticks, p.executable_digest, p.executable_device,
            p.executable_inode, p.cgroup_digest, p.heartbeat_at_utc, p.heartbeat_at_seconds,
            p.heartbeat_at_nanos, p.heartbeat_monotonic_nanos, p.heartbeat_service_generation, p.exit_class,
            p.recovery_disposition
         FROM lease_processes p WHERE p.process_id = ?1",
        [process_id],
    )
    .unwrap_or_else(|error| panic!("snapshot process: {error}"));
}
pub(super) fn snapshot_session(conn: &Connection, session_id: &str) {
    conn.execute(
        "INSERT INTO lease_session_revisions (
            session_id, lease_id, service_generation, state, reconnect_permitted, session_binding_digest,
            observed_fencing_generation, row_version, created_at_utc, created_at_seconds, created_at_nanos,
            closed_at_utc, closed_at_seconds, closed_at_nanos, closed_disposition
         )
         SELECT session_id, lease_id, service_generation, state, reconnect_permitted, session_binding_digest,
            observed_fencing_generation, row_version, created_at_utc, created_at_seconds, created_at_nanos,
            closed_at_utc, closed_at_seconds, closed_at_nanos, closed_disposition
         FROM lease_sessions WHERE session_id = ?1",
        [session_id],
    )
    .unwrap_or_else(|error| panic!("snapshot session: {error}"));
}
pub(super) fn quarantine(store: &mut ReadyStore, seed: &Seed) {
    let transaction = store
        .test_connection_mut()
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .unwrap_or_else(|error| panic!("transaction: {error}"));
    transaction
        .execute(
            "UPDATE lease_sessions SET state = 'QUARANTINED', row_version = row_version + 1
             WHERE session_id = ?1",
            [&seed.session_id],
        )
        .unwrap_or_else(|error| panic!("quarantine session: {error}"));
    snapshot_session(&transaction, &seed.session_id);
    transaction
        .execute(
            "UPDATE lease_processes SET state = 'QUARANTINED', row_version = row_version + 1
             WHERE process_id = ?1",
            [&seed.process_id],
        )
        .unwrap_or_else(|error| panic!("quarantine process: {error}"));
    snapshot_process(&transaction, &seed.process_id);
    transaction
        .commit()
        .unwrap_or_else(|error| panic!("commit quarantine transaction: {error}"));
}
pub(super) fn stop_and_verify_live(store: &mut ReadyStore, seed: &Seed) {
    let execution_request_id: String = store
        .test_connection()
        .query_row(
            "SELECT execution_request_id FROM lease_processes WHERE process_id = ?1",
            [&seed.process_id],
            |row| row.get(0),
        )
        .unwrap_or_else(|error| panic!("execution request id: {error}"));
    let lease_row_version: u64 = row_version(
        store.test_connection(),
        "leases",
        "lease_id",
        &seed.lease_id,
    );
    let process_row_version: u64 = row_version(
        store.test_connection(),
        "lease_processes",
        "process_id",
        &seed.process_id,
    );
    let mut starting = StartingExecution::new(
        seed.lease_id.clone(),
        seed.session_id.clone(),
        seed.process_id.clone(),
        execution_request_id,
        lease_row_version,
        process_row_version,
        store.service_clock_generation(),
    );
    store
        .request_stop_starting(
            &mut starting,
            &ProcessStopDisposition::completed(),
            &clock(store, "2026-08-22T10:00:06Z", 104),
        )
        .unwrap_or_else(|error| panic!("request_stop_starting: {error:?}"));
    let transaction = store
        .test_connection_mut()
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .unwrap_or_else(|error| panic!("transaction: {error}"));
    transaction
        .execute(
            "UPDATE lease_processes SET recovery_disposition = 'VERIFIED_LIVE', row_version = row_version + 1
             WHERE process_id = ?1",
            [&seed.process_id],
        )
        .unwrap_or_else(|error| panic!("verify live: {error}"));
    snapshot_process(&transaction, &seed.process_id);
    transaction
        .commit()
        .unwrap_or_else(|error| panic!("commit verify-live transaction: {error}"));
}
pub(super) fn row_version(conn: &Connection, table: &str, key_column: &str, key: &str) -> u64 {
    let raw: i64 = conn
        .query_row(
            &format!("SELECT row_version FROM {table} WHERE {key_column} = ?1"),
            [key],
            |row| row.get(0),
        )
        .unwrap_or_else(|error| panic!("row_version({table}): {error}"));
    u64::try_from(raw).unwrap_or_else(|_| panic!("row_version({table}) not positive"))
}
pub(super) fn insert_resolver_generation(store: &ReadyStore, tag: u8) -> (i64, String) {
    let boot_uuid = format!("11111111-1111-4111-8111-1111111111{tag:02x}");
    let evidence = ServiceStartEvidence::new(&boot_uuid)
        .unwrap_or_else(|error| panic!("boot evidence: {error:?}"));
    let service_id = format!("service_1{}{tag:02}", "0".repeat(23));
    let started_at = stamp("2026-08-22T10:05:00Z");
    let ts = StoredTimestamp::from_utc(&started_at)
        .unwrap_or_else(|error| panic!("timestamp: {error:?}"));
    let conn = store.test_connection();
    conn.execute(
        "INSERT INTO service_generations (
            service_instance_id, boot_identity, start_outcome,
            started_at_utc, started_at_seconds, started_at_nanos
         ) VALUES (?1, ?2, 'RECOVERY_INCOMPLETE', ?3, ?4, ?5)",
        params![
            service_id,
            evidence.canonical(),
            ts.wire,
            ts.seconds,
            ts.nanos
        ],
    )
    .unwrap_or_else(|error| panic!("insert resolver generation: {error}"));
    let generation: i64 = conn
        .query_row(
            "SELECT service_generation FROM service_generations WHERE service_instance_id = ?1",
            [&service_id],
            |row| row.get(0),
        )
        .unwrap_or_else(|error| panic!("read resolver generation: {error}"));
    (generation, evidence.canonical().to_string())
}
pub(super) fn proof_id(tag: u8) -> String {
    format!("recovery_1{}{tag:02}", "0".repeat(23))
}
pub(super) fn ticket_digest(tag: u8) -> String {
    format!("sha256:{}{tag:02x}", "0".repeat(62))
}
pub(super) fn origin_generation(store: &ReadyStore) -> i64 {
    i64::try_from(store.service_clock_generation().get())
        .unwrap_or_else(|_| panic!("origin generation"))
}
pub(super) struct ProofArgs<'a> {
    pub(super) proof_id: String,
    pub(super) ticket_digest: String,
    pub(super) phase: &'static str,
    pub(super) kind: &'static str,
    pub(super) origin_generation: i64,
    pub(super) resolver_generation: i64,
    pub(super) resolver_boot: &'a str,
    pub(super) observed_at: UtcTimestamp,
    pub(super) exit_code: Option<i64>,
}
pub(super) fn insert_proof(
    conn: &Connection,
    seed: &Seed,
    args: &ProofArgs<'_>,
) -> Result<usize, rusqlite::Error> {
    let ts = StoredTimestamp::from_utc(&args.observed_at)
        .unwrap_or_else(|error| panic!("timestamp: {error:?}"));
    let monotonic: [u8; 16] = 1_000_000_u128.to_be_bytes();
    conn.execute(
        "INSERT INTO process_recovery_proofs (
            recovery_proof_id, ticket_binding_digest, lease_id, session_id, process_id, execution_request_id,
            phase, kind, origin_service_generation, resolver_service_generation, resolver_boot_identity,
            predecessor_lease_row_version, committed_lease_row_version,
            predecessor_session_row_version, committed_session_row_version,
            predecessor_process_row_version, committed_process_row_version,
            observed_fencing_generation, observed_at_utc, observed_at_seconds, observed_at_nanos,
            observed_monotonic_nanos, process_id_number, process_boot_identity, process_start_ticks,
            executable_digest, executable_device, executable_inode, cgroup_digest,
            session_binding_digest, exit_code
         )
         SELECT
            ?1, ?2, p.lease_id, p.session_id, p.process_id, p.execution_request_id,
            ?3, ?4, ?5, ?6, ?7,
            (SELECT row_version FROM leases WHERE lease_id = p.lease_id),
            (SELECT row_version FROM leases WHERE lease_id = p.lease_id) + 1,
            (SELECT row_version FROM lease_sessions WHERE session_id = p.session_id),
            (SELECT row_version FROM lease_sessions WHERE session_id = p.session_id) + 1,
            p.row_version, p.row_version + 1,
            p.observed_fencing_generation, ?8, ?9, ?10, ?11,
            p.process_id_number, p.process_boot_identity, p.process_start_ticks,
            p.executable_digest, p.executable_device, p.executable_inode, p.cgroup_digest,
            (SELECT session_binding_digest FROM lease_sessions WHERE session_id = p.session_id), ?12
         FROM lease_processes p WHERE p.process_id = ?13",
        params![
            args.proof_id,
            args.ticket_digest,
            args.phase,
            args.kind,
            args.origin_generation,
            args.resolver_generation,
            args.resolver_boot,
            ts.wire,
            ts.seconds,
            ts.nanos,
            monotonic.as_slice(),
            args.exit_code,
            seed.process_id,
        ],
    )
}
pub(super) fn commit_live_stopping(conn: &Connection, seed: &Seed, observed_at: &UtcTimestamp) {
    let ts = StoredTimestamp::from_utc(observed_at)
        .unwrap_or_else(|error| panic!("timestamp: {error:?}"));
    conn.execute(
        "UPDATE lease_sessions SET state = 'CLOSING', row_version = row_version + 1 WHERE session_id = ?1",
        [&seed.session_id],
    )
    .unwrap_or_else(|error| panic!("commit live/stopping session: {error}"));
    snapshot_session(conn, &seed.session_id);
    conn.execute(
        "UPDATE lease_processes SET
            state = 'STOPPING', recovery_disposition = 'VERIFIED_LIVE',
            stop_requested_at_utc = ?2, stop_requested_at_seconds = ?3, stop_requested_at_nanos = ?4,
            row_version = row_version + 1
         WHERE process_id = ?1",
        params![seed.process_id, ts.wire, ts.seconds, ts.nanos],
    )
    .unwrap_or_else(|error| panic!("commit live/stopping process: {error}"));
    snapshot_process(conn, &seed.process_id);
    conn.execute(
        "UPDATE leases SET row_version = row_version + 1 WHERE lease_id = ?1",
        [&seed.lease_id],
    )
    .unwrap_or_else(|error| panic!("commit live/stopping lease: {error}"));
}
pub(super) fn insert_exit_audit(
    conn: &Connection,
    seed: &Seed,
    tag: u8,
    ts: &StoredTimestamp<'_>,
    exit_class: &str,
) {
    let audit_id = format!("audit_2{}{tag:02}", "0".repeat(23));
    let sequence: i64 = conn
        .query_row(
            "SELECT next_audit_sequence FROM leases WHERE lease_id = ?1",
            [&seed.lease_id],
            |row| row.get(0),
        )
        .unwrap_or_else(|error| panic!("read next_audit_sequence: {error}"));
    let generation: i64 = conn
        .query_row(
            "SELECT service_generation FROM leases WHERE lease_id = ?1",
            [&seed.lease_id],
            |row| row.get(0),
        )
        .unwrap_or_else(|error| panic!("read service_generation: {error}"));
    let process_row_version = i64::try_from(row_version(
        conn,
        "lease_processes",
        "process_id",
        &seed.process_id,
    ))
    .unwrap_or_else(|_| panic!("process row_version overflow"));
    let session_row_version = i64::try_from(row_version(
        conn,
        "lease_sessions",
        "session_id",
        &seed.session_id,
    ))
    .unwrap_or_else(|_| panic!("session row_version overflow"));
    let execution_request_id: String = conn
        .query_row(
            "SELECT execution_request_id FROM lease_processes WHERE process_id = ?1",
            [&seed.process_id],
            |row| row.get(0),
        )
        .unwrap_or_else(|error| panic!("read execution_request_id: {error}"));

    conn.execute(
        "INSERT INTO process_event_details (
            audit_event_id, lease_id, process_id, record_format_version,
            session_id, execution_request_id, process_row_version, session_row_version, exit_class
         ) VALUES (?1, ?2, ?3, 2, ?4, ?5, ?6, ?7, ?8)",
        params![
            audit_id,
            seed.lease_id,
            seed.process_id,
            seed.session_id,
            execution_request_id,
            process_row_version,
            session_row_version,
            exit_class,
        ],
    )
    .unwrap_or_else(|error| panic!("insert process_event_details: {error}"));

    conn.execute(
        "INSERT INTO audit_events (
            audit_event_id, lease_id, sequence, service_generation, event_type,
            outcome, lease_status, recovery_state, quarantined,
            event_at_utc, event_at_seconds, event_at_nanos, actor,
            client_request_id, tenant_id, work_order_id, work_order_digest,
            run_id, attempt_id, role, provider, profile_uid, profile_ref,
            repository_id, workspace_id, environment, authenticated_caller,
            host_identity, fencing_generation, effective_policy_digest,
            refusal_code, reason_code
         ) SELECT
            ?1, l.lease_id, ?2, ?3, 'process.exited', 'succeeded', l.status, l.recovery_state, l.quarantined,
            ?4, ?5, ?6, 'service',
            r.client_request_id, l.tenant_id, l.work_order_id,
            l.work_order_digest, l.run_id, l.attempt_id, l.role, l.provider,
            l.profile_uid, l.profile_ref, l.repository_id, l.workspace_id,
            l.environment, l.authenticated_caller, l.host_identity,
            l.fencing_generation, l.effective_policy_digest, l.refusal_code, l.reason_code
         FROM leases l JOIN lease_requests r ON r.request_record_id = l.request_record_id
         WHERE l.lease_id = ?7",
        params![
            audit_id,
            sequence,
            generation,
            ts.wire,
            ts.seconds,
            ts.nanos,
            seed.lease_id,
        ],
    )
    .unwrap_or_else(|error| panic!("insert exit audit event: {error}"));

    conn.execute(
        "UPDATE leases SET next_audit_sequence = next_audit_sequence + 1 WHERE lease_id = ?1",
        [&seed.lease_id],
    )
    .unwrap_or_else(|error| panic!("bump next_audit_sequence: {error}"));
}

pub(super) fn commit_absent_exited(
    conn: &Connection,
    seed: &Seed,
    tag: u8,
    observed_at: &UtcTimestamp,
) {
    let ts = StoredTimestamp::from_utc(observed_at)
        .unwrap_or_else(|error| panic!("timestamp: {error:?}"));
    conn.execute(
        "UPDATE lease_sessions SET
            state = 'CLOSED', closed_disposition = 'RECOVERY',
            closed_at_utc = ?2, closed_at_seconds = ?3, closed_at_nanos = ?4,
            row_version = row_version + 1
         WHERE session_id = ?1",
        params![seed.session_id, ts.wire, ts.seconds, ts.nanos],
    )
    .unwrap_or_else(|error| panic!("commit absent/exited session: {error}"));
    snapshot_session(conn, &seed.session_id);
    conn.execute(
        "UPDATE lease_processes SET
            state = 'EXITED', recovery_disposition = 'VERIFIED_ABSENT', exit_class = 'LOST',
            ended_at_utc = ?2, ended_at_seconds = ?3, ended_at_nanos = ?4,
            row_version = row_version + 1
         WHERE process_id = ?1",
        params![seed.process_id, ts.wire, ts.seconds, ts.nanos],
    )
    .unwrap_or_else(|error| panic!("commit absent/exited process: {error}"));
    snapshot_process(conn, &seed.process_id);
    insert_exit_audit(conn, seed, tag, &ts, "LOST");
    conn.execute(
        "UPDATE leases SET row_version = row_version + 1 WHERE lease_id = ?1",
        [&seed.lease_id],
    )
    .unwrap_or_else(|error| panic!("commit absent/exited lease: {error}"));
}

pub(super) fn commit_terminated_exited(
    conn: &Connection,
    seed: &Seed,
    tag: u8,
    observed_at: &UtcTimestamp,
    exit_code: Option<i64>,
) {
    let ts = StoredTimestamp::from_utc(observed_at)
        .unwrap_or_else(|error| panic!("timestamp: {error:?}"));
    conn.execute(
        "UPDATE lease_sessions SET
            state = 'CLOSED', closed_disposition = 'RECOVERY',
            closed_at_utc = ?2, closed_at_seconds = ?3, closed_at_nanos = ?4,
            row_version = row_version + 1
         WHERE session_id = ?1",
        params![seed.session_id, ts.wire, ts.seconds, ts.nanos],
    )
    .unwrap_or_else(|error| panic!("commit terminated/exited session: {error}"));
    snapshot_session(conn, &seed.session_id);
    conn.execute(
        "UPDATE lease_processes SET
            state = 'EXITED', recovery_disposition = 'VERIFIED_TERMINATED', exit_class = 'TERMINATED',
            exit_code = ?5, ended_at_utc = ?2, ended_at_seconds = ?3, ended_at_nanos = ?4,
            row_version = row_version + 1
         WHERE process_id = ?1",
        params![seed.process_id, ts.wire, ts.seconds, ts.nanos, exit_code],
    )
    .unwrap_or_else(|error| panic!("commit terminated/exited process: {error}"));
    snapshot_process(conn, &seed.process_id);
    insert_exit_audit(conn, seed, tag, &ts, "TERMINATED");
    conn.execute(
        "UPDATE leases SET row_version = row_version + 1 WHERE lease_id = ?1",
        [&seed.lease_id],
    )
    .unwrap_or_else(|error| panic!("commit terminated/exited lease: {error}"));
}

pub(super) fn validate(store: &mut ReadyStore) -> Result<(), StoreError> {
    let transaction = store
        .test_connection_mut()
        .transaction_with_behavior(TransactionBehavior::Deferred)
        .unwrap_or_else(|error| panic!("transaction: {error}"));
    let result = super::load::validate_all_leases(&transaction);
    transaction
        .commit()
        .unwrap_or_else(|error| panic!("commit validation transaction: {error}"));
    result
}

#[test]
fn empty_proof_table_leaves_legal_v4_history_accepted() {
    let fixture = Fixture::new();
    let mut store = fixture.ready();
    let _seed = seed_starting(
        &mut store,
        &fixture,
        "01ARZ3NDEKTSV4RRFFQ69G5EX1",
        "exit-empty",
    );
    assert_eq!(validate(&mut store), Ok(()));
}

#[test]
fn live_stopping_phase_validates() {
    let fixture = Fixture::new();
    let mut store = fixture.ready();
    let seed = seed_starting(
        &mut store,
        &fixture,
        "01ARZ3NDEKTSV4RRFFQ69G5EX2",
        "exit-live",
    );
    quarantine(&mut store, &seed);
    let (resolver_generation, resolver_boot) = insert_resolver_generation(&store, 1);
    let origin = origin_generation(&store);
    let observed_at = stamp("2026-08-22T10:10:00Z");

    let transaction = store
        .test_connection_mut()
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .unwrap_or_else(|error| panic!("transaction: {error}"));
    insert_proof(
        &transaction,
        &seed,
        &ProofArgs {
            proof_id: proof_id(1),
            ticket_digest: ticket_digest(1),
            phase: "LIVE_STOPPING",
            kind: "LIVE",
            origin_generation: origin,
            resolver_generation,
            resolver_boot: &resolver_boot,
            observed_at: observed_at.clone(),
            exit_code: None,
        },
    )
    .unwrap_or_else(|error| panic!("insert proof: {error}"));
    commit_live_stopping(&transaction, &seed, &observed_at);
    transaction
        .commit()
        .unwrap_or_else(|error| panic!("commit recovery transaction: {error}"));

    assert_eq!(validate(&mut store), Ok(()));
}

#[test]
fn absent_exited_phase_validates() {
    let fixture = Fixture::new();
    let mut store = fixture.ready();
    let seed = seed_starting(
        &mut store,
        &fixture,
        "01ARZ3NDEKTSV4RRFFQ69G5EX3",
        "exit-absent",
    );
    quarantine(&mut store, &seed);
    let (resolver_generation, resolver_boot) = insert_resolver_generation(&store, 2);
    let origin = origin_generation(&store);
    let observed_at = stamp("2026-08-22T10:10:00Z");

    let transaction = store
        .test_connection_mut()
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .unwrap_or_else(|error| panic!("transaction: {error}"));
    insert_proof(
        &transaction,
        &seed,
        &ProofArgs {
            proof_id: proof_id(2),
            ticket_digest: ticket_digest(2),
            phase: "ABSENT_EXITED",
            kind: "ABSENT",
            origin_generation: origin,
            resolver_generation,
            resolver_boot: &resolver_boot,
            observed_at: observed_at.clone(),
            exit_code: None,
        },
    )
    .unwrap_or_else(|error| panic!("insert proof: {error}"));
    commit_absent_exited(&transaction, &seed, 2, &observed_at);
    transaction
        .commit()
        .unwrap_or_else(|error| panic!("commit recovery transaction: {error}"));

    assert_eq!(validate(&mut store), Ok(()));
}

#[test]
fn terminated_exited_phase_validates() {
    let fixture = Fixture::new();
    let mut store = fixture.ready();
    let seed = seed_starting(
        &mut store,
        &fixture,
        "01ARZ3NDEKTSV4RRFFQ69G5EX4",
        "exit-terminated",
    );
    stop_and_verify_live(&mut store, &seed);
    let (resolver_generation, resolver_boot) = insert_resolver_generation(&store, 3);
    let origin = origin_generation(&store);
    let observed_at = stamp("2026-08-22T10:10:00Z");

    let transaction = store
        .test_connection_mut()
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .unwrap_or_else(|error| panic!("transaction: {error}"));
    insert_proof(
        &transaction,
        &seed,
        &ProofArgs {
            proof_id: proof_id(3),
            ticket_digest: ticket_digest(3),
            phase: "TERMINATED_EXITED",
            kind: "TERMINATED",
            origin_generation: origin,
            resolver_generation,
            resolver_boot: &resolver_boot,
            observed_at: observed_at.clone(),
            exit_code: Some(137),
        },
    )
    .unwrap_or_else(|error| panic!("insert proof: {error}"));
    commit_terminated_exited(&transaction, &seed, 3, &observed_at, Some(137));
    transaction
        .commit()
        .unwrap_or_else(|error| panic!("commit recovery transaction: {error}"));

    assert_eq!(validate(&mut store), Ok(()));
}

#[test]
fn terminated_exited_phase_validates_with_null_exit_code() {
    let fixture = Fixture::new();
    let mut store = fixture.ready();
    let seed = seed_starting(
        &mut store,
        &fixture,
        "01ARZ3NDEKTSV4RRFFQ69G5EXB",
        "exit-terminated-no-code",
    );
    stop_and_verify_live(&mut store, &seed);
    let (resolver_generation, resolver_boot) = insert_resolver_generation(&store, 11);
    let origin = origin_generation(&store);
    let observed_at = stamp("2026-08-22T10:10:00Z");

    let transaction = store
        .test_connection_mut()
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .unwrap_or_else(|error| panic!("transaction: {error}"));
    insert_proof(
        &transaction,
        &seed,
        &ProofArgs {
            proof_id: proof_id(11),
            ticket_digest: ticket_digest(11),
            phase: "TERMINATED_EXITED",
            kind: "TERMINATED",
            origin_generation: origin,
            resolver_generation,
            resolver_boot: &resolver_boot,
            observed_at: observed_at.clone(),
            exit_code: None,
        },
    )
    .unwrap_or_else(|error| panic!("insert proof: {error}"));
    commit_terminated_exited(&transaction, &seed, 11, &observed_at, None);
    transaction
        .commit()
        .unwrap_or_else(|error| panic!("commit recovery transaction: {error}"));

    assert_eq!(validate(&mut store), Ok(()));
}

#[test]
fn proof_observed_at_exact_cutoff_is_prunable() {
    let fixture = Fixture::new();
    let mut store = fixture.ready();
    let seed = seed_starting(
        &mut store,
        &fixture,
        "01ARZ3NDEKTSV4RRFFQ69G5EX5",
        "exit-proof-cutoff",
    );
    quarantine(&mut store, &seed);
    let (resolver_generation, resolver_boot) = insert_resolver_generation(&store, 4);
    let origin = origin_generation(&store);
    let cutoff_at = stamp("2026-08-22T10:10:00Z");

    let transaction = store
        .test_connection_mut()
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .unwrap_or_else(|error| panic!("transaction: {error}"));
    insert_proof(
        &transaction,
        &seed,
        &ProofArgs {
            proof_id: proof_id(4),
            ticket_digest: ticket_digest(4),
            phase: "ABSENT_EXITED",
            kind: "ABSENT",
            origin_generation: origin,
            resolver_generation,
            resolver_boot: &resolver_boot,
            observed_at: cutoff_at.clone(),
            exit_code: None,
        },
    )
    .unwrap_or_else(|error| panic!("insert proof: {error}"));
    commit_absent_exited(&transaction, &seed, 4, &cutoff_at);
    transaction
        .commit()
        .unwrap_or_else(|error| panic!("commit recovery transaction: {error}"));

    let conn = store.test_connection();
    let proof_count_before: i64 = conn
        .query_row(
            "SELECT count(*) FROM process_recovery_proofs WHERE process_id = ?1",
            [&seed.process_id],
            |row| row.get(0),
        )
        .unwrap_or_else(|error| panic!("query proof count: {error}"));
    assert_eq!(proof_count_before, 1, "proof must exist before retention");

    assert_eq!(validate(&mut store), Ok(()));
}

#[test]
fn proof_observed_at_one_nanosecond_past_cutoff_is_retained() {
    let fixture = Fixture::new();
    let mut store = fixture.ready();
    let seed = seed_starting(
        &mut store,
        &fixture,
        "01ARZ3NDEKTSV4RRFFQ69G5EX6",
        "exit-proof-+1ns",
    );
    quarantine(&mut store, &seed);
    let (resolver_generation, resolver_boot) = insert_resolver_generation(&store, 5);
    let origin = origin_generation(&store);
    let plus_one_ns: UtcTimestamp = "2026-08-22T10:10:00.000000001Z"
        .parse()
        .unwrap_or_else(|error| panic!("parse timestamp: {error}"));

    let transaction = store
        .test_connection_mut()
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .unwrap_or_else(|error| panic!("transaction: {error}"));
    insert_proof(
        &transaction,
        &seed,
        &ProofArgs {
            proof_id: proof_id(5),
            ticket_digest: ticket_digest(5),
            phase: "ABSENT_EXITED",
            kind: "ABSENT",
            origin_generation: origin,
            resolver_generation,
            resolver_boot: &resolver_boot,
            observed_at: plus_one_ns.clone(),
            exit_code: None,
        },
    )
    .unwrap_or_else(|error| panic!("insert proof: {error}"));
    commit_absent_exited(&transaction, &seed, 5, &plus_one_ns);
    transaction
        .commit()
        .unwrap_or_else(|error| panic!("commit recovery transaction: {error}"));

    let conn = store.test_connection();
    let proof_count: i64 = conn
        .query_row(
            "SELECT count(*) FROM process_recovery_proofs WHERE process_id = ?1",
            [&seed.process_id],
            |row| row.get(0),
        )
        .unwrap_or_else(|error| panic!("query proof count: {error}"));
    assert_eq!(proof_count, 1, "proof must exist");

    assert_eq!(validate(&mut store), Ok(()));
}
