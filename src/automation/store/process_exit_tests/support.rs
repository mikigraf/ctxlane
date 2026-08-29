use super::super::process_journal_types::exit::VerifiedProcessExit;
use super::super::records::StoredTimestamp;
use crate::automation::contracts::FencingGeneration;

#[derive(Debug, Clone, PartialEq)]
pub(super) struct ExitSnapshot {
    pub(super) lease_row_version: i64,
    pub(super) session_state: String,
    pub(super) session_row_version: i64,
    pub(super) session_closed_disposition: Option<String>,
    pub(super) session_reconnect_permitted: i64,
    pub(super) session_closed_utc: Option<String>,
    pub(super) session_closed_seconds: Option<i64>,
    pub(super) session_closed_nanos: Option<i64>,
    pub(super) session_binding_digest: Option<String>,
    pub(super) session_fence: Option<i64>,
    pub(super) process_state: String,
    pub(super) process_row_version: i64,
    pub(super) process_ended_utc: Option<String>,
    pub(super) process_ended_seconds: Option<i64>,
    pub(super) process_ended_nanos: Option<i64>,
    pub(super) process_exit_class: Option<String>,
    pub(super) process_exit_code: Option<i64>,
    pub(super) process_recovery_disposition: Option<String>,
    pub(super) process_fence: Option<i64>,
    pub(super) process_started_utc: Option<String>,
    pub(super) process_started_seconds: Option<i64>,
    pub(super) process_started_nanos: Option<i64>,
    pub(super) process_heartbeat_utc: Option<String>,
    pub(super) process_heartbeat_seconds: Option<i64>,
    pub(super) process_heartbeat_nanos: Option<i64>,
    pub(super) process_heartbeat_blob: Option<Vec<u8>>,
    pub(super) audit_event_count: i64,
    pub(super) event_detail_count: i64,
    pub(super) capacity_released_count: i64,
    pub(super) capacity_held_count: i64,
}

pub(super) fn snapshot_exit_state(
    store: &super::super::ReadyStore,
    lease_id: &str,
) -> ExitSnapshot {
    let (lease_rv,) = store
        .test_connection()
        .query_row(
            "SELECT row_version FROM leases WHERE lease_id = ?1",
            [lease_id],
            |row| Ok((row.get::<_, i64>(0)?,)),
        )
        .unwrap_or_else(|_| panic!("lease row_version"));

    let (
        session_state,
        session_rv,
        session_closed_disposition,
        session_reconnect_permitted,
        session_closed_utc,
        session_closed_seconds,
        session_closed_nanos,
        session_binding_digest,
        session_fence,
    ) = store
        .test_connection()
        .query_row(
            "SELECT state, row_version, closed_disposition, reconnect_permitted,
                    closed_at_utc, closed_at_seconds, closed_at_nanos,
                    session_binding_digest, observed_fencing_generation
             FROM lease_sessions WHERE lease_id = ?1",
            [lease_id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, Option<String>>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, Option<String>>(4)?,
                    row.get::<_, Option<i64>>(5)?,
                    row.get::<_, Option<i64>>(6)?,
                    row.get::<_, Option<String>>(7)?,
                    row.get::<_, Option<i64>>(8)?,
                ))
            },
        )
        .unwrap_or_else(|_| panic!("session query"));

    let (
        process_state,
        process_rv,
        process_ended_utc,
        process_ended_seconds,
        process_ended_nanos,
        process_exit_class,
        process_exit_code,
        process_recovery_disposition,
        process_fence,
        process_started_utc,
        process_started_seconds,
        process_started_nanos,
        process_heartbeat_utc,
        process_heartbeat_seconds,
        process_heartbeat_nanos,
        process_heartbeat_blob,
    ) = store
        .test_connection()
        .query_row(
            "SELECT state, row_version,
                    ended_at_utc, ended_at_seconds, ended_at_nanos,
                    exit_class, exit_code, recovery_disposition, observed_fencing_generation,
                    started_at_utc, started_at_seconds, started_at_nanos,
                    heartbeat_at_utc, heartbeat_at_seconds, heartbeat_at_nanos,
                    heartbeat_monotonic_nanos
             FROM lease_processes WHERE lease_id = ?1",
            [lease_id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, Option<String>>(2)?,
                    row.get::<_, Option<i64>>(3)?,
                    row.get::<_, Option<i64>>(4)?,
                    row.get::<_, Option<String>>(5)?,
                    row.get::<_, Option<i64>>(6)?,
                    row.get::<_, Option<String>>(7)?,
                    row.get::<_, Option<i64>>(8)?,
                    row.get::<_, Option<String>>(9)?,
                    row.get::<_, Option<i64>>(10)?,
                    row.get::<_, Option<i64>>(11)?,
                    row.get::<_, Option<String>>(12)?,
                    row.get::<_, Option<i64>>(13)?,
                    row.get::<_, Option<i64>>(14)?,
                    row.get::<_, Option<Vec<u8>>>(15)?,
                ))
            },
        )
        .unwrap_or_else(|_| panic!("process query"));

    let audit_event_count: i64 = store
        .test_connection()
        .query_row(
            "SELECT COUNT(*) FROM audit_events WHERE lease_id = ?1 AND event_type = 'process.exited'",
            [lease_id],
            |row| row.get(0),
        )
        .unwrap_or_else(|_| panic!("audit count"));

    let event_detail_count: i64 = store
        .test_connection()
        .query_row(
            "SELECT COUNT(*) FROM process_event_details WHERE lease_id = ?1",
            [lease_id],
            |row| row.get(0),
        )
        .unwrap_or_else(|_| panic!("detail count"));

    let capacity_released_count: i64 = store
        .test_connection()
        .query_row(
            "SELECT COUNT(*) FROM capacity_reservations WHERE lease_id = ?1 AND state = 'RELEASED'",
            [lease_id],
            |row| row.get(0),
        )
        .unwrap_or_else(|_| panic!("capacity released"));

    let capacity_held_count: i64 = store
        .test_connection()
        .query_row(
            "SELECT COUNT(*) FROM capacity_reservations WHERE lease_id = ?1 AND state = 'HELD'",
            [lease_id],
            |row| row.get(0),
        )
        .unwrap_or_else(|_| panic!("capacity held"));

    ExitSnapshot {
        lease_row_version: lease_rv,
        session_state,
        session_row_version: session_rv,
        session_closed_disposition,
        session_reconnect_permitted,
        session_closed_utc,
        session_closed_seconds,
        session_closed_nanos,
        session_binding_digest,
        session_fence,
        process_state,
        process_row_version: process_rv,
        process_ended_utc,
        process_ended_seconds,
        process_ended_nanos,
        process_exit_class,
        process_exit_code,
        process_recovery_disposition,
        process_fence,
        process_started_utc,
        process_started_seconds,
        process_started_nanos,
        process_heartbeat_utc,
        process_heartbeat_seconds,
        process_heartbeat_nanos,
        process_heartbeat_blob,
        audit_event_count,
        event_detail_count,
        capacity_released_count,
        capacity_held_count,
    }
}

pub(super) fn assert_capacity_releases(
    store: &super::super::ReadyStore,
    lease_id: &str,
    expected_total: i64,
    expected_released: i64,
    expected_held: i64,
    proof: &VerifiedProcessExit,
) {
    let wall_ts = proof.wall_timestamp();
    let proof_ts = StoredTimestamp::from_utc(&wall_ts)
        .unwrap_or_else(|_| panic!("proof timestamp conversion"));

    let (
        total,
        profile_count,
        provider_count,
        caller_count,
        host_count,
        released,
        held,
        matching_count,
    ) = store
        .test_connection()
        .query_row(
            "SELECT
                COUNT(*) as total,
                COUNT(CASE WHEN capacity_dimension = 'profile' THEN 1 END) as profile_count,
                COUNT(CASE WHEN capacity_dimension = 'provider' THEN 1 END) as provider_count,
                COUNT(CASE WHEN capacity_dimension = 'caller' THEN 1 END) as caller_count,
                COUNT(CASE WHEN capacity_dimension = 'host' THEN 1 END) as host_count,
                SUM(CASE WHEN state = 'RELEASED' THEN 1 ELSE 0 END) as released,
                SUM(CASE WHEN state = 'HELD' THEN 1 ELSE 0 END) as held,
                COUNT(CASE WHEN released_at_utc = ?2 AND released_at_seconds = ?3 AND released_at_nanos = ?4 THEN 1 END) as matching_count
             FROM capacity_reservations
             WHERE lease_id = ?1",
            rusqlite::params![
                lease_id,
                proof_ts.wire,
                proof_ts.seconds,
                proof_ts.nanos
            ],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, i64>(5)?,
                    row.get::<_, i64>(6)?,
                    row.get::<_, i64>(7)?,
                ))
            },
        )
        .unwrap_or_else(|_| panic!("capacity counts"));

    assert_eq!(total, expected_total, "total capacity reservations");
    assert_eq!(profile_count, 1, "exactly one profile dimension");
    assert_eq!(provider_count, 1, "exactly one provider dimension");
    assert_eq!(caller_count, 1, "exactly one caller dimension");
    assert_eq!(host_count, 1, "exactly one host dimension");
    assert_eq!(released, expected_released, "released capacity");
    assert_eq!(held, expected_held, "held capacity");
    assert_eq!(
        matching_count, 4_i64,
        "all 4 released rows match exact proof timestamp"
    );
}

pub(super) fn assert_session_closed(
    store: &super::super::ReadyStore,
    lease_id: &str,
    expected_row_version: u64,
    expected_disposition: &str,
    proof: &VerifiedProcessExit,
    expected_fence: Option<FencingGeneration>,
    expected_binding: Option<&String>,
) {
    let wall_ts = proof.wall_timestamp();
    let proof_ts = StoredTimestamp::from_utc(&wall_ts)
        .unwrap_or_else(|_| panic!("proof timestamp conversion"));

    let (
        state,
        rv,
        disposition,
        reconnect,
        closed_utc,
        closed_seconds,
        closed_nanos,
        binding,
        fence,
    ) = store
        .test_connection()
        .query_row(
            "SELECT state, row_version, closed_disposition, reconnect_permitted,
                    closed_at_utc, closed_at_seconds, closed_at_nanos,
                    session_binding_digest, observed_fencing_generation
             FROM lease_sessions WHERE lease_id = ?1",
            [lease_id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    u64::try_from(row.get::<_, i64>(1)?)
                        .unwrap_or_else(|_| panic!("session row_version cast")),
                    row.get::<_, Option<String>>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, Option<String>>(4)?,
                    row.get::<_, Option<i64>>(5)?,
                    row.get::<_, Option<i64>>(6)?,
                    row.get::<_, Option<String>>(7)?,
                    row.get::<_, Option<i64>>(8)?,
                ))
            },
        )
        .unwrap_or_else(|_| panic!("session query"));

    assert_eq!(state, "CLOSED", "session state");
    assert_eq!(rv, expected_row_version, "session row_version");
    assert_eq!(
        disposition,
        Some(expected_disposition.to_string()),
        "session closed_disposition"
    );
    assert_eq!(reconnect, 0, "session reconnect_permitted");

    assert_eq!(
        closed_utc,
        Some(proof_ts.wire.to_string()),
        "session closed_at_utc"
    );
    assert_eq!(
        closed_seconds,
        Some(proof_ts.seconds),
        "session closed_at_seconds"
    );
    assert_eq!(
        closed_nanos,
        Some(proof_ts.nanos),
        "session closed_at_nanos"
    );

    assert_eq!(binding.as_ref(), expected_binding, "session binding_digest");

    if let Some(expected_f) = expected_fence {
        assert_eq!(
            fence,
            i64::try_from(expected_f.get()).ok(),
            "session fencing_generation"
        );
    }
}

pub(super) fn assert_process_exited(
    store: &super::super::ReadyStore,
    lease_id: &str,
    expected_row_version: u64,
    expected_exit_class: &str,
    proof: &VerifiedProcessExit,
) {
    let wall_ts = proof.wall_timestamp();
    let proof_ts = StoredTimestamp::from_utc(&wall_ts)
        .unwrap_or_else(|_| panic!("proof timestamp conversion"));

    let (state, rv, exit_class, exit_code, recovery_disp, ended_utc, ended_seconds, ended_nanos) =
        store
            .test_connection()
            .query_row(
                "SELECT state, row_version, exit_class, exit_code, recovery_disposition,
                    ended_at_utc, ended_at_seconds, ended_at_nanos
             FROM lease_processes WHERE lease_id = ?1",
                [lease_id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        u64::try_from(row.get::<_, i64>(1)?)
                            .unwrap_or_else(|_| panic!("process row_version cast")),
                        row.get::<_, Option<String>>(2)?,
                        row.get::<_, Option<i64>>(3)?,
                        row.get::<_, Option<String>>(4)?,
                        row.get::<_, Option<String>>(5)?,
                        row.get::<_, Option<i64>>(6)?,
                        row.get::<_, Option<i64>>(7)?,
                    ))
                },
            )
            .unwrap_or_else(|_| panic!("process query"));

    assert_eq!(state, "EXITED", "process state");
    assert_eq!(rv, expected_row_version, "process row_version");
    assert_eq!(
        exit_class,
        Some(expected_exit_class.to_string()),
        "process exit_class"
    );
    assert_eq!(exit_code, None, "process exit_code should be NULL");
    assert_eq!(
        recovery_disp,
        Some("NONE".to_string()),
        "process recovery_disposition"
    );

    assert_eq!(
        ended_utc,
        Some(proof_ts.wire.to_string()),
        "process ended_at_utc"
    );
    assert_eq!(
        ended_seconds,
        Some(proof_ts.seconds),
        "process ended_at_seconds"
    );
    assert_eq!(ended_nanos, Some(proof_ts.nanos), "process ended_at_nanos");
}

#[allow(clippy::too_many_arguments)]
pub(super) fn assert_audit_and_details(
    store: &super::super::ReadyStore,
    lease_id: &str,
    expected_audit_count: i64,
    expected_detail_count: i64,
    expected_exit_class: &str,
    expected_process_rv: u64,
    expected_session_rv: u64,
    proof: &VerifiedProcessExit,
) {
    let wall_ts = proof.wall_timestamp();
    let proof_ts = StoredTimestamp::from_utc(&wall_ts)
        .unwrap_or_else(|_| panic!("proof timestamp conversion"));
    let process_id = proof.process_id();

    let audit_count: i64 = store
        .test_connection()
        .query_row(
            "SELECT COUNT(*) FROM audit_events WHERE lease_id = ?1 AND event_type = 'process.exited'",
            rusqlite::params![lease_id],
            |row| row.get(0),
        )
        .unwrap_or_else(|_| panic!("audit count query"));

    assert_eq!(
        audit_count, expected_audit_count,
        "process.exited audit events count"
    );

    let detail_count: i64 = store
        .test_connection()
        .query_row(
            "SELECT COUNT(*) FROM process_event_details ped
             JOIN audit_events ae ON ped.audit_event_id = ae.audit_event_id
             WHERE ae.lease_id = ?1 AND ae.event_type = 'process.exited'",
            rusqlite::params![lease_id],
            |row| row.get(0),
        )
        .unwrap_or_else(|_| panic!("detail count query"));

    assert_eq!(
        detail_count, expected_detail_count,
        "process_event_details count for process.exited"
    );

    let (
        actor,
        outcome,
        event_at_utc,
        event_at_seconds,
        event_at_nanos,
        ped_process_id,
        exit_class,
        process_rv,
        session_rv,
    ): (String, String, String, i64, i64, String, String, i64, i64) = store
        .test_connection()
        .query_row(
            "SELECT
                ae.actor,
                ae.outcome,
                ae.event_at_utc,
                ae.event_at_seconds,
                ae.event_at_nanos,
                ped.process_id,
                ped.exit_class,
                ped.process_row_version,
                ped.session_row_version
             FROM audit_events ae
             JOIN process_event_details ped ON ae.audit_event_id = ped.audit_event_id
             WHERE ae.lease_id = ?1 AND ae.event_type = 'process.exited' AND ped.process_id = ?2",
            rusqlite::params![lease_id, process_id],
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
        .unwrap_or_else(|_| panic!("audit detail query"));

    assert_eq!(actor, "service", "audit event actor");
    assert_eq!(outcome, "succeeded", "audit event outcome");
    assert_eq!(
        event_at_utc,
        proof_ts.wire.to_string(),
        "audit event_at_utc"
    );
    assert_eq!(event_at_seconds, proof_ts.seconds, "audit event_at_seconds");
    assert_eq!(event_at_nanos, proof_ts.nanos, "audit event_at_nanos");
    assert_eq!(ped_process_id, process_id, "event detail process_id");
    assert_eq!(exit_class, expected_exit_class, "event detail exit_class");
    assert_eq!(
        u64::try_from(process_rv).unwrap_or_else(|_| panic!("process_rv cast")),
        expected_process_rv,
        "event detail process_row_version"
    );
    assert_eq!(
        u64::try_from(session_rv).unwrap_or_else(|_| panic!("session_rv cast")),
        expected_session_rv,
        "event detail session_row_version"
    );
}

pub(super) fn assert_process_starting_origin(store: &super::super::ReadyStore, lease_id: &str) {
    let (
        started_utc,
        started_seconds,
        started_nanos,
        heartbeat_utc,
        heartbeat_seconds,
        heartbeat_nanos,
        heartbeat_blob,
        heartbeat_service_gen,
    ) = store
        .test_connection()
        .query_row(
            "SELECT
                    started_at_utc, started_at_seconds, started_at_nanos,
                    heartbeat_at_utc, heartbeat_at_seconds, heartbeat_at_nanos,
                    heartbeat_monotonic_nanos, heartbeat_service_generation
             FROM lease_processes WHERE lease_id = ?1",
            [lease_id],
            |row| {
                Ok((
                    row.get::<_, Option<String>>(0)?,
                    row.get::<_, Option<i64>>(1)?,
                    row.get::<_, Option<i64>>(2)?,
                    row.get::<_, Option<String>>(3)?,
                    row.get::<_, Option<i64>>(4)?,
                    row.get::<_, Option<i64>>(5)?,
                    row.get::<_, Option<Vec<u8>>>(6)?,
                    row.get::<_, Option<i64>>(7)?,
                ))
            },
        )
        .unwrap_or_else(|_| panic!("process starting origin query"));

    assert_eq!(
        started_utc, None,
        "started_at_utc should be NULL for STARTING"
    );
    assert_eq!(
        started_seconds, None,
        "started_at_seconds should be NULL for STARTING"
    );
    assert_eq!(
        started_nanos, None,
        "started_at_nanos should be NULL for STARTING"
    );
    assert_eq!(
        heartbeat_utc, None,
        "heartbeat_at_utc should be NULL for STARTING"
    );
    assert_eq!(
        heartbeat_seconds, None,
        "heartbeat_at_seconds should be NULL for STARTING"
    );
    assert_eq!(
        heartbeat_nanos, None,
        "heartbeat_at_nanos should be NULL for STARTING"
    );
    assert_eq!(
        heartbeat_blob, None,
        "heartbeat_monotonic_nanos should be NULL for STARTING"
    );
    assert_eq!(
        heartbeat_service_gen, None,
        "heartbeat_service_generation should be NULL for STARTING"
    );
}

pub(super) fn assert_successor_revisions(
    store: &super::super::ReadyStore,
    session_id: &str,
    process_id: &str,
    expected_session_rv: u64,
    expected_process_rv: u64,
) {
    let session_rev_count: i64 = store
        .test_connection()
        .query_row(
            "SELECT COUNT(*) FROM lease_session_revisions
             WHERE session_id = ?1 AND row_version = ?2",
            [session_id, &expected_session_rv.to_string()],
            |row| row.get(0),
        )
        .unwrap_or_else(|_| panic!("session revision count"));

    assert_eq!(
        session_rev_count, 1,
        "exactly one successor session revision"
    );

    let session_later: i64 = store
        .test_connection()
        .query_row(
            "SELECT COUNT(*) FROM lease_session_revisions
             WHERE session_id = ?1 AND row_version > ?2",
            [session_id, &expected_session_rv.to_string()],
            |row| row.get(0),
        )
        .unwrap_or_else(|_| panic!("session later count"));

    assert_eq!(
        session_later, 0,
        "no session revisions after expected version"
    );

    let process_rev_count: i64 = store
        .test_connection()
        .query_row(
            "SELECT COUNT(*) FROM lease_process_revisions
             WHERE process_id = ?1 AND row_version = ?2",
            [process_id, &expected_process_rv.to_string()],
            |row| row.get(0),
        )
        .unwrap_or_else(|_| panic!("process revision count"));

    assert_eq!(
        process_rev_count, 1,
        "exactly one successor process revision"
    );

    let process_later: i64 = store
        .test_connection()
        .query_row(
            "SELECT COUNT(*) FROM lease_process_revisions
             WHERE process_id = ?1 AND row_version > ?2",
            [process_id, &expected_process_rv.to_string()],
            |row| row.get(0),
        )
        .unwrap_or_else(|_| panic!("process later count"));

    assert_eq!(
        process_later, 0,
        "no process revisions after expected version"
    );
}

pub(super) fn assert_process_running_state(store: &super::super::ReadyStore, lease_id: &str) {
    use crate::automation::contracts::UtcTimestamp;

    let (
        started_utc,
        started_seconds,
        started_nanos,
        heartbeat_utc,
        heartbeat_seconds,
        heartbeat_nanos,
        heartbeat_blob,
        heartbeat_service_gen,
    ) = store
        .test_connection()
        .query_row(
            "SELECT
                    started_at_utc, started_at_seconds, started_at_nanos,
                    heartbeat_at_utc, heartbeat_at_seconds, heartbeat_at_nanos,
                    heartbeat_monotonic_nanos, heartbeat_service_generation
             FROM lease_processes WHERE lease_id = ?1",
            [lease_id],
            |row| {
                Ok((
                    row.get::<_, Option<String>>(0)?,
                    row.get::<_, Option<i64>>(1)?,
                    row.get::<_, Option<i64>>(2)?,
                    row.get::<_, Option<String>>(3)?,
                    row.get::<_, Option<i64>>(4)?,
                    row.get::<_, Option<i64>>(5)?,
                    row.get::<_, Option<Vec<u8>>>(6)?,
                    row.get::<_, Option<i64>>(7)?,
                ))
            },
        )
        .unwrap_or_else(|_| panic!("process running state query"));

    let started_utc_str = started_utc.unwrap_or_else(|| panic!("started_at_utc must be set"));
    let started_seconds_val =
        started_seconds.unwrap_or_else(|| panic!("started_at_seconds must be set"));
    let started_nanos_val = started_nanos.unwrap_or_else(|| panic!("started_at_nanos must be set"));

    let started_ts_obj =
        UtcTimestamp::parse(&started_utc_str).unwrap_or_else(|_| panic!("started timestamp parse"));
    let started_ts = StoredTimestamp::from_utc(&started_ts_obj)
        .unwrap_or_else(|_| panic!("started timestamp conversion"));
    assert_eq!(
        started_ts.wire,
        started_ts_obj.as_str(),
        "started_at_utc wire format match"
    );
    assert_eq!(
        started_ts.seconds, started_seconds_val,
        "started_at_seconds exact"
    );
    assert_eq!(
        started_ts.nanos, started_nanos_val,
        "started_at_nanos exact"
    );

    let heartbeat_utc_str = heartbeat_utc.unwrap_or_else(|| panic!("heartbeat_at_utc must be set"));
    let heartbeat_seconds_val =
        heartbeat_seconds.unwrap_or_else(|| panic!("heartbeat_at_seconds must be set"));
    let heartbeat_nanos_val =
        heartbeat_nanos.unwrap_or_else(|| panic!("heartbeat_at_nanos must be set"));
    let heartbeat_blob_val = heartbeat_blob.unwrap_or_else(|| panic!("heartbeat blob must be set"));

    let heartbeat_ts_obj = UtcTimestamp::parse(&heartbeat_utc_str)
        .unwrap_or_else(|_| panic!("heartbeat timestamp parse"));
    let heartbeat_ts = StoredTimestamp::from_utc(&heartbeat_ts_obj)
        .unwrap_or_else(|_| panic!("heartbeat timestamp conversion"));
    assert_eq!(
        heartbeat_ts.wire,
        heartbeat_ts_obj.as_str(),
        "heartbeat_at_utc wire format match"
    );
    assert_eq!(
        heartbeat_ts.seconds, heartbeat_seconds_val,
        "heartbeat_at_seconds exact"
    );
    assert_eq!(
        heartbeat_ts.nanos, heartbeat_nanos_val,
        "heartbeat_at_nanos exact"
    );

    assert_eq!(
        heartbeat_blob_val.len(),
        16,
        "heartbeat blob must be exactly 16 bytes"
    );

    let heartbeat_service_gen_val =
        heartbeat_service_gen.unwrap_or_else(|| panic!("heartbeat_service_generation must be set"));
    assert_eq!(
        i64::try_from(store.core.service_generation.get())
            .unwrap_or_else(|_| panic!("service_generation cast")),
        heartbeat_service_gen_val,
        "heartbeat_service_generation equals store service_generation"
    );
}
