use super::*;

#[test]
fn statement_rollback_leaves_graph_unchanged_and_token_usable_for_retry() {
    let fixture = Fixture::new();
    let mut store = fixture.ready();
    let request = fixture.request("01ARZ3NDEKTSV4RRFFQ69G5HB8");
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
        "hb-008",
    );

    let mut starting = record_starting(&mut store, &mut prepared);
    let mut running = record_running(&mut store, &mut starting, &request);

    let before_projection = read_process_projection(&store, lease_id.as_str());
    let before_lease_rv: i64 = store
        .test_connection()
        .query_row(
            "SELECT row_version FROM leases WHERE lease_id = ?1",
            [lease_id.as_str()],
            |row| row.get(0),
        )
        .unwrap_or_else(|_| panic!("lease rv before"));

    store
        .test_connection_mut()
        .execute_batch(
            "CREATE TEMP TRIGGER abort_process_revision BEFORE INSERT ON lease_process_revisions
             BEGIN SELECT RAISE(ABORT, 'injected heartbeat revision failure'); END",
        )
        .unwrap_or_else(|_| panic!("create trigger"));

    let heartbeat_clock = clock(&store, "2026-08-22T10:00:06Z", 105);
    let heartbeat_evidence = HarnessHeartbeatEvidence::new(
        Sha256Digest::from_str(
            "sha256:1111111111111111111111111111111111111111111111111111111111111111",
        )
        .unwrap_or_else(|_| panic!("session binding digest")),
        running.observed_fencing_generation(),
    );

    let result = store.record_heartbeat(&mut running, &heartbeat_evidence, &heartbeat_clock);
    assert!(matches!(result, Err(StoreError::DatabaseUnavailable)));
    assert!(running.is_available());

    let after_abort_projection = read_process_projection(&store, lease_id.as_str());
    assert_eq!(
        before_projection, after_abort_projection,
        "projection changed after rollback"
    );

    let after_abort_lease_rv: i64 = store
        .test_connection()
        .query_row(
            "SELECT row_version FROM leases WHERE lease_id = ?1",
            [lease_id.as_str()],
            |row| row.get(0),
        )
        .unwrap_or_else(|_| panic!("lease rv after abort"));
    assert_eq!(before_lease_rv, after_abort_lease_rv);

    store
        .test_connection_mut()
        .execute("DROP TRIGGER abort_process_revision", [])
        .unwrap_or_else(|_| panic!("drop trigger"));

    let result_retry = store
        .record_heartbeat(&mut running, &heartbeat_evidence, &heartbeat_clock)
        .unwrap_or_else(|error| panic!("record_heartbeat retry: {error:?}"));

    assert!(result_retry.is_advanced());

    let after_retry_projection = read_process_projection(&store, lease_id.as_str());
    assert_ne!(
        before_projection, after_retry_projection,
        "projection should change after success"
    );
    assert_eq!(after_retry_projection.0, before_projection.0 + 1);
}
