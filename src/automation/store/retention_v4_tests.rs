use std::str::FromStr;

use crate::automation::{
    contracts::{IsolationClassification, LeaseId, LeaseReasonCode, Sha256Digest},
    policy::test_support::effective_policy,
};
use crate::model::AutomationConcurrencyMode;

use super::activation_lifecycle_tests::{
    Fixture, begin, caller, clock, control, host, resolution, stamp,
};
use super::process_heartbeat_tests::{prepare_and_get_token, record_starting};
use super::process_journal_types::ProcessStopDisposition;
use super::process_journal_types::exit::VerifiedProcessExit;
use super::v4_process_recovery_proof_tests::{
    ProofArgs, commit_absent_exited, insert_proof, insert_resolver_generation, origin_generation,
    proof_id, quarantine, seed_starting, ticket_digest,
};
use super::{AuthenticatedRequestControl, ServiceStartEvidence};
use rusqlite::TransactionBehavior;
use std::error::Error;

fn scalar_count(
    store: &super::ReadyStore,
    query: &str,
    params: impl rusqlite::Params,
) -> Result<i64, rusqlite::Error> {
    store
        .test_connection()
        .query_row(query, params, |row| row.get::<_, i64>(0))
}

fn scalar_string(
    store: &super::ReadyStore,
    query: &str,
    params: impl rusqlite::Params,
) -> Result<String, rusqlite::Error> {
    store
        .test_connection()
        .query_row(query, params, |row| row.get::<_, String>(0))
}

#[test]
fn eligible_v4_executed_graph_prunes_atomically() -> Result<(), Box<dyn Error>> {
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

    store.activate_requested(
        &request_control,
        &policy,
        resolution('1', IsolationClassification::CredentialIsolated),
        &clock(&store, "2026-08-22T10:00:03Z", 101),
    )?;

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
    let mut stop = store.request_stop_starting(
        &mut starting,
        &ProcessStopDisposition::completed(),
        &stop_clock,
    )?;

    let stop_committed_lease_rv = stop.committed_lease_row_version();
    let stop_session_rv = stop.session_row_version();
    let stop_process_rv = stop.process_row_version();
    let stop_session = stop.session().to_string();
    let stop_process = stop.process().to_string();

    let proof = VerifiedProcessExit::test_new_graceful(
        stamp("2026-08-22T10:00:06Z"),
        store.core.service_generation,
        lease_id.to_string(),
        stop_session.clone(),
        stop_process.clone(),
        stop.execution_request().to_string(),
        stop_committed_lease_rv,
        stop_session_rv,
        stop_process_rv,
        stop.observed_fencing_generation(),
        1234_u64,
        ServiceStartEvidence::test_fixture().canonical().to_string(),
        5678_u64,
        Sha256Digest::from_str(
            "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        )?,
        0_u64,
        999_u64,
        Sha256Digest::from_str(
            "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        )?,
        None,
        1000_u128,
    )?;

    let result_first = store.record_verified_exit(&mut stop, &proof)?;
    assert!(result_first.is_recorded(), "first call should be Recorded");

    let target_request_record_id: String = scalar_string(
        &store,
        "SELECT request_record_id FROM leases WHERE lease_id = ?1",
        [lease_id.as_str()],
    )?;

    let target_audit_count = scalar_count(
        &store,
        "SELECT COUNT(*) FROM audit_events WHERE lease_id = ?1",
        [lease_id.as_str()],
    )?;

    assert_eq!(
        scalar_string(
            &store,
            "SELECT status FROM leases WHERE lease_id = ?1",
            [lease_id.as_str()],
        )?,
        "CLOSED"
    );

    assert_eq!(
        scalar_count(
            &store,
            "SELECT COUNT(*) FROM lease_sessions WHERE lease_id = ?1 AND state = 'CLOSED'",
            [lease_id.as_str()],
        )?,
        1
    );

    assert_eq!(
        scalar_count(
            &store,
            "SELECT COUNT(*) FROM lease_processes WHERE lease_id = ?1 AND state = 'EXITED'",
            [lease_id.as_str()],
        )?,
        1
    );

    assert_eq!(
        scalar_count(
            &store,
            "SELECT COUNT(*) FROM capacity_reservations WHERE lease_id = ?1 AND state = 'RELEASED'",
            [lease_id.as_str()],
        )?,
        4
    );

    let session_rv: i64 = scalar_count(
        &store,
        "SELECT row_version FROM lease_sessions WHERE lease_id = ?1",
        [lease_id.as_str()],
    )?;
    assert!(session_rv > 0);

    let process_rv: i64 = scalar_count(
        &store,
        "SELECT row_version FROM lease_processes WHERE lease_id = ?1",
        [lease_id.as_str()],
    )?;
    assert!(process_rv > 0);

    assert_eq!(
        scalar_count(
            &store,
            "SELECT COUNT(*) FROM process_event_details ped
             JOIN audit_events ae ON ped.audit_event_id = ae.audit_event_id
             WHERE ae.lease_id = ?1 AND ae.event_type = 'process.exited'",
            [lease_id.as_str()],
        )?,
        1
    );

    let unrelated_request = fixture.request("01ARZ3NDEKTSV4RRFFQ69G5EX2");
    let (unrelated_lease_id, _) = begin(&mut store, &unrelated_request, 200);

    let unrelated_request_record_id: String = scalar_string(
        &store,
        "SELECT request_record_id FROM leases WHERE lease_id = ?1",
        [unrelated_lease_id.as_str()],
    )?;

    let prune_result = store.prune_retained(&stamp("2026-09-10T10:00:00Z"))?;

    assert_eq!(
        prune_result.deleted_requests(),
        1,
        "prune should delete 1 request"
    );
    assert_eq!(
        prune_result.deleted_leases(),
        1,
        "prune should delete 1 lease"
    );
    assert_eq!(
        prune_result.deleted_reservations(),
        4,
        "prune should delete 4 reservations"
    );
    assert_eq!(
        prune_result.deleted_processes(),
        1,
        "prune should delete 1 process"
    );
    assert_eq!(
        prune_result.deleted_events(),
        u64::try_from(target_audit_count)?,
        "prune should delete target audit count"
    );

    assert_eq!(
        scalar_count(
            &store,
            "SELECT COUNT(*) FROM lease_requests WHERE request_record_id = ?1",
            [target_request_record_id],
        )?,
        0,
        "target request should be deleted"
    );

    assert_eq!(
        scalar_count(
            &store,
            "SELECT COUNT(*) FROM leases WHERE lease_id = ?1",
            [lease_id.as_str()],
        )?,
        0
    );

    assert_eq!(
        scalar_count(
            &store,
            "SELECT COUNT(*) FROM lease_runtime_clocks WHERE lease_id = ?1",
            [lease_id.as_str()],
        )?,
        0
    );

    assert_eq!(
        scalar_count(
            &store,
            "SELECT COUNT(*) FROM capacity_reservations WHERE lease_id = ?1",
            [lease_id.as_str()],
        )?,
        0
    );

    assert_eq!(
        scalar_count(
            &store,
            "SELECT COUNT(*) FROM audit_events WHERE lease_id = ?1",
            [lease_id.as_str()],
        )?,
        0
    );

    assert_eq!(
        scalar_count(
            &store,
            "SELECT COUNT(*) FROM process_event_details WHERE lease_id = ?1",
            [lease_id.as_str()],
        )?,
        0
    );

    assert_eq!(
        scalar_count(
            &store,
            "SELECT COUNT(*) FROM lease_processes WHERE lease_id = ?1",
            [lease_id.as_str()],
        )?,
        0
    );

    assert_eq!(
        scalar_count(
            &store,
            "SELECT COUNT(*) FROM lease_process_revisions WHERE lease_id = ?1",
            [lease_id.as_str()],
        )?,
        0
    );

    assert_eq!(
        scalar_count(
            &store,
            "SELECT COUNT(*) FROM lease_sessions WHERE lease_id = ?1",
            [lease_id.as_str()],
        )?,
        0
    );

    assert_eq!(
        scalar_count(
            &store,
            "SELECT COUNT(*) FROM lease_session_revisions WHERE lease_id = ?1",
            [lease_id.as_str()],
        )?,
        0
    );

    assert_eq!(
        scalar_string(
            &store,
            "SELECT status FROM leases WHERE lease_id = ?1",
            [unrelated_lease_id.as_str()],
        )?,
        "REQUESTED"
    );

    let unrelated_request_count: i64 = scalar_count(
        &store,
        "SELECT COUNT(*) FROM lease_requests WHERE request_record_id = ?1",
        [unrelated_request_record_id],
    )?;
    assert_eq!(
        unrelated_request_count, 1,
        "unrelated lease request remains"
    );

    let fk_violations: i64 =
        scalar_count(&store, "SELECT count(*) FROM pragma_foreign_key_check", [])?;
    assert_eq!(fk_violations, 0, "no foreign key violations");

    Ok(())
}

/// Builds a fully closed, otherwise-eligible-for-retention v4 lease with a
/// resolved `ABSENT_EXITED` recovery proof whose `observed_at` is exactly
/// `proof_observed_at`. Every other terminal timestamp (process `ended_at`,
/// session `closed_at`, lease `terminal_at`) is pinned to the same instant,
/// since the proof's committed snapshot durably binds the process/session
/// end evidence to the proof's own observation — a resolver cannot record a
/// later exit than the moment it actually observed it.
fn build_closed_lease_with_absent_exited_proof(
    fixture: &Fixture,
    client_request_suffix: &str,
    tag: u8,
    proof_observed_at: &str,
) -> Result<
    (
        super::ReadyStore,
        super::v4_process_recovery_proof_tests::Seed,
    ),
    Box<dyn Error>,
> {
    let mut store = fixture.ready();
    let seed = seed_starting(&mut store, fixture, client_request_suffix, "exit-retention");
    quarantine(&mut store, &seed);
    let (resolver_generation, resolver_boot) = insert_resolver_generation(&store, tag);
    let origin = origin_generation(&store);
    let observed_at: crate::automation::contracts::UtcTimestamp = proof_observed_at.parse()?;

    let transaction = store
        .test_connection_mut()
        .transaction_with_behavior(TransactionBehavior::Immediate)?;
    insert_proof(
        &transaction,
        &seed,
        &ProofArgs {
            proof_id: proof_id(tag),
            ticket_digest: ticket_digest(tag),
            phase: "ABSENT_EXITED",
            kind: "ABSENT",
            origin_generation: origin,
            resolver_generation,
            resolver_boot: &resolver_boot,
            observed_at: observed_at.clone(),
            exit_code: None,
        },
    )?;
    commit_absent_exited(&transaction, &seed, tag, &observed_at);
    transaction.commit()?;

    let lease_id = LeaseId::parse(seed.lease_id.clone()).map_err(|_| "lease id parse")?;
    let row_version: i64 = scalar_count(
        &store,
        &format!(
            "SELECT row_version FROM leases WHERE lease_id = '{}'",
            seed.lease_id
        ),
        [],
    )?;
    let request = fixture.request(client_request_suffix);
    let authenticated_caller = caller();
    let authenticated_host = host();
    let close_control = control(&request, &authenticated_caller, &authenticated_host, 1);
    store.close_lease(
        &lease_id,
        u64::try_from(row_version)?,
        &close_control,
        LeaseReasonCode::Completed,
        &clock(&store, proof_observed_at, 500_000_000_000),
    )?;

    // `close_lease` already releases capacity atomically as part of its own
    // resolved-lease mutation (see `lifecycle.rs`'s `mutate_resolved` calling
    // `capacity::release_if_resolved` in the same transaction), so no
    // separate release step is needed here.
    let released_count: i64 = scalar_count(
        &store,
        &format!(
            "SELECT count(*) FILTER (WHERE state = 'RELEASED') FROM capacity_reservations WHERE lease_id = '{}'",
            seed.lease_id
        ),
        [],
    )?;
    if released_count != 4 {
        return Err("expected all four capacity reservations to be released by close_lease".into());
    }

    Ok((store, seed))
}

#[test]
fn proof_observed_at_exact_cutoff_is_eligible_and_proof_cascades() -> Result<(), Box<dyn Error>> {
    let fixture = Fixture::new();
    let (mut store, seed) =
        build_closed_lease_with_absent_exited_proof(&fixture, "01", 20, "2026-08-22T10:10:00Z")?;

    let proof_count_before: i64 = scalar_count(
        &store,
        "SELECT count(*) FROM process_recovery_proofs WHERE process_id = ?1",
        [seed.process_id.as_str()],
    )?;
    assert_eq!(proof_count_before, 1);

    let prune_result = store.prune_retained(&stamp("2026-08-29T10:10:00Z"))?;
    assert_eq!(
        prune_result.deleted_leases(),
        1,
        "cutoff-equal proof must be eligible"
    );

    let proof_count_after: i64 = scalar_count(
        &store,
        "SELECT count(*) FROM process_recovery_proofs WHERE process_id = ?1",
        [seed.process_id.as_str()],
    )?;
    assert_eq!(
        proof_count_after, 0,
        "proof must cascade with its owning process"
    );

    let fk_violations: i64 =
        scalar_count(&store, "SELECT count(*) FROM pragma_foreign_key_check", [])?;
    assert_eq!(fk_violations, 0);

    Ok(())
}

#[test]
fn proof_observed_at_one_nanosecond_past_cutoff_blocks_prune() -> Result<(), Box<dyn Error>> {
    let fixture = Fixture::new();
    let (mut store, seed) = build_closed_lease_with_absent_exited_proof(
        &fixture,
        "02",
        21,
        "2026-08-22T10:10:00.000000001Z",
    )?;

    let prune_result = store.prune_retained(&stamp("2026-08-29T10:10:00Z"))?;
    assert_eq!(
        prune_result.deleted_leases(),
        0,
        "a proof one nanosecond past the cutoff must block the whole lease"
    );

    let proof_count_after: i64 = scalar_count(
        &store,
        "SELECT count(*) FROM process_recovery_proofs WHERE process_id = ?1",
        [seed.process_id.as_str()],
    )?;
    assert_eq!(proof_count_after, 1, "the blocked proof must remain");

    Ok(())
}

#[test]
fn injected_proof_cascade_failure_rolls_back_the_complete_graph() -> Result<(), Box<dyn Error>> {
    let fixture = Fixture::new();
    let (mut store, seed) =
        build_closed_lease_with_absent_exited_proof(&fixture, "03", 22, "2026-08-22T10:10:00Z")?;

    store.test_connection().execute_batch(
        "CREATE TEMP TRIGGER inject_proof_delete_failure
         BEFORE DELETE ON process_recovery_proofs
         BEGIN SELECT RAISE(ABORT, 'injected proof cascade failure'); END;",
    )?;

    let lease_count_before: i64 = scalar_count(
        &store,
        "SELECT count(*) FROM leases WHERE lease_id = ?1",
        [seed.lease_id.as_str()],
    )?;
    let process_count_before: i64 = scalar_count(
        &store,
        "SELECT count(*) FROM lease_processes WHERE process_id = ?1",
        [seed.process_id.as_str()],
    )?;
    let proof_count_before: i64 = scalar_count(
        &store,
        "SELECT count(*) FROM process_recovery_proofs WHERE process_id = ?1",
        [seed.process_id.as_str()],
    )?;
    let session_count_before: i64 = scalar_count(
        &store,
        "SELECT count(*) FROM lease_sessions WHERE session_id = ?1",
        [seed.session_id.as_str()],
    )?;
    assert_eq!(lease_count_before, 1);
    assert_eq!(process_count_before, 1);
    assert_eq!(proof_count_before, 1);
    assert_eq!(session_count_before, 1);

    let result = store.prune_retained(&stamp("2026-08-29T10:10:00Z"));
    assert!(
        result.is_err(),
        "the injected cascade failure must fail the prune"
    );

    assert_eq!(
        scalar_count(
            &store,
            "SELECT count(*) FROM leases WHERE lease_id = ?1",
            [seed.lease_id.as_str()],
        )?,
        lease_count_before,
        "lease must survive a rolled-back prune"
    );
    assert_eq!(
        scalar_count(
            &store,
            "SELECT count(*) FROM lease_processes WHERE process_id = ?1",
            [seed.process_id.as_str()],
        )?,
        process_count_before,
        "process must survive a rolled-back prune"
    );
    assert_eq!(
        scalar_count(
            &store,
            "SELECT count(*) FROM process_recovery_proofs WHERE process_id = ?1",
            [seed.process_id.as_str()],
        )?,
        proof_count_before,
        "proof must survive a rolled-back prune"
    );
    assert_eq!(
        scalar_count(
            &store,
            "SELECT count(*) FROM lease_sessions WHERE session_id = ?1",
            [seed.session_id.as_str()],
        )?,
        session_count_before,
        "session must survive a rolled-back prune"
    );

    let fk_violations: i64 =
        scalar_count(&store, "SELECT count(*) FROM pragma_foreign_key_check", [])?;
    assert_eq!(fk_violations, 0);

    Ok(())
}
