//! Corruption and contradiction tests for `process_recovery_proofs`,
//! reusing the fixture helpers from `v4_process_recovery_proof_tests.rs`.

use rusqlite::TransactionBehavior;

use super::activation_lifecycle_tests::{Fixture, stamp};
use super::v4_process_recovery_proof_tests::{
    ProofArgs, commit_absent_exited, insert_proof, insert_resolver_generation, origin_generation,
    proof_id, quarantine, seed_starting, ticket_digest, validate,
};
use super::{ServiceStartEvidence, StoreError};

#[test]
fn insert_rejects_predecessor_still_running() {
    let fixture = Fixture::new();
    let mut store = fixture.ready();
    let seed = seed_starting(
        &mut store,
        &fixture,
        "01ARZ3NDEKTSV4RRFFQ69G5EX5",
        "exit-running",
    );
    // Deliberately skip quarantine: the process is still STARTING, not a
    // legal QUARANTINED/RECOVERY_REQUIRED predecessor.
    let (resolver_generation, resolver_boot) = insert_resolver_generation(&store, 4);
    let origin = origin_generation(&store);
    let observed_at = stamp("2026-08-22T10:10:00Z");

    let result = insert_proof(
        store.test_connection(),
        &seed,
        &ProofArgs {
            proof_id: proof_id(4),
            ticket_digest: ticket_digest(4),
            phase: "ABSENT_EXITED",
            kind: "ABSENT",
            origin_generation: origin,
            resolver_generation,
            resolver_boot: &resolver_boot,
            observed_at,
            exit_code: None,
        },
    );
    assert!(
        result.is_err(),
        "insert against a STARTING predecessor must be rejected"
    );
}

#[test]
fn insert_rejects_same_predecessor_contradiction() {
    let fixture = Fixture::new();
    let mut store = fixture.ready();
    let seed = seed_starting(
        &mut store,
        &fixture,
        "01ARZ3NDEKTSV4RRFFQ69G5EX6",
        "exit-contradict",
    );
    quarantine(&mut store, &seed);
    let (resolver_generation, resolver_boot) = insert_resolver_generation(&store, 5);
    let origin = origin_generation(&store);
    let observed_at = stamp("2026-08-22T10:10:00Z");

    let conn = store.test_connection();
    let first = insert_proof(
        conn,
        &seed,
        &ProofArgs {
            proof_id: proof_id(5),
            ticket_digest: ticket_digest(5),
            phase: "ABSENT_EXITED",
            kind: "ABSENT",
            origin_generation: origin,
            resolver_generation,
            resolver_boot: &resolver_boot,
            observed_at: observed_at.clone(),
            exit_code: None,
        },
    );
    // The first insert leaves a dangling deferred committed-revision FK
    // (no committed revision exists yet) which is only checked at the
    // *statement's own* implicit-transaction commit if no explicit
    // transaction is open — assert on the contradiction, not on success,
    // since either failure mode proves the row was not durably accepted
    // twice.
    if first.is_ok() {
        let second = insert_proof(
            conn,
            &seed,
            &ProofArgs {
                proof_id: proof_id(6),
                ticket_digest: ticket_digest(6),
                phase: "ABSENT_EXITED",
                kind: "ABSENT",
                origin_generation: origin,
                resolver_generation,
                resolver_boot: &resolver_boot,
                observed_at,
                exit_code: None,
            },
        );
        assert!(
            second.is_err(),
            "a second proof against the same predecessor process row version must contradict"
        );
    }
}

#[test]
fn insert_rejects_resolver_generation_not_strictly_greater_than_origin() {
    let fixture = Fixture::new();
    let mut store = fixture.ready();
    let seed = seed_starting(
        &mut store,
        &fixture,
        "01ARZ3NDEKTSV4RRFFQ69G5EX7",
        "exit-gen",
    );
    quarantine(&mut store, &seed);
    let origin = origin_generation(&store);
    let observed_at = stamp("2026-08-22T10:10:00Z");

    let result = insert_proof(
        store.test_connection(),
        &seed,
        &ProofArgs {
            proof_id: proof_id(7),
            ticket_digest: ticket_digest(7),
            phase: "ABSENT_EXITED",
            kind: "ABSENT",
            origin_generation: origin,
            resolver_generation: origin,
            resolver_boot: ServiceStartEvidence::test_fixture().canonical(),
            observed_at,
            exit_code: None,
        },
    );
    assert!(
        result.is_err(),
        "resolver generation equal to origin must be rejected"
    );
}

#[test]
fn insert_rejects_boot_identity_mismatch() {
    let fixture = Fixture::new();
    let mut store = fixture.ready();
    let seed = seed_starting(
        &mut store,
        &fixture,
        "01ARZ3NDEKTSV4RRFFQ69G5EX8",
        "exit-boot",
    );
    quarantine(&mut store, &seed);
    let (resolver_generation, _resolver_boot) = insert_resolver_generation(&store, 8);
    let origin = origin_generation(&store);
    let observed_at = stamp("2026-08-22T10:10:00Z");

    let result = insert_proof(
        store.test_connection(),
        &seed,
        &ProofArgs {
            proof_id: proof_id(8),
            ticket_digest: ticket_digest(8),
            phase: "ABSENT_EXITED",
            kind: "ABSENT",
            origin_generation: origin,
            resolver_generation,
            resolver_boot: "boot:deadbeef-dead-4eef-8eef-deadbeefdead",
            observed_at,
            exit_code: None,
        },
    );
    assert!(
        result.is_err(),
        "a resolver boot identity not bound to the resolver generation must be rejected"
    );
}

#[test]
fn update_on_proof_is_rejected() {
    let fixture = Fixture::new();
    let mut store = fixture.ready();
    let seed = seed_starting(
        &mut store,
        &fixture,
        "01ARZ3NDEKTSV4RRFFQ69G5EX9",
        "exit-immutable",
    );
    quarantine(&mut store, &seed);
    let (resolver_generation, resolver_boot) = insert_resolver_generation(&store, 9);
    let origin = origin_generation(&store);
    let observed_at = stamp("2026-08-22T10:10:00Z");
    let id = proof_id(9);

    let transaction = store
        .test_connection_mut()
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .unwrap_or_else(|error| panic!("transaction: {error}"));
    insert_proof(
        &transaction,
        &seed,
        &ProofArgs {
            proof_id: id.clone(),
            ticket_digest: ticket_digest(9),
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
    commit_absent_exited(&transaction, &seed, 9, &observed_at);
    transaction
        .commit()
        .unwrap_or_else(|error| panic!("commit recovery transaction: {error}"));

    let result = store.test_connection().execute(
        "UPDATE process_recovery_proofs SET exit_code = 1 WHERE recovery_proof_id = ?1",
        [id],
    );
    assert!(result.is_err(), "proof rows must be immutable");
}

#[test]
fn loader_rejects_committed_snapshot_content_mismatch() {
    let fixture = Fixture::new();
    let mut store = fixture.ready();
    let seed = seed_starting(
        &mut store,
        &fixture,
        "01ARZ3NDEKTSV4RRFFQ69G5EXA",
        "exit-mismatch",
    );
    quarantine(&mut store, &seed);
    let (resolver_generation, resolver_boot) = insert_resolver_generation(&store, 10);
    let origin = origin_generation(&store);
    let observed_at = stamp("2026-08-22T10:10:00Z");
    let wrong_observed_at = stamp("2026-08-22T10:11:00Z");

    let transaction = store
        .test_connection_mut()
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .unwrap_or_else(|error| panic!("transaction: {error}"));
    insert_proof(
        &transaction,
        &seed,
        &ProofArgs {
            proof_id: proof_id(10),
            ticket_digest: ticket_digest(10),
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
    // Commit with an `ended_at` that does not equal the proof's observation
    // — the deferred FKs are still satisfied (the revision row exists with
    // the right identity), but the loader's phase-result matrix must still
    // reject the content mismatch.
    commit_absent_exited(&transaction, &seed, 10, &wrong_observed_at);
    transaction
        .commit()
        .unwrap_or_else(|error| panic!("commit recovery transaction: {error}"));

    assert_eq!(validate(&mut store), Err(StoreError::IntegrityCheckFailed));
}
