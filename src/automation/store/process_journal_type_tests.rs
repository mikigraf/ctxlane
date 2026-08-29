use super::process_journal_types::*;
use super::{ServiceStartEvidence, StoreError};
use crate::automation::contracts::FencingGeneration;
use crate::automation::lease::ServiceClockGeneration;

#[test]
fn execution_request_id_validation() {
    assert!(ExecutionRequestId::parse("!").is_ok());
    assert!(ExecutionRequestId::parse("!".repeat(128)).is_ok());
    assert!(ExecutionRequestId::parse("!".repeat(129)).is_err());
    assert!(ExecutionRequestId::parse("").is_err());
    assert!(ExecutionRequestId::parse("\x20").is_err());
    assert!(ExecutionRequestId::parse("\u{007f}").is_err());
}

#[test]
fn protocol_version_validation() {
    assert!(ProtocolVersion::parse("v").is_ok());
    assert!(ProtocolVersion::parse("v".repeat(64)).is_ok());
    assert!(ProtocolVersion::parse("v".repeat(65)).is_err());
    assert!(ProtocolVersion::parse("").is_err());
    assert!(ProtocolVersion::parse("\x1f").is_err());
    assert!(ProtocolVersion::parse("\u{007f}").is_err());
    assert!(ProtocolVersion::parse(" ").is_ok());
}

#[test]
fn prepared_execution_preserves_all_fields() {
    let exec = PreparedExecution::new(
        "lease_0abcdefghijklmnopqrst".to_string(),
        "session_0abcdefghijklmnopqrst".to_string(),
        "process_0abcdefghijklmnopqrst".to_string(),
        "req123".to_string(),
        42,
    );

    assert_eq!(exec.lease_id(), "lease_0abcdefghijklmnopqrst");
    assert_eq!(exec.session_id(), "session_0abcdefghijklmnopqrst");
    assert_eq!(exec.process_id(), "process_0abcdefghijklmnopqrst");
    assert_eq!(exec.execution_request_id(), "req123");
    assert_eq!(exec.committed_lease_row_version(), 42);
}

#[test]
fn execution_preparation_outcome_variants() {
    let exec = PreparedExecution::new(
        "lease".to_string(),
        "session".to_string(),
        "process".to_string(),
        "req123".to_string(),
        1,
    );
    let prepared = ExecutionPreparationOutcome::Prepared(exec);
    assert!(prepared.is_prepared());
    assert!(!prepared.is_already_journaled());
    assert!(prepared.into_prepared().is_some());

    let journaled = ExecutionPreparationOutcome::AlreadyJournaled;
    assert!(!journaled.is_prepared());
    assert!(journaled.is_already_journaled());
    assert!(journaled.into_prepared().is_none());
}

#[test]
fn validate_nonzero_cas_version_behavior() {
    assert_eq!(
        validate_nonzero_cas_version(0),
        Err(StoreError::ConcurrentMutation)
    );
    assert_eq!(validate_nonzero_cas_version(1), Ok(()));
    assert_eq!(validate_nonzero_cas_version(u64::MAX), Ok(()));
}

#[test]
fn process_birth_evidence_rejects_invalid_values() {
    let boot = ServiceStartEvidence::test_fixture();
    let digest = crate::automation::contracts::Sha256Digest::hash(b"test");
    let overflow = (i64::MAX as u64) + 1;
    assert!(ProcessBirthEvidence::new(0, &boot, 1, digest, 0, 0, digest).is_err());
    assert!(ProcessBirthEvidence::new(1, &boot, 0, digest, 0, 0, digest).is_err());
    assert!(ProcessBirthEvidence::new(overflow, &boot, 1, digest, 0, 0, digest).is_err());
    assert!(ProcessBirthEvidence::new(1, &boot, overflow, digest, 0, 0, digest).is_err());
    assert!(ProcessBirthEvidence::new(1, &boot, 1, digest, overflow, 0, digest).is_err());
    assert!(ProcessBirthEvidence::new(1, &boot, 1, digest, 0, overflow, digest).is_err());
}

#[test]
fn process_birth_evidence_accessors() {
    let boot = ServiceStartEvidence::test_fixture();
    let exec_d = crate::automation::contracts::Sha256Digest::hash(b"executable");
    let cgroup_d = crate::automation::contracts::Sha256Digest::hash(b"cgroup");
    let max = i64::MAX as u64;
    let ev = ProcessBirthEvidence::new(max, &boot, max, exec_d, max, max, cgroup_d)
        .unwrap_or_else(|_| panic!("evidence creation failed"));
    assert_eq!(ev.pid(), max);
    assert_eq!(ev.start_ticks(), max);
    assert_eq!(ev.executable_device(), max);
    assert_eq!(ev.executable_inode(), max);
    assert_eq!(ev.boot_identity(), boot.canonical());
    assert_eq!(ev.executable_digest(), exec_d);
    assert_eq!(ev.cgroup_digest(), cgroup_d);
}

#[test]
fn starting_execution_preserves_all_fields() {
    let generation = ServiceClockGeneration::from_value(42);
    let exec = StartingExecution::new(
        "lease_abc".to_string(),
        "session_def".to_string(),
        "process_ghi".to_string(),
        "request_jkl".to_string(),
        100,
        200,
        generation,
    );

    assert_eq!(exec.lease(), "lease_abc");
    assert_eq!(exec.session(), "session_def");
    assert_eq!(exec.process(), "process_ghi");
    assert_eq!(exec.execution_request(), "request_jkl");
    assert_eq!(exec.committed_lease_row_version(), 100);
    assert_eq!(exec.process_row_version(), 200);
    assert_eq!(exec.service_generation(), generation);
}

#[test]
fn prepared_execution_state_machine() {
    let mut exec = PreparedExecution::new(
        "lease".to_string(),
        "session".to_string(),
        "process".to_string(),
        "req123".to_string(),
        42,
    );
    assert!(exec.is_available());
    exec.mark_commit_attempted();
    assert!(!exec.is_available());
}

#[test]
fn starting_execution_state_machine() {
    let service_gen = ServiceClockGeneration::from_value(42);
    let mut exec = StartingExecution::new(
        "lease".to_string(),
        "session".to_string(),
        "process".to_string(),
        "request".to_string(),
        100,
        200,
        service_gen,
    );
    assert!(exec.is_available());
    exec.mark_commit_attempted();
    assert!(!exec.is_available());
}

#[test]
fn starting_execution_update_cas_rejects_zero() {
    let generation = ServiceClockGeneration::from_value(42);
    let mut exec = StartingExecution::new(
        "lease_abc".to_string(),
        "session_def".to_string(),
        "process_ghi".to_string(),
        "request_jkl".to_string(),
        100,
        200,
        generation,
    );

    let result = exec.update_committed_lease_row_version(0);
    assert!(matches!(result, Err(StoreError::ConcurrentMutation)));
    assert_eq!(exec.committed_lease_row_version(), 100);
}

#[test]
fn starting_execution_update_cas_success() {
    let generation = ServiceClockGeneration::from_value(42);
    let mut exec = StartingExecution::new(
        "lease_abc".to_string(),
        "session_def".to_string(),
        "process_ghi".to_string(),
        "request_jkl".to_string(),
        100,
        200,
        generation,
    );

    let result = exec.update_committed_lease_row_version(200);
    assert!(result.is_ok());
    assert_eq!(exec.committed_lease_row_version(), 200);
}

#[test]
fn harness_handshake_evidence_preserves_digest() {
    let digest = crate::automation::contracts::Sha256Digest::hash(b"session_binding");
    let evidence = HarnessHandshakeEvidence::new(digest);

    assert_eq!(evidence.session_binding_digest(), digest);
}

#[test]
fn running_execution_preserves_all_fields() {
    let fencing_gen = FencingGeneration::from_value(1)
        .unwrap_or_else(|_| panic!("fencing generation creation failed"));
    let service_gen = ServiceClockGeneration::from_value(42);
    let exec = RunningExecution::new(
        "lease_abc".to_string(),
        "session_def".to_string(),
        "process_ghi".to_string(),
        "request_jkl".to_string(),
        100,
        200,
        300,
        fencing_gen,
        service_gen,
    )
    .unwrap_or_else(|_| panic!("running execution creation failed"));

    assert_eq!(exec.lease(), "lease_abc");
    assert_eq!(exec.session(), "session_def");
    assert_eq!(exec.process(), "process_ghi");
    assert_eq!(exec.execution_request(), "request_jkl");
    assert_eq!(exec.committed_lease_row_version(), 100);
    assert_eq!(exec.session_row_version(), 200);
    assert_eq!(exec.process_row_version(), 300);
    assert_eq!(exec.observed_fencing_generation(), fencing_gen);
    assert_eq!(exec.service_generation(), service_gen);
}

#[test]
fn running_execution_rejects_zero_row_versions() {
    let fencing_gen = FencingGeneration::from_value(1)
        .unwrap_or_else(|_| panic!("fencing generation creation failed"));
    let service_gen = ServiceClockGeneration::from_value(42);

    assert!(
        RunningExecution::new(
            "l".to_string(),
            "s".to_string(),
            "p".to_string(),
            "r".to_string(),
            0,
            200,
            300,
            fencing_gen,
            service_gen,
        )
        .is_err()
    );

    assert!(
        RunningExecution::new(
            "l".to_string(),
            "s".to_string(),
            "p".to_string(),
            "r".to_string(),
            100,
            0,
            300,
            fencing_gen,
            service_gen,
        )
        .is_err()
    );

    assert!(
        RunningExecution::new(
            "l".to_string(),
            "s".to_string(),
            "p".to_string(),
            "r".to_string(),
            100,
            200,
            0,
            fencing_gen,
            service_gen,
        )
        .is_err()
    );
}

#[test]
fn harness_heartbeat_evidence_preserves_fields() {
    let session_digest = crate::automation::contracts::Sha256Digest::hash(b"session_auth");
    let fencing_gen = FencingGeneration::from_value(5)
        .unwrap_or_else(|_| panic!("fencing generation creation failed"));
    let evidence = HarnessHeartbeatEvidence::new(session_digest, fencing_gen);

    assert_eq!(evidence.session_binding_digest(), session_digest);
    assert_eq!(evidence.observed_fencing_generation(), fencing_gen);
}

#[test]
fn running_execution_is_available_initially() {
    let fencing_gen = FencingGeneration::from_value(1)
        .unwrap_or_else(|_| panic!("fencing generation creation failed"));
    let service_gen = ServiceClockGeneration::from_value(42);
    let exec = RunningExecution::new(
        "lease".to_string(),
        "session".to_string(),
        "process".to_string(),
        "request".to_string(),
        100,
        200,
        300,
        fencing_gen,
        service_gen,
    )
    .unwrap_or_else(|_| panic!("running execution creation failed"));

    assert!(exec.is_available());
}

#[test]
fn running_execution_mark_commit_uncertain_sets_unavailable() {
    let fencing_gen = FencingGeneration::from_value(1)
        .unwrap_or_else(|_| panic!("fencing generation creation failed"));
    let service_gen = ServiceClockGeneration::from_value(42);
    let mut exec = RunningExecution::new(
        "lease".to_string(),
        "session".to_string(),
        "process".to_string(),
        "request".to_string(),
        100,
        200,
        300,
        fencing_gen,
        service_gen,
    )
    .unwrap_or_else(|_| panic!("running execution creation failed"));

    assert!(exec.is_available());
    exec.mark_commit_uncertain();
    assert!(!exec.is_available());
}

#[test]
fn running_execution_advance_process_row_version_exact_increment() {
    let fencing_gen = FencingGeneration::from_value(1)
        .unwrap_or_else(|_| panic!("fencing generation creation failed"));
    let service_gen = ServiceClockGeneration::from_value(42);
    let mut exec = RunningExecution::new(
        "lease".to_string(),
        "session".to_string(),
        "process".to_string(),
        "request".to_string(),
        100,
        200,
        300,
        fencing_gen,
        service_gen,
    )
    .unwrap_or_else(|_| panic!("running execution creation failed"));

    assert_eq!(exec.process_row_version(), 300);
    let result = exec.advance_process_row_version(301);
    assert!(result.is_ok());
    assert_eq!(exec.process_row_version(), 301);
}

#[test]
fn running_execution_advance_rejects_stale_version() {
    let fencing_gen = FencingGeneration::from_value(1)
        .unwrap_or_else(|_| panic!("fencing generation creation failed"));
    let service_gen = ServiceClockGeneration::from_value(42);
    let mut exec = RunningExecution::new(
        "lease".to_string(),
        "session".to_string(),
        "process".to_string(),
        "request".to_string(),
        100,
        200,
        300,
        fencing_gen,
        service_gen,
    )
    .unwrap_or_else(|_| panic!("running execution creation failed"));

    let result = exec.advance_process_row_version(300);
    assert!(matches!(result, Err(StoreError::ConcurrentMutation)));
    assert_eq!(exec.process_row_version(), 300);
}

#[test]
fn running_execution_advance_rejects_skip_ahead() {
    let fencing_gen = FencingGeneration::from_value(1)
        .unwrap_or_else(|_| panic!("fencing generation creation failed"));
    let service_gen = ServiceClockGeneration::from_value(42);
    let mut exec = RunningExecution::new(
        "lease".to_string(),
        "session".to_string(),
        "process".to_string(),
        "request".to_string(),
        100,
        200,
        300,
        fencing_gen,
        service_gen,
    )
    .unwrap_or_else(|_| panic!("running execution creation failed"));

    let result = exec.advance_process_row_version(302);
    assert!(matches!(result, Err(StoreError::ConcurrentMutation)));
    assert_eq!(exec.process_row_version(), 300);
}

#[test]
fn running_execution_advance_rejects_zero() {
    let fencing_gen = FencingGeneration::from_value(1)
        .unwrap_or_else(|_| panic!("fencing generation creation failed"));
    let service_gen = ServiceClockGeneration::from_value(42);
    let mut exec = RunningExecution::new(
        "lease".to_string(),
        "session".to_string(),
        "process".to_string(),
        "request".to_string(),
        100,
        200,
        300,
        fencing_gen,
        service_gen,
    )
    .unwrap_or_else(|_| panic!("running execution creation failed"));

    let result = exec.advance_process_row_version(0);
    assert!(matches!(result, Err(StoreError::ConcurrentMutation)));
    assert_eq!(exec.process_row_version(), 300);
}

#[test]
fn running_execution_advance_rejects_overflow() {
    let fencing_gen = FencingGeneration::from_value(1)
        .unwrap_or_else(|_| panic!("fencing generation creation failed"));
    let service_gen = ServiceClockGeneration::from_value(42);
    let mut exec = RunningExecution::new(
        "lease".to_string(),
        "session".to_string(),
        "process".to_string(),
        "request".to_string(),
        100,
        200,
        u64::MAX,
        fencing_gen,
        service_gen,
    )
    .unwrap_or_else(|_| panic!("running execution creation failed"));

    let result = exec.advance_process_row_version(u64::MAX);
    assert!(matches!(result, Err(StoreError::ConcurrentMutation)));
    assert_eq!(exec.process_row_version(), u64::MAX);
}

#[test]
fn running_execution_advance_rejects_when_uncertain() {
    let fencing_gen = FencingGeneration::from_value(1)
        .unwrap_or_else(|_| panic!("fencing generation creation failed"));
    let service_gen = ServiceClockGeneration::from_value(42);
    let mut exec = RunningExecution::new(
        "lease".to_string(),
        "session".to_string(),
        "process".to_string(),
        "request".to_string(),
        100,
        200,
        300,
        fencing_gen,
        service_gen,
    )
    .unwrap_or_else(|_| panic!("running execution creation failed"));

    exec.mark_commit_uncertain();
    let result = exec.advance_process_row_version(301);
    assert!(matches!(result, Err(StoreError::ConcurrentMutation)));
    assert_eq!(exec.process_row_version(), 300);
}

#[test]
fn heartbeat_outcome_advanced_variant() {
    let outcome = HeartbeatOutcome::Advanced {
        process_row_version: 42,
    };
    assert!(outcome.is_advanced());
    assert!(!outcome.is_already_recorded());
    assert_eq!(outcome.process_row_version(), 42);
}

#[test]
fn heartbeat_outcome_already_recorded_variant() {
    let outcome = HeartbeatOutcome::AlreadyRecorded {
        process_row_version: 99,
    };
    assert!(!outcome.is_advanced());
    assert!(outcome.is_already_recorded());
    assert_eq!(outcome.process_row_version(), 99);
}

#[test]
fn heartbeat_outcome_process_row_version_consistency() {
    let adv = HeartbeatOutcome::Advanced {
        process_row_version: 100,
    };
    let rec = HeartbeatOutcome::AlreadyRecorded {
        process_row_version: 100,
    };
    assert_eq!(adv.process_row_version(), 100);
    assert_eq!(rec.process_row_version(), 100);
}

#[test]
fn process_stop_disposition_completed_is_close() {
    use crate::automation::contracts::LeaseReasonCode;
    let disp = ProcessStopDisposition::completed();
    assert!(disp.is_close());
    assert_eq!(disp.reason_code(), LeaseReasonCode::Completed);
}

#[test]
fn process_stop_disposition_worker_failed_is_close() {
    use crate::automation::contracts::LeaseReasonCode;
    let disp = ProcessStopDisposition::worker_failed();
    assert!(disp.is_close());
    assert_eq!(disp.reason_code(), LeaseReasonCode::WorkerFailed);
}

#[test]
fn process_stop_disposition_policy_revoked_is_revoke() {
    use crate::automation::contracts::LeaseReasonCode;
    let disp = ProcessStopDisposition::policy_revoked();
    assert!(!disp.is_close());
    assert_eq!(disp.reason_code(), LeaseReasonCode::PolicyRevoked);
}

#[test]
fn process_stop_disposition_principal_mismatch_is_revoke() {
    use crate::automation::contracts::LeaseReasonCode;
    let disp = ProcessStopDisposition::principal_mismatch();
    assert!(!disp.is_close());
    assert_eq!(disp.reason_code(), LeaseReasonCode::PrincipalMismatch);
}

#[test]
fn process_stop_disposition_heartbeat_lost_is_revoke() {
    use crate::automation::contracts::LeaseReasonCode;
    let disp = ProcessStopDisposition::heartbeat_lost();
    assert!(!disp.is_close());
    assert_eq!(disp.reason_code(), LeaseReasonCode::HeartbeatLost);
}

#[test]
fn process_stop_disposition_generation_superseded_is_revoke() {
    use crate::automation::contracts::LeaseReasonCode;
    let disp = ProcessStopDisposition::generation_superseded();
    assert!(!disp.is_close());
    assert_eq!(disp.reason_code(), LeaseReasonCode::GenerationSuperseded);
}

#[test]
fn process_stop_disposition_service_recovery_is_revoke() {
    use crate::automation::contracts::LeaseReasonCode;
    let disp = ProcessStopDisposition::service_recovery();
    assert!(!disp.is_close());
    assert_eq!(disp.reason_code(), LeaseReasonCode::ServiceRecovery);
}

#[test]
fn process_stop_disposition_all_close_variants() {
    let close_disps = [
        ProcessStopDisposition::completed(),
        ProcessStopDisposition::worker_failed(),
    ];
    for disp in &close_disps {
        assert!(disp.is_close(), "Expected close disposition");
    }
}

#[test]
fn process_stop_disposition_all_revoke_variants() {
    let revoke_disps = [
        ProcessStopDisposition::policy_revoked(),
        ProcessStopDisposition::principal_mismatch(),
        ProcessStopDisposition::heartbeat_lost(),
        ProcessStopDisposition::generation_superseded(),
        ProcessStopDisposition::service_recovery(),
    ];
    for disp in &revoke_disps {
        assert!(!disp.is_close(), "Expected revoke disposition");
    }
}

#[test]
fn committed_stop_preserves_all_fields() {
    let fencing_gen = FencingGeneration::from_value(7)
        .unwrap_or_else(|_| panic!("fencing generation creation failed"));
    let service_gen = ServiceClockGeneration::from_value(99);
    let stop = CommittedStop::new(
        "lease_123".to_string(),
        "session_456".to_string(),
        "process_789".to_string(),
        "request_xyz".to_string(),
        10,
        20,
        30,
        fencing_gen,
        service_gen,
    )
    .unwrap_or_else(|_| panic!("committed stop creation failed"));

    assert_eq!(stop.lease(), "lease_123");
    assert_eq!(stop.session(), "session_456");
    assert_eq!(stop.process(), "process_789");
    assert_eq!(stop.execution_request(), "request_xyz");
    assert_eq!(stop.committed_lease_row_version(), 10);
    assert_eq!(stop.session_row_version(), 20);
    assert_eq!(stop.process_row_version(), 30);
    assert_eq!(stop.observed_fencing_generation(), fencing_gen);
    assert_eq!(stop.service_generation(), service_gen);
}

#[test]
fn committed_stop_rejects_zero_committed_lease_row_version() {
    let fencing_gen = FencingGeneration::from_value(1)
        .unwrap_or_else(|_| panic!("fencing generation creation failed"));
    let service_gen = ServiceClockGeneration::from_value(42);

    assert!(
        CommittedStop::new(
            "l".to_string(),
            "s".to_string(),
            "p".to_string(),
            "r".to_string(),
            0,
            20,
            30,
            fencing_gen,
            service_gen,
        )
        .is_err()
    );
}

#[test]
fn committed_stop_rejects_zero_session_row_version() {
    let fencing_gen = FencingGeneration::from_value(1)
        .unwrap_or_else(|_| panic!("fencing generation creation failed"));
    let service_gen = ServiceClockGeneration::from_value(42);

    assert!(
        CommittedStop::new(
            "l".to_string(),
            "s".to_string(),
            "p".to_string(),
            "r".to_string(),
            10,
            0,
            30,
            fencing_gen,
            service_gen,
        )
        .is_err()
    );
}

#[test]
fn committed_stop_rejects_zero_process_row_version() {
    let fencing_gen = FencingGeneration::from_value(1)
        .unwrap_or_else(|_| panic!("fencing generation creation failed"));
    let service_gen = ServiceClockGeneration::from_value(42);

    assert!(
        CommittedStop::new(
            "l".to_string(),
            "s".to_string(),
            "p".to_string(),
            "r".to_string(),
            10,
            20,
            0,
            fencing_gen,
            service_gen,
        )
        .is_err()
    );
}

#[test]
fn committed_stop_is_available_initially() {
    let fencing_gen = FencingGeneration::from_value(1)
        .unwrap_or_else(|_| panic!("fencing generation creation failed"));
    let service_gen = ServiceClockGeneration::from_value(42);
    let stop = CommittedStop::new(
        "lease".to_string(),
        "session".to_string(),
        "process".to_string(),
        "request".to_string(),
        100,
        200,
        300,
        fencing_gen,
        service_gen,
    )
    .unwrap_or_else(|_| panic!("committed stop creation failed"));

    assert!(stop.is_available());
}

#[test]
fn committed_stop_mark_commit_uncertain_sets_unavailable() {
    let fencing_gen = FencingGeneration::from_value(1)
        .unwrap_or_else(|_| panic!("fencing generation creation failed"));
    let service_gen = ServiceClockGeneration::from_value(42);
    let mut stop = CommittedStop::new(
        "lease".to_string(),
        "session".to_string(),
        "process".to_string(),
        "request".to_string(),
        100,
        200,
        300,
        fencing_gen,
        service_gen,
    )
    .unwrap_or_else(|_| panic!("committed stop creation failed"));

    assert!(stop.is_available());
    stop.mark_commit_uncertain();
    assert!(!stop.is_available());
}

#[test]
fn committed_stop_mark_consumed_sets_unavailable() {
    let fencing_gen = FencingGeneration::from_value(1)
        .unwrap_or_else(|_| panic!("fencing generation creation failed"));
    let service_gen = ServiceClockGeneration::from_value(42);
    let mut stop = CommittedStop::new(
        "lease".to_string(),
        "session".to_string(),
        "process".to_string(),
        "request".to_string(),
        100,
        200,
        300,
        fencing_gen,
        service_gen,
    )
    .unwrap_or_else(|_| panic!("committed stop creation failed"));

    assert!(stop.is_available());
    stop.mark_consumed();
    assert!(!stop.is_available());
}

#[test]
fn committed_stop_mark_consumed_permanent() {
    let fencing_gen = FencingGeneration::from_value(1)
        .unwrap_or_else(|_| panic!("fencing generation creation failed"));
    let service_gen = ServiceClockGeneration::from_value(42);
    let mut stop = CommittedStop::new(
        "lease".to_string(),
        "session".to_string(),
        "process".to_string(),
        "request".to_string(),
        100,
        200,
        300,
        fencing_gen,
        service_gen,
    )
    .unwrap_or_else(|_| panic!("committed stop creation failed"));

    stop.mark_consumed();
    assert!(!stop.is_available());
}

#[test]
fn committed_stop_all_versions_nonzero() {
    let fencing_gen = FencingGeneration::from_value(1)
        .unwrap_or_else(|_| panic!("fencing generation creation failed"));
    let service_gen = ServiceClockGeneration::from_value(42);
    let max = u64::MAX;
    let stop = CommittedStop::new(
        "lease".to_string(),
        "session".to_string(),
        "process".to_string(),
        "request".to_string(),
        max,
        max,
        max,
        fencing_gen,
        service_gen,
    )
    .unwrap_or_else(|_| panic!("committed stop creation failed"));

    assert_eq!(stop.committed_lease_row_version(), max);
    assert_eq!(stop.session_row_version(), max);
    assert_eq!(stop.process_row_version(), max);
}
