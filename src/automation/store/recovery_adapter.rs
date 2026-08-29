//! Store-owned bridge from persisted recovery targets to sealed supervision.
//!
//! The adapter deliberately has no `ReadyStore` implementation.  It loads one
//! v4 predecessor snapshot, closes the read transaction, performs process
//! inspection/termination, and then delegates the resulting proof to the
//! existing exact-CAS/replay writer.

use rusqlite::{OptionalExtension, Row};

use crate::automation::{
    contracts::{FencingGeneration, Sha256Digest},
    lease::{ClockSample, ServiceClockGeneration},
    process_supervisor::{
        ProcessInspection, ProcessInspector, ProcessObservationKind, ProcessSupervisorError,
        ProcessTerminator, TrustedProcessObservation,
    },
};

use super::{
    RecoveringStore, ServiceStartEvidence, StoreError,
    process_journal_types::{
        ProcessBirthEvidence,
        recovery::{
            CommittedProcessRecovery, RecoveryInspectionProof, RecoveryProofKind,
            RecoveryProofTarget,
        },
    },
};

/// Operation selected by the future recovery reconciler.
///
/// `Inspect` is valid only for a quarantined/recovery-required predecessor;
/// `Terminate` is valid only after a prior `LIVE_STOPPING` proof.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ProcessRecoveryAction {
    Inspect,
    Terminate,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PersistedRecoveryState {
    Quarantined,
    Stopping,
}

struct LoadedRecoveryTarget {
    target: RecoveryProofTarget,
    state: PersistedRecoveryState,
    recovery_disposition: String,
}

impl LoadedRecoveryTarget {
    fn validate_action(&self, action: ProcessRecoveryAction) -> Result<(), StoreError> {
        let valid = match action {
            ProcessRecoveryAction::Inspect => {
                self.state == PersistedRecoveryState::Quarantined
                    && matches!(self.recovery_disposition.as_str(), "NONE" | "UNVERIFIABLE")
            }
            ProcessRecoveryAction::Terminate => {
                self.state == PersistedRecoveryState::Stopping
                    && self.recovery_disposition == "VERIFIED_LIVE"
            }
        };
        if valid {
            Ok(())
        } else {
            Err(StoreError::InvalidTransition)
        }
    }
}

impl RecoveringStore {
    /// Inspect or terminate one persisted process target.  The database read
    /// transaction is committed before any supervisor operation begins, and
    /// the proof writer subsequently enforces the exact predecessor CAS and
    /// replay binding.
    pub(in crate::automation::store) fn reconcile_process(
        &mut self,
        process_id: &str,
        action: ProcessRecoveryAction,
        now: &ClockSample,
    ) -> Result<CommittedProcessRecovery, StoreError> {
        if now.service_generation() != self.core.service_generation {
            return Err(StoreError::ConcurrentMutation);
        }

        let loaded = self.load_recovery_target(process_id)?;
        loaded.validate_action(action)?;
        let supervisor_birth = loaded.target.supervisor_birth()?;

        let observation = match action {
            ProcessRecoveryAction::Inspect => inspect_process(supervisor_birth)?,
            ProcessRecoveryAction::Terminate => terminate_process(supervisor_birth)?,
        };
        let kind = match action {
            ProcessRecoveryAction::Inspect => match observation.outcome() {
                ProcessObservationKind::Live => RecoveryProofKind::Live,
                ProcessObservationKind::Absent => RecoveryProofKind::Absent,
                ProcessObservationKind::Terminated => {
                    return Err(StoreError::IntegrityCheckFailed);
                }
            },
            // The predecessor is STOPPING/VERIFIED_LIVE.  A successful
            // terminator observation or an already-absent pidfd both complete
            // that terminal reconciliation; the sealed proof constructor
            // still requires the exact persisted birth tuple.
            ProcessRecoveryAction::Terminate => RecoveryProofKind::Terminated,
        };

        let proof = RecoveryInspectionProof::from_supervisor_observation(
            loaded.target.with_kind(kind),
            observation,
            now,
        )?;
        self.record_process_recovery_proof(&proof)
    }

    fn load_recovery_target(
        &mut self,
        process_id: &str,
    ) -> Result<LoadedRecoveryTarget, StoreError> {
        let transaction = self
            .core
            .connection
            .unchecked_transaction()
            .map_err(|_| StoreError::DatabaseUnavailable)?;
        let raw = transaction
            .query_row(
                "SELECT p.process_id, p.lease_id, p.session_id,
                        p.execution_request_id, p.service_generation, p.state,
                        p.recovery_disposition, p.observed_fencing_generation,
                        p.process_id_number, p.process_boot_identity,
                        p.process_start_ticks, p.executable_digest,
                        p.executable_device, p.executable_inode, p.cgroup_digest,
                        p.row_version, s.row_version, s.session_binding_digest,
                        l.row_version
                 FROM lease_processes p
                 JOIN lease_sessions s ON s.session_id = p.session_id
                 JOIN leases l ON l.lease_id = p.lease_id
                 WHERE p.process_id = ?1 AND p.record_format_version = 2",
                [process_id],
                RawRecoveryTarget::from_row,
            )
            .optional()
            .map_err(|_| StoreError::IntegrityCheckFailed)?
            .ok_or(StoreError::LeaseNotFound)?;
        transaction
            .commit()
            .map_err(|_| StoreError::DatabaseUnavailable)?;

        raw.into_loaded(
            self.core.service_generation,
            self.core.boot_identity.canonical().to_owned(),
        )
    }
}

fn inspect_process(
    birth: crate::automation::process_supervisor::ProcessBirthEvidence,
) -> Result<TrustedProcessObservation, StoreError> {
    match ProcessInspector::inspect(birth).map_err(map_supervisor_error)? {
        ProcessInspection::Live(inspector) => inspector.observe().map_err(map_supervisor_error),
        ProcessInspection::Absent(observation) => Ok(observation),
    }
}

fn terminate_process(
    birth: crate::automation::process_supervisor::ProcessBirthEvidence,
) -> Result<TrustedProcessObservation, StoreError> {
    match ProcessInspector::inspect(birth).map_err(map_supervisor_error)? {
        ProcessInspection::Live(inspector) => ProcessTerminator::from_inspector(inspector)
            .terminate()
            .map_err(map_supervisor_error),
        ProcessInspection::Absent(observation) => Ok(observation),
    }
}

fn map_supervisor_error(error: ProcessSupervisorError) -> StoreError {
    match error {
        ProcessSupervisorError::UnsupportedPlatform => StoreError::UnsupportedPlatform,
        ProcessSupervisorError::InvalidBirthEvidence
        | ProcessSupervisorError::BirthEvidenceMismatch
        | ProcessSupervisorError::DescendantsPresent => StoreError::IntegrityCheckFailed,
        ProcessSupervisorError::ObservationUnavailable
        | ProcessSupervisorError::TerminationUnavailable => StoreError::InvalidTransition,
    }
}

struct RawRecoveryTarget {
    process_id: String,
    lease_id: String,
    session_id: String,
    execution_request_id: String,
    origin_service_generation: i64,
    state: String,
    recovery_disposition: String,
    observed_fencing_generation: i64,
    process_id_number: Option<i64>,
    process_boot_identity: Option<String>,
    process_start_ticks: Option<i64>,
    executable_digest: Option<String>,
    executable_device: Option<i64>,
    executable_inode: Option<i64>,
    cgroup_digest: Option<String>,
    process_row_version: i64,
    session_row_version: i64,
    session_binding_digest: Option<String>,
    lease_row_version: i64,
}

impl RawRecoveryTarget {
    fn from_row(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            process_id: row.get(0)?,
            lease_id: row.get(1)?,
            session_id: row.get(2)?,
            execution_request_id: row.get(3)?,
            origin_service_generation: row.get(4)?,
            state: row.get(5)?,
            recovery_disposition: row.get(6)?,
            observed_fencing_generation: row.get(7)?,
            process_id_number: row.get(8)?,
            process_boot_identity: row.get(9)?,
            process_start_ticks: row.get(10)?,
            executable_digest: row.get(11)?,
            executable_device: row.get(12)?,
            executable_inode: row.get(13)?,
            cgroup_digest: row.get(14)?,
            process_row_version: row.get(15)?,
            session_row_version: row.get(16)?,
            session_binding_digest: row.get(17)?,
            lease_row_version: row.get(18)?,
        })
    }

    fn into_loaded(
        self,
        resolver_service_generation: ServiceClockGeneration,
        resolver_boot_identity: String,
    ) -> Result<LoadedRecoveryTarget, StoreError> {
        let state = match self.state.as_str() {
            "QUARANTINED" | "RECOVERY_REQUIRED" => PersistedRecoveryState::Quarantined,
            "STOPPING" => PersistedRecoveryState::Stopping,
            _ => return Err(StoreError::InvalidTransition),
        };
        if !matches!(
            self.recovery_disposition.as_str(),
            "NONE" | "UNVERIFIABLE" | "VERIFIED_LIVE"
        ) {
            return Err(StoreError::IntegrityCheckFailed);
        }

        let origin_service_generation = parse_generation(self.origin_service_generation)?;
        let observed_fencing_generation =
            FencingGeneration::from_value(parse_positive(self.observed_fencing_generation)?)
                .map_err(|_| StoreError::IntegrityCheckFailed)?;
        let process_birth_evidence = process_birth(
            self.process_id_number,
            self.process_boot_identity,
            self.process_start_ticks,
            self.executable_digest,
            self.executable_device,
            self.executable_inode,
            self.cgroup_digest,
        )?;
        let session_binding_digest = self
            .session_binding_digest
            .map(|digest| {
                digest
                    .parse::<Sha256Digest>()
                    .map_err(|_| StoreError::IntegrityCheckFailed)
            })
            .transpose()?;

        let target = RecoveryProofTarget::new(
            self.lease_id,
            self.session_id,
            self.process_id,
            self.execution_request_id,
            origin_service_generation,
            resolver_service_generation,
            resolver_boot_identity,
            parse_positive(self.lease_row_version)?,
            parse_positive(self.session_row_version)?,
            parse_positive(self.process_row_version)?,
            observed_fencing_generation,
            process_birth_evidence,
            session_binding_digest,
            RecoveryProofKind::Absent,
        );

        Ok(LoadedRecoveryTarget {
            target,
            state,
            recovery_disposition: self.recovery_disposition,
        })
    }
}

fn process_birth(
    pid: Option<i64>,
    boot_identity: Option<String>,
    start_ticks: Option<i64>,
    executable_digest: Option<String>,
    executable_device: Option<i64>,
    executable_inode: Option<i64>,
    cgroup_digest: Option<String>,
) -> Result<ProcessBirthEvidence, StoreError> {
    let pid = parse_positive(pid.ok_or(StoreError::IntegrityCheckFailed)?)?;
    let boot_identity = boot_identity.ok_or(StoreError::IntegrityCheckFailed)?;
    let boot_uuid = boot_identity
        .strip_prefix("boot:")
        .ok_or(StoreError::IntegrityCheckFailed)?;
    let service_start =
        ServiceStartEvidence::new(boot_uuid).map_err(|_| StoreError::IntegrityCheckFailed)?;
    ProcessBirthEvidence::new(
        pid,
        &service_start,
        parse_positive(start_ticks.ok_or(StoreError::IntegrityCheckFailed)?)?,
        executable_digest
            .ok_or(StoreError::IntegrityCheckFailed)?
            .parse::<Sha256Digest>()
            .map_err(|_| StoreError::IntegrityCheckFailed)?,
        parse_nonnegative(executable_device.ok_or(StoreError::IntegrityCheckFailed)?)?,
        parse_nonnegative(executable_inode.ok_or(StoreError::IntegrityCheckFailed)?)?,
        cgroup_digest
            .ok_or(StoreError::IntegrityCheckFailed)?
            .parse::<Sha256Digest>()
            .map_err(|_| StoreError::IntegrityCheckFailed)?,
    )
}

fn parse_generation(value: i64) -> Result<ServiceClockGeneration, StoreError> {
    Ok(ServiceClockGeneration::from_value(parse_positive(value)?))
}

fn parse_positive(value: i64) -> Result<u64, StoreError> {
    u64::try_from(value)
        .ok()
        .filter(|value| *value > 0)
        .ok_or(StoreError::IntegrityCheckFailed)
}

fn parse_nonnegative(value: i64) -> Result<u64, StoreError> {
    u64::try_from(value).map_err(|_| StoreError::IntegrityCheckFailed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unsupported_supervisor_failure_projects_to_store_boundary() {
        assert_eq!(
            map_supervisor_error(ProcessSupervisorError::UnsupportedPlatform),
            StoreError::UnsupportedPlatform
        );
    }

    #[test]
    fn process_actions_are_explicit_and_non_resumptive() {
        assert_ne!(
            ProcessRecoveryAction::Inspect,
            ProcessRecoveryAction::Terminate
        );
    }
}
