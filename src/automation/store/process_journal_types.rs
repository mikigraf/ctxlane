use crate::automation::contracts::{FencingGeneration, LeaseId, LeaseReasonCode, Sha256Digest};
use crate::automation::lease::ServiceClockGeneration;

use super::{ServiceStartEvidence, StoreError};

pub(super) mod exit;
pub(super) mod recovery;

pub(super) struct ProcessBirthEvidence {
    pid: u64,
    boot_identity: String,
    start_ticks: u64,
    executable_digest: Sha256Digest,
    executable_device: u64,
    executable_inode: u64,
    cgroup_digest: Sha256Digest,
}

impl ProcessBirthEvidence {
    pub(super) fn new(
        pid: u64,
        service_start: &ServiceStartEvidence,
        start_ticks: u64,
        executable_digest: Sha256Digest,
        executable_device: u64,
        executable_inode: u64,
        cgroup_digest: Sha256Digest,
    ) -> Result<Self, StoreError> {
        if pid == 0 || pid > i64::MAX as u64 {
            return Err(StoreError::InvalidRequest);
        }
        if start_ticks == 0 || start_ticks > i64::MAX as u64 {
            return Err(StoreError::InvalidRequest);
        }
        if executable_device > i64::MAX as u64 {
            return Err(StoreError::InvalidRequest);
        }
        if executable_inode > i64::MAX as u64 {
            return Err(StoreError::InvalidRequest);
        }

        Ok(Self {
            pid,
            boot_identity: service_start.canonical().to_string(),
            start_ticks,
            executable_digest,
            executable_device,
            executable_inode,
            cgroup_digest,
        })
    }

    pub(super) const fn pid(&self) -> u64 {
        self.pid
    }

    pub(super) fn boot_identity(&self) -> &str {
        &self.boot_identity
    }

    pub(super) const fn start_ticks(&self) -> u64 {
        self.start_ticks
    }

    pub(super) const fn executable_digest(&self) -> Sha256Digest {
        self.executable_digest
    }

    pub(super) const fn executable_device(&self) -> u64 {
        self.executable_device
    }

    pub(super) const fn executable_inode(&self) -> u64 {
        self.executable_inode
    }

    pub(super) const fn cgroup_digest(&self) -> Sha256Digest {
        self.cgroup_digest
    }
}

#[derive(Clone, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ExecutionRequestId(String);

impl ExecutionRequestId {
    pub fn parse(value: impl Into<String>) -> Result<Self, StoreError> {
        let value = value.into();
        let bytes = value.as_bytes();

        if bytes.is_empty() || bytes.len() > 128 {
            return Err(StoreError::InvalidRequest);
        }

        for &byte in bytes {
            if !(0x21..=0x7e).contains(&byte) {
                return Err(StoreError::InvalidRequest);
            }
        }

        Ok(Self(value))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ProtocolVersion(String);

impl ProtocolVersion {
    pub fn parse(value: impl Into<String>) -> Result<Self, StoreError> {
        let value = value.into();
        let bytes = value.as_bytes();

        if bytes.is_empty() || bytes.len() > 64 {
            return Err(StoreError::InvalidRequest);
        }

        for &byte in bytes {
            if !(0x20..=0x7e).contains(&byte) {
                return Err(StoreError::InvalidRequest);
            }
        }

        Ok(Self(value))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

pub(super) fn validate_nonzero_cas_version(version: u64) -> Result<(), StoreError> {
    if version == 0 {
        Err(StoreError::ConcurrentMutation)
    } else {
        Ok(())
    }
}

pub(super) struct ExecutionConfigBinding {
    execution_request_digest: Sha256Digest,
    harness_digest: Sha256Digest,
    config_digest: Sha256Digest,
    protocol_digest: Sha256Digest,
    protocol_version: ProtocolVersion,
}

impl ExecutionConfigBinding {
    pub(super) fn new(
        execution_request_digest: Sha256Digest,
        harness_digest: Sha256Digest,
        config_digest: Sha256Digest,
        protocol_digest: Sha256Digest,
        protocol_version: ProtocolVersion,
    ) -> Self {
        Self {
            execution_request_digest,
            harness_digest,
            config_digest,
            protocol_digest,
            protocol_version,
        }
    }

    pub(super) const fn execution_request_digest(&self) -> Sha256Digest {
        self.execution_request_digest
    }

    pub(super) const fn harness_digest(&self) -> Sha256Digest {
        self.harness_digest
    }

    pub(super) const fn config_digest(&self) -> Sha256Digest {
        self.config_digest
    }

    pub(super) const fn protocol_digest(&self) -> Sha256Digest {
        self.protocol_digest
    }

    pub(super) fn protocol_version(&self) -> &ProtocolVersion {
        &self.protocol_version
    }
}

pub(super) struct StartingExecution {
    lease: String,
    session: String,
    process: String,
    execution_request: String,
    committed_lease_row_version: u64,
    process_row_version: u64,
    service_generation: ServiceClockGeneration,
    consumed: bool,
}

impl StartingExecution {
    pub(super) fn new(
        lease: String,
        session: String,
        process: String,
        execution_request: String,
        committed_lease_row_version: u64,
        process_row_version: u64,
        service_generation: ServiceClockGeneration,
    ) -> Self {
        Self {
            lease,
            session,
            process,
            execution_request,
            committed_lease_row_version,
            process_row_version,
            service_generation,
            consumed: false,
        }
    }

    pub(super) fn lease(&self) -> &str {
        &self.lease
    }

    pub(super) fn session(&self) -> &str {
        &self.session
    }

    pub(super) fn process(&self) -> &str {
        &self.process
    }

    pub(super) fn execution_request(&self) -> &str {
        &self.execution_request
    }

    pub(super) const fn committed_lease_row_version(&self) -> u64 {
        self.committed_lease_row_version
    }

    pub(super) const fn process_row_version(&self) -> u64 {
        self.process_row_version
    }

    pub(super) const fn service_generation(&self) -> ServiceClockGeneration {
        self.service_generation
    }

    pub(super) fn is_available(&self) -> bool {
        !self.consumed
    }

    pub(super) fn mark_commit_attempted(&mut self) {
        self.consumed = true;
    }

    pub(super) fn update_committed_lease_row_version(
        &mut self,
        version: u64,
    ) -> Result<(), StoreError> {
        validate_nonzero_cas_version(version)?;
        self.committed_lease_row_version = version;
        Ok(())
    }
}

pub(super) struct ExecutionPreparationInput<'a> {
    lease_id: &'a LeaseId,
    expected_row_version: u64,
    lease_control: &'a crate::automation::lease::LeaseControl<'a>,
    effective_policy: &'a crate::automation::policy::EffectivePolicy,
    clock_sample: &'a crate::automation::lease::ClockSample,
    execution_request_id: &'a ExecutionRequestId,
    execution_config_binding: &'a ExecutionConfigBinding,
}

impl<'a> ExecutionPreparationInput<'a> {
    pub(super) fn new(
        lease_id: &'a LeaseId,
        expected_row_version: u64,
        lease_control: &'a crate::automation::lease::LeaseControl<'a>,
        effective_policy: &'a crate::automation::policy::EffectivePolicy,
        clock_sample: &'a crate::automation::lease::ClockSample,
        execution_request_id: &'a ExecutionRequestId,
        execution_config_binding: &'a ExecutionConfigBinding,
    ) -> Result<Self, StoreError> {
        validate_nonzero_cas_version(expected_row_version)?;

        Ok(Self {
            lease_id,
            expected_row_version,
            lease_control,
            effective_policy,
            clock_sample,
            execution_request_id,
            execution_config_binding,
        })
    }

    pub(super) fn lease_id(&self) -> &LeaseId {
        self.lease_id
    }

    pub(super) const fn expected_row_version(&self) -> u64 {
        self.expected_row_version
    }

    pub(super) fn lease_control(&self) -> &crate::automation::lease::LeaseControl<'a> {
        self.lease_control
    }

    pub(super) fn effective_policy(&self) -> &crate::automation::policy::EffectivePolicy {
        self.effective_policy
    }

    pub(super) fn clock_sample(&self) -> &crate::automation::lease::ClockSample {
        self.clock_sample
    }

    pub(super) fn execution_request_id(&self) -> &ExecutionRequestId {
        self.execution_request_id
    }

    pub(super) fn execution_config_binding(&self) -> &ExecutionConfigBinding {
        self.execution_config_binding
    }
}

pub(super) struct PreparedExecution {
    lease_id: String,
    session_id: String,
    process_id: String,
    execution_request_id: String,
    committed_lease_row_version: u64,
    consumed: bool,
}

impl PreparedExecution {
    pub(super) fn new(
        lease_id: String,
        session_id: String,
        process_id: String,
        execution_request_id: String,
        committed_lease_row_version: u64,
    ) -> Self {
        Self {
            lease_id,
            session_id,
            process_id,
            execution_request_id,
            committed_lease_row_version,
            consumed: false,
        }
    }

    pub(super) fn lease_id(&self) -> &str {
        &self.lease_id
    }

    pub(super) fn session_id(&self) -> &str {
        &self.session_id
    }

    pub(super) fn process_id(&self) -> &str {
        &self.process_id
    }

    pub(super) fn execution_request_id(&self) -> &str {
        &self.execution_request_id
    }

    pub(super) const fn committed_lease_row_version(&self) -> u64 {
        self.committed_lease_row_version
    }

    pub(super) fn is_available(&self) -> bool {
        !self.consumed
    }

    pub(super) fn mark_commit_attempted(&mut self) {
        self.consumed = true;
    }

    pub(in crate::automation::store) fn restore_for_exact_starting_reconciliation(&mut self) {
        self.consumed = false;
    }
}

pub(super) struct HarnessHandshakeEvidence {
    session_binding_digest: Sha256Digest,
}

impl HarnessHandshakeEvidence {
    pub(super) fn new(session_binding_digest: Sha256Digest) -> Self {
        Self {
            session_binding_digest,
        }
    }

    pub(super) const fn session_binding_digest(&self) -> Sha256Digest {
        self.session_binding_digest
    }
}

pub(super) struct HarnessHeartbeatEvidence {
    session_binding_digest: Sha256Digest,
    observed_fencing_generation: FencingGeneration,
}

impl HarnessHeartbeatEvidence {
    pub(super) fn new(
        session_binding_digest: Sha256Digest,
        observed_fencing_generation: FencingGeneration,
    ) -> Self {
        Self {
            session_binding_digest,
            observed_fencing_generation,
        }
    }

    pub(super) const fn session_binding_digest(&self) -> Sha256Digest {
        self.session_binding_digest
    }

    pub(super) const fn observed_fencing_generation(&self) -> FencingGeneration {
        self.observed_fencing_generation
    }
}

pub(super) struct RunningExecution {
    lease: String,
    session: String,
    process: String,
    execution_request: String,
    committed_lease_row_version: u64,
    session_row_version: u64,
    process_row_version: u64,
    observed_fencing_generation: FencingGeneration,
    service_generation: ServiceClockGeneration,
    usable: bool,
}

impl RunningExecution {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
        lease: String,
        session: String,
        process: String,
        execution_request: String,
        committed_lease_row_version: u64,
        session_row_version: u64,
        process_row_version: u64,
        observed_fencing_generation: FencingGeneration,
        service_generation: ServiceClockGeneration,
    ) -> Result<Self, StoreError> {
        validate_nonzero_cas_version(committed_lease_row_version)?;
        validate_nonzero_cas_version(session_row_version)?;
        validate_nonzero_cas_version(process_row_version)?;

        Ok(Self {
            lease,
            session,
            process,
            execution_request,
            committed_lease_row_version,
            session_row_version,
            process_row_version,
            observed_fencing_generation,
            service_generation,
            usable: true,
        })
    }

    pub(super) fn lease(&self) -> &str {
        &self.lease
    }

    pub(super) fn session(&self) -> &str {
        &self.session
    }

    pub(super) fn process(&self) -> &str {
        &self.process
    }

    pub(super) fn execution_request(&self) -> &str {
        &self.execution_request
    }

    pub(super) const fn committed_lease_row_version(&self) -> u64 {
        self.committed_lease_row_version
    }

    pub(super) const fn session_row_version(&self) -> u64 {
        self.session_row_version
    }

    pub(super) const fn process_row_version(&self) -> u64 {
        self.process_row_version
    }

    pub(super) const fn observed_fencing_generation(&self) -> FencingGeneration {
        self.observed_fencing_generation
    }

    pub(super) const fn service_generation(&self) -> ServiceClockGeneration {
        self.service_generation
    }

    pub(super) const fn is_available(&self) -> bool {
        self.usable
    }

    pub(super) fn mark_commit_uncertain(&mut self) {
        self.usable = false;
    }

    pub(super) fn advance_process_row_version(
        &mut self,
        new_version: u64,
    ) -> Result<(), StoreError> {
        if !self.usable {
            return Err(StoreError::ConcurrentMutation);
        }
        validate_nonzero_cas_version(new_version)?;

        let expected = self
            .process_row_version
            .checked_add(1)
            .ok_or(StoreError::ConcurrentMutation)?;

        if new_version != expected {
            return Err(StoreError::ConcurrentMutation);
        }

        self.process_row_version = new_version;
        Ok(())
    }
}

pub(super) enum HeartbeatOutcome {
    Advanced { process_row_version: u64 },
    AlreadyRecorded { process_row_version: u64 },
}

impl HeartbeatOutcome {
    pub(super) fn is_advanced(&self) -> bool {
        matches!(self, Self::Advanced { .. })
    }

    pub(super) fn is_already_recorded(&self) -> bool {
        matches!(self, Self::AlreadyRecorded { .. })
    }

    pub(super) fn process_row_version(&self) -> u64 {
        match self {
            Self::Advanced {
                process_row_version,
            }
            | Self::AlreadyRecorded {
                process_row_version,
            } => *process_row_version,
        }
    }
}

pub(super) enum ExecutionPreparationOutcome {
    Prepared(PreparedExecution),
    AlreadyJournaled,
}

impl ExecutionPreparationOutcome {
    pub(super) fn is_prepared(&self) -> bool {
        matches!(self, Self::Prepared(_))
    }

    pub(super) fn is_already_journaled(&self) -> bool {
        matches!(self, Self::AlreadyJournaled)
    }

    pub(super) fn into_prepared(self) -> Option<PreparedExecution> {
        match self {
            Self::Prepared(exec) => Some(exec),
            Self::AlreadyJournaled => None,
        }
    }
}

enum StopDispositionKind {
    Completed,
    WorkerFailed,
    PolicyRevoked,
    PrincipalMismatch,
    HeartbeatLost,
    GenerationSuperseded,
    ServiceRecovery,
}

impl StopDispositionKind {
    fn is_close(&self) -> bool {
        matches!(self, Self::Completed | Self::WorkerFailed)
    }
}

pub(super) struct ProcessStopDisposition {
    kind: StopDispositionKind,
}

impl ProcessStopDisposition {
    pub(super) fn completed() -> Self {
        Self {
            kind: StopDispositionKind::Completed,
        }
    }

    pub(super) fn worker_failed() -> Self {
        Self {
            kind: StopDispositionKind::WorkerFailed,
        }
    }

    pub(super) fn policy_revoked() -> Self {
        Self {
            kind: StopDispositionKind::PolicyRevoked,
        }
    }

    pub(super) fn principal_mismatch() -> Self {
        Self {
            kind: StopDispositionKind::PrincipalMismatch,
        }
    }

    pub(super) fn heartbeat_lost() -> Self {
        Self {
            kind: StopDispositionKind::HeartbeatLost,
        }
    }

    pub(super) fn generation_superseded() -> Self {
        Self {
            kind: StopDispositionKind::GenerationSuperseded,
        }
    }

    pub(super) fn service_recovery() -> Self {
        Self {
            kind: StopDispositionKind::ServiceRecovery,
        }
    }

    pub(super) fn reason_code(&self) -> LeaseReasonCode {
        match self.kind {
            StopDispositionKind::Completed => LeaseReasonCode::Completed,
            StopDispositionKind::WorkerFailed => LeaseReasonCode::WorkerFailed,
            StopDispositionKind::PolicyRevoked => LeaseReasonCode::PolicyRevoked,
            StopDispositionKind::PrincipalMismatch => LeaseReasonCode::PrincipalMismatch,
            StopDispositionKind::HeartbeatLost => LeaseReasonCode::HeartbeatLost,
            StopDispositionKind::GenerationSuperseded => LeaseReasonCode::GenerationSuperseded,
            StopDispositionKind::ServiceRecovery => LeaseReasonCode::ServiceRecovery,
        }
    }

    pub(super) fn is_close(&self) -> bool {
        self.kind.is_close()
    }
}

pub(super) struct CommittedStop {
    lease: String,
    session: String,
    process: String,
    execution_request: String,
    committed_lease_row_version: u64,
    session_row_version: u64,
    process_row_version: u64,
    observed_fencing_generation: FencingGeneration,
    service_generation: ServiceClockGeneration,
    usable: bool,
}

impl CommittedStop {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
        lease: String,
        session: String,
        process: String,
        execution_request: String,
        committed_lease_row_version: u64,
        session_row_version: u64,
        process_row_version: u64,
        observed_fencing_generation: FencingGeneration,
        service_generation: ServiceClockGeneration,
    ) -> Result<Self, StoreError> {
        validate_nonzero_cas_version(committed_lease_row_version)?;
        validate_nonzero_cas_version(session_row_version)?;
        validate_nonzero_cas_version(process_row_version)?;

        Ok(Self {
            lease,
            session,
            process,
            execution_request,
            committed_lease_row_version,
            session_row_version,
            process_row_version,
            observed_fencing_generation,
            service_generation,
            usable: true,
        })
    }

    pub(super) fn lease(&self) -> &str {
        &self.lease
    }

    pub(super) fn session(&self) -> &str {
        &self.session
    }

    pub(super) fn process(&self) -> &str {
        &self.process
    }

    pub(super) fn execution_request(&self) -> &str {
        &self.execution_request
    }

    pub(super) const fn committed_lease_row_version(&self) -> u64 {
        self.committed_lease_row_version
    }

    pub(super) const fn session_row_version(&self) -> u64 {
        self.session_row_version
    }

    pub(super) const fn process_row_version(&self) -> u64 {
        self.process_row_version
    }

    pub(super) const fn observed_fencing_generation(&self) -> FencingGeneration {
        self.observed_fencing_generation
    }

    pub(super) const fn service_generation(&self) -> ServiceClockGeneration {
        self.service_generation
    }

    pub(super) const fn is_available(&self) -> bool {
        self.usable
    }

    pub(super) fn mark_commit_uncertain(&mut self) {
        self.usable = false;
    }

    pub(super) fn mark_consumed(&mut self) {
        self.usable = false;
    }
}
