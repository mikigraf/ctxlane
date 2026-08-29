use crate::automation::fixed_harness_process::{ProcessExitEvidence, ProcessJournalEvidence};
use crate::automation::{
    contracts::{FencingGeneration, Sha256Digest, UtcTimestamp},
    lease::ServiceClockGeneration,
};

#[allow(unused_imports)]
use super::super::StoreError;

#[derive(Clone, Copy, Eq, PartialEq)]
pub(in crate::automation::store) enum ExitClass {
    Graceful,
    Terminated,
    Killed,
    WorkerFailed,
}

impl ExitClass {
    pub(in crate::automation::store) fn as_str(self) -> &'static str {
        match self {
            Self::Graceful => "GRACEFUL",
            Self::Terminated => "TERMINATED",
            Self::Killed => "KILLED",
            Self::WorkerFailed => "WORKER_FAILED",
        }
    }

    pub(in crate::automation::store) fn outcome(self) -> &'static str {
        match self {
            Self::Graceful | Self::Terminated | Self::Killed => "succeeded",
            Self::WorkerFailed => "failed",
        }
    }
}

pub(in crate::automation::store) struct VerifiedProcessExit {
    wall_timestamp: UtcTimestamp,
    monotonic_nanos: u128,
    service_generation: ServiceClockGeneration,
    lease_id: String,
    session_id: String,
    process_id: String,
    execution_request_id: String,
    committed_lease_row_version: u64,
    session_row_version: u64,
    process_row_version: u64,
    observed_fencing_generation: FencingGeneration,
    process_pid: u64,
    process_boot_identity: String,
    process_start_ticks: u64,
    executable_digest: Sha256Digest,
    executable_device: u64,
    executable_inode: u64,
    cgroup_digest: Sha256Digest,
    session_binding_digest: Option<Sha256Digest>,
    heartbeat_at_utc: Option<UtcTimestamp>,
    heartbeat_at_seconds: Option<i64>,
    heartbeat_at_nanos: Option<i64>,
    heartbeat_monotonic_nanos: Option<u128>,
    heartbeat_service_generation: Option<i64>,
    exit_class: ExitClass,
    exit_code: Option<i32>,
}

impl VerifiedProcessExit {
    pub(in crate::automation::store) fn from_fixed_harness(
        now: &crate::automation::lease::ClockSample,
        service_start: &super::super::ServiceStartEvidence,
        starting: &super::StartingExecution,
        stop: &super::CommittedStop,
        evidence: ProcessJournalEvidence,
        exit: ProcessExitEvidence,
    ) -> Result<Self, StoreError> {
        if exit.pid() != evidence.pid() {
            return Err(StoreError::InvalidRequest);
        }
        let binding = evidence.binding();
        let exit_class = if exit.was_requested() {
            ExitClass::Terminated
        } else {
            ExitClass::WorkerFailed
        };
        Self::test_or_new(
            now.wall().clone(),
            now.monotonic().as_nanoseconds(),
            now.service_generation(),
            starting.lease().to_owned(),
            starting.session().to_owned(),
            starting.process().to_owned(),
            starting.execution_request().to_owned(),
            stop.committed_lease_row_version(),
            stop.session_row_version(),
            stop.process_row_version(),
            binding.fencing_generation(),
            evidence.pid(),
            service_start.canonical().to_owned(),
            evidence.start_ticks(),
            evidence.executable_digest(),
            evidence.executable_device(),
            evidence.executable_inode(),
            evidence.cgroup_digest(),
            None,
            exit_class,
            Some(exit.exit_code().unwrap_or(-1)),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn test_or_new(
        wall_timestamp: UtcTimestamp,
        monotonic_nanos: u128,
        service_generation: ServiceClockGeneration,
        lease_id: String,
        session_id: String,
        process_id: String,
        execution_request_id: String,
        committed_lease_row_version: u64,
        session_row_version: u64,
        process_row_version: u64,
        observed_fencing_generation: FencingGeneration,
        pid: u64,
        process_boot_identity: String,
        process_start_ticks: u64,
        executable_digest: Sha256Digest,
        executable_device: u64,
        executable_inode: u64,
        cgroup_digest: Sha256Digest,
        session_binding_digest: Option<Sha256Digest>,
        exit_class: ExitClass,
        exit_code: Option<i32>,
    ) -> Result<Self, StoreError> {
        Self::new_internal(
            wall_timestamp,
            monotonic_nanos,
            service_generation,
            lease_id,
            session_id,
            process_id,
            execution_request_id,
            committed_lease_row_version,
            session_row_version,
            process_row_version,
            observed_fencing_generation,
            pid,
            process_boot_identity,
            process_start_ticks,
            executable_digest,
            executable_device,
            executable_inode,
            cgroup_digest,
            session_binding_digest,
            exit_class,
            exit_code,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn new_internal(
        wall_timestamp: UtcTimestamp,
        monotonic_nanos: u128,
        service_generation: ServiceClockGeneration,
        lease_id: String,
        session_id: String,
        process_id: String,
        execution_request_id: String,
        committed_lease_row_version: u64,
        session_row_version: u64,
        process_row_version: u64,
        observed_fencing_generation: FencingGeneration,
        pid: u64,
        process_boot_identity: String,
        process_start_ticks: u64,
        executable_digest: Sha256Digest,
        executable_device: u64,
        executable_inode: u64,
        cgroup_digest: Sha256Digest,
        session_binding_digest: Option<Sha256Digest>,
        exit_class: ExitClass,
        exit_code: Option<i32>,
    ) -> Result<Self, StoreError> {
        if process_row_version == 0 {
            return Err(StoreError::InvalidRequest);
        }
        Ok(Self {
            wall_timestamp,
            monotonic_nanos,
            service_generation,
            lease_id,
            session_id,
            process_id,
            execution_request_id,
            committed_lease_row_version,
            session_row_version,
            process_row_version,
            observed_fencing_generation,
            process_pid: pid,
            process_boot_identity,
            process_start_ticks,
            executable_digest,
            executable_device,
            executable_inode,
            cgroup_digest,
            session_binding_digest,
            heartbeat_at_utc: None,
            heartbeat_at_seconds: None,
            heartbeat_at_nanos: None,
            heartbeat_monotonic_nanos: None,
            heartbeat_service_generation: None,
            exit_class,
            exit_code,
        })
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments, clippy::similar_names)]
    pub(in crate::automation::store) fn test_new(
        wall_timestamp: UtcTimestamp,
        monotonic_nanos: u128,
        service_generation: ServiceClockGeneration,
        lease_id: String,
        session_id: String,
        process_id: String,
        execution_request_id: String,
        committed_lease_row_version: u64,
        session_row_version: u64,
        process_row_version: u64,
        observed_fencing_generation: FencingGeneration,
        process_pid: u64,
        process_boot_identity: String,
        process_start_ticks: u64,
        executable_digest: Sha256Digest,
        executable_device: u64,
        executable_inode: u64,
        cgroup_digest: Sha256Digest,
        session_binding_digest: Option<Sha256Digest>,
        exit_class: ExitClass,
        exit_code: Option<i32>,
        heartbeat_at_utc: Option<UtcTimestamp>,
        heartbeat_at_seconds: Option<i64>,
        heartbeat_at_nanos: Option<i64>,
        heartbeat_monotonic_nanos: Option<u128>,
        heartbeat_service_generation: Option<i64>,
    ) -> Result<Self, StoreError> {
        if process_row_version == 0 {
            return Err(StoreError::InvalidRequest);
        }
        Ok(Self {
            wall_timestamp,
            monotonic_nanos,
            service_generation,
            lease_id,
            session_id,
            process_id,
            execution_request_id,
            committed_lease_row_version,
            session_row_version,
            process_row_version,
            observed_fencing_generation,
            process_pid,
            process_boot_identity,
            process_start_ticks,
            executable_digest,
            executable_device,
            executable_inode,
            cgroup_digest,
            session_binding_digest,
            heartbeat_at_utc,
            heartbeat_at_seconds,
            heartbeat_at_nanos,
            heartbeat_monotonic_nanos,
            heartbeat_service_generation,
            exit_class,
            exit_code,
        })
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments, clippy::similar_names)]
    pub(in crate::automation::store) fn test_new_graceful(
        wall_timestamp: UtcTimestamp,
        service_generation: ServiceClockGeneration,
        lease_id: String,
        session_id: String,
        process_id: String,
        execution_request_id: String,
        committed_lease_row_version: u64,
        session_row_version: u64,
        process_row_version: u64,
        observed_fencing_generation: FencingGeneration,
        process_pid: u64,
        process_boot_identity: String,
        process_start_ticks: u64,
        executable_digest: Sha256Digest,
        executable_device: u64,
        executable_inode: u64,
        cgroup_digest: Sha256Digest,
        session_binding_digest: Option<Sha256Digest>,
        monotonic_nanos: u128,
    ) -> Result<Self, StoreError> {
        Self::test_new(
            wall_timestamp,
            monotonic_nanos,
            service_generation,
            lease_id,
            session_id,
            process_id,
            execution_request_id,
            committed_lease_row_version,
            session_row_version,
            process_row_version,
            observed_fencing_generation,
            process_pid,
            process_boot_identity,
            process_start_ticks,
            executable_digest,
            executable_device,
            executable_inode,
            cgroup_digest,
            session_binding_digest,
            ExitClass::Graceful,
            None,
            None,
            None,
            None,
            None,
            None,
        )
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments, clippy::similar_names)]
    pub(in crate::automation::store) fn test_new_terminated(
        wall_timestamp: UtcTimestamp,
        service_generation: ServiceClockGeneration,
        lease_id: String,
        session_id: String,
        process_id: String,
        execution_request_id: String,
        committed_lease_row_version: u64,
        session_row_version: u64,
        process_row_version: u64,
        observed_fencing_generation: FencingGeneration,
        process_pid: u64,
        process_boot_identity: String,
        process_start_ticks: u64,
        executable_digest: Sha256Digest,
        executable_device: u64,
        executable_inode: u64,
        cgroup_digest: Sha256Digest,
        session_binding_digest: Option<Sha256Digest>,
        exit_code: i32,
        monotonic_nanos: u128,
    ) -> Result<Self, StoreError> {
        Self::test_new(
            wall_timestamp,
            monotonic_nanos,
            service_generation,
            lease_id,
            session_id,
            process_id,
            execution_request_id,
            committed_lease_row_version,
            session_row_version,
            process_row_version,
            observed_fencing_generation,
            process_pid,
            process_boot_identity,
            process_start_ticks,
            executable_digest,
            executable_device,
            executable_inode,
            cgroup_digest,
            session_binding_digest,
            ExitClass::Terminated,
            Some(exit_code),
            None,
            None,
            None,
            None,
            None,
        )
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments, clippy::similar_names)]
    pub(in crate::automation::store) fn test_new_killed(
        wall_timestamp: UtcTimestamp,
        service_generation: ServiceClockGeneration,
        lease_id: String,
        session_id: String,
        process_id: String,
        execution_request_id: String,
        committed_lease_row_version: u64,
        session_row_version: u64,
        process_row_version: u64,
        observed_fencing_generation: FencingGeneration,
        process_pid: u64,
        process_boot_identity: String,
        process_start_ticks: u64,
        executable_digest: Sha256Digest,
        executable_device: u64,
        executable_inode: u64,
        cgroup_digest: Sha256Digest,
        session_binding_digest: Option<Sha256Digest>,
        signal: i32,
        monotonic_nanos: u128,
    ) -> Result<Self, StoreError> {
        Self::test_new(
            wall_timestamp,
            monotonic_nanos,
            service_generation,
            lease_id,
            session_id,
            process_id,
            execution_request_id,
            committed_lease_row_version,
            session_row_version,
            process_row_version,
            observed_fencing_generation,
            process_pid,
            process_boot_identity,
            process_start_ticks,
            executable_digest,
            executable_device,
            executable_inode,
            cgroup_digest,
            session_binding_digest,
            ExitClass::Killed,
            Some(signal),
            None,
            None,
            None,
            None,
            None,
        )
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments, clippy::similar_names)]
    pub(in crate::automation::store) fn test_new_worker_failed(
        wall_timestamp: UtcTimestamp,
        service_generation: ServiceClockGeneration,
        lease_id: String,
        session_id: String,
        process_id: String,
        execution_request_id: String,
        committed_lease_row_version: u64,
        session_row_version: u64,
        process_row_version: u64,
        observed_fencing_generation: FencingGeneration,
        process_pid: u64,
        process_boot_identity: String,
        process_start_ticks: u64,
        executable_digest: Sha256Digest,
        executable_device: u64,
        executable_inode: u64,
        cgroup_digest: Sha256Digest,
        session_binding_digest: Option<Sha256Digest>,
        monotonic_nanos: u128,
    ) -> Result<Self, StoreError> {
        Self::test_new(
            wall_timestamp,
            monotonic_nanos,
            service_generation,
            lease_id,
            session_id,
            process_id,
            execution_request_id,
            committed_lease_row_version,
            session_row_version,
            process_row_version,
            observed_fencing_generation,
            process_pid,
            process_boot_identity,
            process_start_ticks,
            executable_digest,
            executable_device,
            executable_inode,
            cgroup_digest,
            session_binding_digest,
            ExitClass::WorkerFailed,
            None,
            None,
            None,
            None,
            None,
            None,
        )
    }

    pub(in crate::automation::store) fn wall_timestamp(&self) -> UtcTimestamp {
        self.wall_timestamp.clone()
    }

    pub(in crate::automation::store) fn monotonic_nanos(&self) -> u128 {
        self.monotonic_nanos
    }

    pub(in crate::automation::store) fn service_generation(&self) -> ServiceClockGeneration {
        self.service_generation
    }

    pub(in crate::automation::store) fn lease_id(&self) -> &str {
        &self.lease_id
    }

    pub(in crate::automation::store) fn session_id(&self) -> &str {
        &self.session_id
    }

    pub(in crate::automation::store) fn process_id(&self) -> &str {
        &self.process_id
    }

    pub(in crate::automation::store) fn execution_request_id(&self) -> &str {
        &self.execution_request_id
    }

    pub(in crate::automation::store) fn committed_lease_row_version(&self) -> u64 {
        self.committed_lease_row_version
    }

    pub(in crate::automation::store) fn session_row_version(&self) -> u64 {
        self.session_row_version
    }

    pub(in crate::automation::store) fn process_row_version(&self) -> u64 {
        self.process_row_version
    }

    pub(in crate::automation::store) fn observed_fencing_generation(&self) -> FencingGeneration {
        self.observed_fencing_generation
    }

    pub(in crate::automation::store) fn process_pid(&self) -> u64 {
        self.process_pid
    }

    pub(in crate::automation::store) fn process_boot_identity(&self) -> &str {
        &self.process_boot_identity
    }

    pub(in crate::automation::store) fn process_start_ticks(&self) -> u64 {
        self.process_start_ticks
    }

    pub(in crate::automation::store) fn executable_digest(&self) -> Sha256Digest {
        self.executable_digest
    }

    pub(in crate::automation::store) fn executable_device(&self) -> u64 {
        self.executable_device
    }

    pub(in crate::automation::store) fn executable_inode(&self) -> u64 {
        self.executable_inode
    }

    pub(in crate::automation::store) fn cgroup_digest(&self) -> Sha256Digest {
        self.cgroup_digest
    }

    pub(in crate::automation::store) fn session_binding_digest(&self) -> Option<Sha256Digest> {
        self.session_binding_digest
    }

    pub(in crate::automation::store) fn exit_class(&self) -> ExitClass {
        self.exit_class
    }

    pub(in crate::automation::store) fn exit_code(&self) -> Option<i32> {
        self.exit_code
    }

    pub(in crate::automation::store) fn heartbeat_at_utc(&self) -> Option<UtcTimestamp> {
        self.heartbeat_at_utc.clone()
    }

    pub(in crate::automation::store) fn heartbeat_at_seconds(&self) -> Option<i64> {
        self.heartbeat_at_seconds
    }

    pub(in crate::automation::store) fn heartbeat_at_nanos(&self) -> Option<i64> {
        self.heartbeat_at_nanos
    }

    pub(in crate::automation::store) fn heartbeat_monotonic_nanos(&self) -> Option<u128> {
        self.heartbeat_monotonic_nanos
    }

    pub(in crate::automation::store) fn heartbeat_service_generation(&self) -> Option<i64> {
        self.heartbeat_service_generation
    }
}

pub(in crate::automation::store) enum CommittedProcessExit {
    Recorded {
        new_lease_row_version: u64,
        new_session_row_version: u64,
        new_process_row_version: u64,
        released_reservations: u64,
        cleanup_deferred: bool,
    },
    AlreadyRecorded {
        new_lease_row_version: u64,
        new_session_row_version: u64,
        new_process_row_version: u64,
        released_reservations: u64,
        cleanup_deferred: bool,
    },
}

impl CommittedProcessExit {
    pub(in crate::automation::store) fn new_recorded(
        new_lease_row_version: u64,
        new_session_row_version: u64,
        new_process_row_version: u64,
        released_reservations: u64,
    ) -> Self {
        Self::Recorded {
            new_lease_row_version,
            new_session_row_version,
            new_process_row_version,
            released_reservations,
            cleanup_deferred: false,
        }
    }

    pub(in crate::automation::store) fn new_already_recorded(
        new_lease_row_version: u64,
        new_session_row_version: u64,
        new_process_row_version: u64,
        released_reservations: u64,
    ) -> Self {
        Self::AlreadyRecorded {
            new_lease_row_version,
            new_session_row_version,
            new_process_row_version,
            released_reservations,
            cleanup_deferred: false,
        }
    }

    pub(in crate::automation::store) fn mark_cleanup_deferred(&mut self) {
        match self {
            Self::Recorded {
                cleanup_deferred, ..
            }
            | Self::AlreadyRecorded {
                cleanup_deferred, ..
            } => {
                *cleanup_deferred = true;
            }
        }
    }

    pub(in crate::automation::store) fn is_recorded(&self) -> bool {
        matches!(self, Self::Recorded { .. })
    }

    pub(in crate::automation::store) fn is_already_recorded(&self) -> bool {
        matches!(self, Self::AlreadyRecorded { .. })
    }

    pub(in crate::automation::store) fn new_lease_row_version(&self) -> u64 {
        match self {
            Self::Recorded {
                new_lease_row_version,
                ..
            }
            | Self::AlreadyRecorded {
                new_lease_row_version,
                ..
            } => *new_lease_row_version,
        }
    }

    pub(in crate::automation::store) fn new_session_row_version(&self) -> u64 {
        match self {
            Self::Recorded {
                new_session_row_version,
                ..
            }
            | Self::AlreadyRecorded {
                new_session_row_version,
                ..
            } => *new_session_row_version,
        }
    }

    pub(in crate::automation::store) fn new_process_row_version(&self) -> u64 {
        match self {
            Self::Recorded {
                new_process_row_version,
                ..
            }
            | Self::AlreadyRecorded {
                new_process_row_version,
                ..
            } => *new_process_row_version,
        }
    }

    pub(in crate::automation::store) fn released_reservations(&self) -> u64 {
        match self {
            Self::Recorded {
                released_reservations,
                ..
            }
            | Self::AlreadyRecorded {
                released_reservations,
                ..
            } => *released_reservations,
        }
    }

    pub(in crate::automation::store) fn cleanup_deferred(&self) -> bool {
        match self {
            Self::Recorded {
                cleanup_deferred, ..
            }
            | Self::AlreadyRecorded {
                cleanup_deferred, ..
            } => *cleanup_deferred,
        }
    }
}
