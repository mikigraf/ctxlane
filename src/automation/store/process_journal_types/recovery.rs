use crate::automation::{
    contracts::{FencingGeneration, Sha256Digest, UtcTimestamp},
    lease::{ClockSample, ServiceClockGeneration},
    process_supervisor::{
        ProcessBirthEvidence as SupervisorBirthEvidence, ProcessObservationKind,
        TrustedProcessObservation,
    },
};

#[allow(unused_imports)]
use super::super::StoreError;
use super::ProcessBirthEvidence;
pub(in crate::automation::store) enum RecoveryProofKind {
    Live,
    Absent,
    Terminated,
}
pub(in crate::automation::store) struct RecoveryProofTarget {
    lease_id: String,
    session_id: String,
    process_id: String,
    execution_request_id: String,
    origin_service_generation: ServiceClockGeneration,
    resolver_service_generation: ServiceClockGeneration,
    resolver_boot_identity: String,
    predecessor_lease_version: u64,
    predecessor_session_version: u64,
    predecessor_process_version: u64,
    observed_fencing_generation: FencingGeneration,
    process_birth_evidence: ProcessBirthEvidence,
    session_binding_digest: Option<Sha256Digest>,
    kind: RecoveryProofKind,
}
impl RecoveryProofTarget {
    #[allow(clippy::too_many_arguments)]
    pub(in crate::automation::store) fn new(
        lease_id: String,
        session_id: String,
        process_id: String,
        execution_request_id: String,
        origin_service_generation: ServiceClockGeneration,
        resolver_service_generation: ServiceClockGeneration,
        resolver_boot_identity: String,
        predecessor_lease_version: u64,
        predecessor_session_version: u64,
        predecessor_process_version: u64,
        observed_fencing_generation: FencingGeneration,
        process_birth_evidence: ProcessBirthEvidence,
        session_binding_digest: Option<Sha256Digest>,
        kind: RecoveryProofKind,
    ) -> Self {
        Self {
            lease_id,
            session_id,
            process_id,
            execution_request_id,
            origin_service_generation,
            resolver_service_generation,
            resolver_boot_identity,
            predecessor_lease_version,
            predecessor_session_version,
            predecessor_process_version,
            observed_fencing_generation,
            process_birth_evidence,
            session_binding_digest,
            kind,
        }
    }

    pub(in crate::automation::store) fn with_kind(mut self, kind: RecoveryProofKind) -> Self {
        self.kind = kind;
        self
    }

    pub(in crate::automation::store) fn supervisor_birth(
        &self,
    ) -> Result<SupervisorBirthEvidence, StoreError> {
        SupervisorBirthEvidence::new(
            self.process_birth_evidence.pid(),
            self.process_birth_evidence.boot_identity().to_owned(),
            self.process_birth_evidence.start_ticks(),
            self.process_birth_evidence.executable_digest(),
            self.process_birth_evidence.executable_device(),
            self.process_birth_evidence.executable_inode(),
            self.process_birth_evidence.cgroup_digest(),
        )
        .map_err(|_| StoreError::IntegrityCheckFailed)
    }
}
impl RecoveryProofKind {
    fn as_str(&self) -> &'static str {
        match self {
            Self::Live => "LIVE",
            Self::Absent => "ABSENT",
            Self::Terminated => "TERMINATED",
        }
    }
}
pub(in crate::automation::store) struct RecoveryInspectionProof {
    lease_id: String,
    session_id: String,
    process_id: String,
    execution_request_id: String,
    origin_service_generation: ServiceClockGeneration,
    resolver_service_generation: ServiceClockGeneration,
    resolver_boot_identity: String,
    predecessor_lease_version: u64,
    predecessor_session_version: u64,
    predecessor_process_version: u64,
    observed_fencing_generation: FencingGeneration,
    stable_timestamp: UtcTimestamp,
    monotonic_nanos: u128,
    process_birth_evidence: ProcessBirthEvidence,
    session_binding_digest: Option<Sha256Digest>,
    exit_code: Option<i32>,
    kind: RecoveryProofKind,
}
impl RecoveryInspectionProof {
    #[allow(clippy::too_many_lines)]
    pub(in crate::automation::store) fn from_supervisor_observation(
        target: RecoveryProofTarget,
        observation: TrustedProcessObservation,
        now: &ClockSample,
    ) -> Result<Self, StoreError> {
        if now.service_generation() != target.resolver_service_generation {
            return Err(StoreError::ConcurrentMutation);
        }
        let (observed_birth, observed_kind) = observation.into_parts();
        let birth = &target.process_birth_evidence;
        if observed_birth.pid() != birth.pid()
            || observed_birth.boot_identity() != birth.boot_identity()
            || observed_birth.start_ticks() != birth.start_ticks()
            || observed_birth.executable_digest() != birth.executable_digest()
            || observed_birth.executable_device() != birth.executable_device()
            || observed_birth.executable_inode() != birth.executable_inode()
            || observed_birth.cgroup_digest() != birth.cgroup_digest()
        {
            return Err(StoreError::IntegrityCheckFailed);
        }

        let observation_matches = match target.kind {
            RecoveryProofKind::Live => observed_kind == ProcessObservationKind::Live,
            RecoveryProofKind::Absent => observed_kind == ProcessObservationKind::Absent,
            RecoveryProofKind::Terminated => {
                matches!(
                    observed_kind,
                    ProcessObservationKind::Absent | ProcessObservationKind::Terminated
                )
            }
        };
        if !observation_matches {
            return Err(StoreError::IntegrityCheckFailed);
        }

        Ok(Self {
            lease_id: target.lease_id,
            session_id: target.session_id,
            process_id: target.process_id,
            execution_request_id: target.execution_request_id,
            origin_service_generation: target.origin_service_generation,
            resolver_service_generation: target.resolver_service_generation,
            resolver_boot_identity: target.resolver_boot_identity,
            predecessor_lease_version: target.predecessor_lease_version,
            predecessor_session_version: target.predecessor_session_version,
            predecessor_process_version: target.predecessor_process_version,
            observed_fencing_generation: target.observed_fencing_generation,
            stable_timestamp: now.wall().clone(),
            monotonic_nanos: now.monotonic().as_nanoseconds(),
            process_birth_evidence: target.process_birth_evidence,
            session_binding_digest: target.session_binding_digest,
            exit_code: None,
            kind: target.kind,
        })
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments, clippy::similar_names)]
    pub(in crate::automation::store) fn test_new(
        lease_id: String,
        session_id: String,
        process_id: String,
        execution_request_id: String,
        origin_service_generation: ServiceClockGeneration,
        resolver_service_generation: ServiceClockGeneration,
        resolver_boot_identity: String,
        predecessor_lease_version: u64,
        predecessor_session_version: u64,
        predecessor_process_version: u64,
        observed_fencing_generation: FencingGeneration,
        stable_timestamp: UtcTimestamp,
        monotonic_nanos: u128,
        process_birth_evidence: ProcessBirthEvidence,
        session_binding_digest: Option<Sha256Digest>,
        exit_code: Option<i32>,
        kind: RecoveryProofKind,
    ) -> Result<Self, StoreError> {
        if predecessor_lease_version == 0 {
            return Err(StoreError::InvalidRequest);
        }
        if predecessor_session_version == 0 {
            return Err(StoreError::InvalidRequest);
        }
        if predecessor_process_version == 0 {
            return Err(StoreError::InvalidRequest);
        }

        let origin_seq = origin_service_generation.get();
        let resolver_seq = resolver_service_generation.get();
        if resolver_seq <= origin_seq {
            return Err(StoreError::InvalidRequest);
        }

        match kind {
            RecoveryProofKind::Terminated => {}
            RecoveryProofKind::Live | RecoveryProofKind::Absent => {
                if exit_code.is_some() {
                    return Err(StoreError::InvalidRequest);
                }
            }
        }

        Ok(Self {
            lease_id,
            session_id,
            process_id,
            execution_request_id,
            origin_service_generation,
            resolver_service_generation,
            resolver_boot_identity,
            predecessor_lease_version,
            predecessor_session_version,
            predecessor_process_version,
            observed_fencing_generation,
            stable_timestamp,
            monotonic_nanos,
            process_birth_evidence,
            session_binding_digest,
            exit_code,
            kind,
        })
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

    pub(in crate::automation::store) fn origin_service_generation(&self) -> ServiceClockGeneration {
        self.origin_service_generation
    }

    pub(in crate::automation::store) fn resolver_service_generation(
        &self,
    ) -> ServiceClockGeneration {
        self.resolver_service_generation
    }

    pub(in crate::automation::store) fn resolver_boot_identity(&self) -> &str {
        &self.resolver_boot_identity
    }

    pub(in crate::automation::store) fn predecessor_lease_version(&self) -> u64 {
        self.predecessor_lease_version
    }

    pub(in crate::automation::store) fn predecessor_session_version(&self) -> u64 {
        self.predecessor_session_version
    }

    pub(in crate::automation::store) fn predecessor_process_version(&self) -> u64 {
        self.predecessor_process_version
    }

    pub(in crate::automation::store) fn observed_fencing_generation(&self) -> FencingGeneration {
        self.observed_fencing_generation
    }

    pub(in crate::automation::store) fn stable_timestamp(&self) -> UtcTimestamp {
        self.stable_timestamp.clone()
    }

    pub(in crate::automation::store) fn monotonic_nanos(&self) -> u128 {
        self.monotonic_nanos
    }

    pub(in crate::automation::store) fn process_birth_evidence(&self) -> &ProcessBirthEvidence {
        &self.process_birth_evidence
    }

    pub(in crate::automation::store) fn session_binding_digest(&self) -> Option<Sha256Digest> {
        self.session_binding_digest
    }

    pub(in crate::automation::store) fn exit_code(&self) -> Option<i32> {
        self.exit_code
    }

    pub(in crate::automation::store) fn is_live(&self) -> bool {
        matches!(self.kind, RecoveryProofKind::Live)
    }

    pub(in crate::automation::store) fn is_absent(&self) -> bool {
        matches!(self.kind, RecoveryProofKind::Absent)
    }

    pub(in crate::automation::store) fn is_terminated(&self) -> bool {
        matches!(self.kind, RecoveryProofKind::Terminated)
    }
}

pub(in crate::automation::store) enum CommittedProcessRecovery {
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

impl CommittedProcessRecovery {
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

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    fn birth_evidence() -> ProcessBirthEvidence {
        use crate::automation::store::ServiceStartEvidence;
        let service_start = ServiceStartEvidence::new("11111111-1111-4111-8111-111111111111")
            .expect("valid boot uuid");
        ProcessBirthEvidence::new(
            1000,
            &service_start,
            5000,
            Sha256Digest::hash(b"executable"),
            2049,
            999_999,
            Sha256Digest::hash(b"cgroup"),
        )
        .expect("valid birth evidence")
    }

    fn timestamp() -> UtcTimestamp {
        UtcTimestamp::parse("2026-01-01T00:00:00Z").expect("valid timestamp")
    }

    #[test]
    fn test_recovery_proof_live() {
        let birth = birth_evidence();
        let origin = ServiceClockGeneration::from_value(100);
        let resolver = ServiceClockGeneration::from_value(200);
        let fencing = FencingGeneration::from_value(42).expect("valid fencing generation");

        let proof = RecoveryInspectionProof::test_new(
            "lease-1".to_string(),
            "session-1".to_string(),
            "process-1".to_string(),
            "exec-1".to_string(),
            origin,
            resolver,
            "boot-identity".to_string(),
            5,
            10,
            15,
            fencing,
            timestamp(),
            1_000_000_000_000u128,
            birth,
            Some(Sha256Digest::hash(b"session-binding")),
            None,
            RecoveryProofKind::Live,
        );

        assert!(proof.is_ok());
        let p = proof.expect("proof should succeed");
        assert!(p.is_live());
        assert!(!p.is_absent());
        assert!(!p.is_terminated());
        assert_eq!(p.lease_id(), "lease-1");
        assert_eq!(p.predecessor_lease_version(), 5);
        assert_eq!(p.exit_code(), None);
    }

    #[test]
    fn test_recovery_proof_absent() {
        let birth = birth_evidence();
        let origin = ServiceClockGeneration::from_value(100);
        let resolver = ServiceClockGeneration::from_value(200);
        let fencing = FencingGeneration::from_value(42).expect("valid fencing generation");

        let proof = RecoveryInspectionProof::test_new(
            "lease-2".to_string(),
            "session-2".to_string(),
            "process-2".to_string(),
            "exec-2".to_string(),
            origin,
            resolver,
            "boot-identity".to_string(),
            5,
            10,
            15,
            fencing,
            timestamp(),
            1_000_000_000_000u128,
            birth,
            None,
            None,
            RecoveryProofKind::Absent,
        );

        assert!(proof.is_ok());
        let p = proof.expect("proof should succeed");
        assert!(!p.is_live());
        assert!(p.is_absent());
        assert!(!p.is_terminated());
        assert_eq!(p.session_binding_digest(), None);
    }

    #[test]
    fn test_recovery_proof_terminated() {
        let birth = birth_evidence();
        let origin = ServiceClockGeneration::from_value(100);
        let resolver = ServiceClockGeneration::from_value(200);
        let fencing = FencingGeneration::from_value(42).expect("valid fencing generation");

        let proof = RecoveryInspectionProof::test_new(
            "lease-3".to_string(),
            "session-3".to_string(),
            "process-3".to_string(),
            "exec-3".to_string(),
            origin,
            resolver,
            "boot-identity".to_string(),
            5,
            10,
            15,
            fencing,
            timestamp(),
            1_000_000_000_000u128,
            birth,
            Some(Sha256Digest::hash(b"session-binding")),
            Some(42),
            RecoveryProofKind::Terminated,
        );

        assert!(proof.is_ok());
        let p = proof.expect("proof should succeed");
        assert!(!p.is_live());
        assert!(!p.is_absent());
        assert!(p.is_terminated());
        assert_eq!(p.exit_code(), Some(42));
    }

    #[test]
    fn test_recovery_proof_zero_lease_version() {
        let birth = birth_evidence();
        let origin = ServiceClockGeneration::from_value(100);
        let resolver = ServiceClockGeneration::from_value(200);
        let fencing = FencingGeneration::from_value(42).expect("valid fencing generation");

        let proof = RecoveryInspectionProof::test_new(
            "lease-1".to_string(),
            "session-1".to_string(),
            "process-1".to_string(),
            "exec-1".to_string(),
            origin,
            resolver,
            "boot-identity".to_string(),
            0,
            10,
            15,
            fencing,
            timestamp(),
            1_000_000_000_000u128,
            birth,
            None,
            None,
            RecoveryProofKind::Live,
        );

        assert!(proof.is_err());
    }

    #[test]
    fn test_recovery_proof_zero_session_version() {
        let birth = birth_evidence();
        let origin = ServiceClockGeneration::from_value(100);
        let resolver = ServiceClockGeneration::from_value(200);
        let fencing = FencingGeneration::from_value(42).expect("valid fencing generation");

        let proof = RecoveryInspectionProof::test_new(
            "lease-1".to_string(),
            "session-1".to_string(),
            "process-1".to_string(),
            "exec-1".to_string(),
            origin,
            resolver,
            "boot-identity".to_string(),
            5,
            0,
            15,
            fencing,
            timestamp(),
            1_000_000_000_000u128,
            birth,
            None,
            None,
            RecoveryProofKind::Live,
        );

        assert!(proof.is_err());
    }

    #[test]
    fn test_recovery_proof_zero_process_version() {
        let birth = birth_evidence();
        let origin = ServiceClockGeneration::from_value(100);
        let resolver = ServiceClockGeneration::from_value(200);
        let fencing = FencingGeneration::from_value(42).expect("valid fencing generation");

        let proof = RecoveryInspectionProof::test_new(
            "lease-1".to_string(),
            "session-1".to_string(),
            "process-1".to_string(),
            "exec-1".to_string(),
            origin,
            resolver,
            "boot-identity".to_string(),
            5,
            10,
            0,
            fencing,
            timestamp(),
            1_000_000_000_000u128,
            birth,
            None,
            None,
            RecoveryProofKind::Live,
        );

        assert!(proof.is_err());
    }

    #[test]
    fn test_recovery_proof_resolver_generation_not_greater() {
        let birth = birth_evidence();
        let origin = ServiceClockGeneration::from_value(200);
        let resolver = ServiceClockGeneration::from_value(200);
        let fencing = FencingGeneration::from_value(42).expect("valid fencing generation");

        let proof = RecoveryInspectionProof::test_new(
            "lease-1".to_string(),
            "session-1".to_string(),
            "process-1".to_string(),
            "exec-1".to_string(),
            origin,
            resolver,
            "boot-identity".to_string(),
            5,
            10,
            15,
            fencing,
            timestamp(),
            1_000_000_000_000u128,
            birth,
            None,
            None,
            RecoveryProofKind::Live,
        );

        assert!(proof.is_err());
    }

    #[test]
    fn test_recovery_proof_terminated_allows_missing_exit_code() {
        let birth = birth_evidence();
        let origin = ServiceClockGeneration::from_value(100);
        let resolver = ServiceClockGeneration::from_value(200);
        let fencing = FencingGeneration::from_value(42).expect("valid fencing generation");

        let proof = RecoveryInspectionProof::test_new(
            "lease-1".to_string(),
            "session-1".to_string(),
            "process-1".to_string(),
            "exec-1".to_string(),
            origin,
            resolver,
            "boot-identity".to_string(),
            5,
            10,
            15,
            fencing,
            timestamp(),
            1_000_000_000_000u128,
            birth,
            None,
            None,
            RecoveryProofKind::Terminated,
        );

        assert!(proof.is_ok());
        let p = proof.expect("proof should succeed");
        assert!(p.is_terminated());
        assert_eq!(p.exit_code(), None);
    }

    #[test]
    fn test_recovery_proof_live_forbids_exit_code() {
        let birth = birth_evidence();
        let origin = ServiceClockGeneration::from_value(100);
        let resolver = ServiceClockGeneration::from_value(200);
        let fencing = FencingGeneration::from_value(42).expect("valid fencing generation");

        let proof = RecoveryInspectionProof::test_new(
            "lease-1".to_string(),
            "session-1".to_string(),
            "process-1".to_string(),
            "exec-1".to_string(),
            origin,
            resolver,
            "boot-identity".to_string(),
            5,
            10,
            15,
            fencing,
            timestamp(),
            1_000_000_000_000u128,
            birth,
            None,
            Some(42),
            RecoveryProofKind::Live,
        );

        assert!(proof.is_err());
    }

    #[test]
    fn test_recovery_proof_absent_forbids_exit_code() {
        let birth = birth_evidence();
        let origin = ServiceClockGeneration::from_value(100);
        let resolver = ServiceClockGeneration::from_value(200);
        let fencing = FencingGeneration::from_value(42).expect("valid fencing generation");

        let proof = RecoveryInspectionProof::test_new(
            "lease-1".to_string(),
            "session-1".to_string(),
            "process-1".to_string(),
            "exec-1".to_string(),
            origin,
            resolver,
            "boot-identity".to_string(),
            5,
            10,
            15,
            fencing,
            timestamp(),
            1_000_000_000_000u128,
            birth,
            None,
            Some(1),
            RecoveryProofKind::Absent,
        );

        assert!(proof.is_err());
    }
}
