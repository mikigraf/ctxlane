//! Opaque readiness evidence binding, clock validation, and execution admission.

use super::contracts::{
    AgentRole, CallerSubject, HostIdentity, ProfileRef, ProfileUid, Provider, RunId, Sha256Digest,
    UtcTimestamp, WorkOrderId,
};
use super::lease::{ClockSample, MonotonicMoment, ServiceClockGeneration};
use crate::model::InstallationUid;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ReadinessEvidenceError {
    UnsupportedPlatform,
    InvalidEvidence,
    BindingMismatch,
    Expired,
    ClockRegression,
}

#[derive(Clone, Eq, PartialEq)]
pub(crate) struct ReadinessBinding {
    installation_uid: InstallationUid,
    profile_uid: ProfileUid,
    profile_ref: ProfileRef,
    provider: Provider,
    config_digest: Sha256Digest,
    policy_digest: Sha256Digest,
    authority_epoch_digest: Sha256Digest,
    execution_epoch_digest: Sha256Digest,
    caller_subject: CallerSubject,
    host_identity: HostIdentity,
    work_order_id: WorkOrderId,
    run_id: RunId,
    role: AgentRole,
    service_generation: ServiceClockGeneration,
}

impl ReadinessBinding {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        installation_uid: InstallationUid,
        profile_uid: ProfileUid,
        profile_ref: ProfileRef,
        provider: Provider,
        config_digest: Sha256Digest,
        policy_digest: Sha256Digest,
        authority_epoch_digest: Sha256Digest,
        execution_epoch_digest: Sha256Digest,
        caller_subject: CallerSubject,
        host_identity: HostIdentity,
        work_order_id: WorkOrderId,
        run_id: RunId,
        role: AgentRole,
        service_generation: ServiceClockGeneration,
    ) -> Result<Self, ReadinessEvidenceError> {
        if service_generation.get() == 0 {
            return Err(ReadinessEvidenceError::InvalidEvidence);
        }
        if profile_ref.provider() != provider {
            return Err(ReadinessEvidenceError::BindingMismatch);
        }
        Ok(Self {
            installation_uid,
            profile_uid,
            profile_ref,
            provider,
            config_digest,
            policy_digest,
            authority_epoch_digest,
            execution_epoch_digest,
            caller_subject,
            host_identity,
            work_order_id,
            run_id,
            role,
            service_generation,
        })
    }

    fn installation_uid(&self) -> &InstallationUid {
        &self.installation_uid
    }

    fn profile_uid(&self) -> &ProfileUid {
        &self.profile_uid
    }

    fn profile_ref(&self) -> &ProfileRef {
        &self.profile_ref
    }

    fn provider(&self) -> Provider {
        self.provider
    }

    fn config_digest(&self) -> &Sha256Digest {
        &self.config_digest
    }

    fn policy_digest(&self) -> &Sha256Digest {
        &self.policy_digest
    }

    fn authority_epoch_digest(&self) -> &Sha256Digest {
        &self.authority_epoch_digest
    }

    fn execution_epoch_digest(&self) -> &Sha256Digest {
        &self.execution_epoch_digest
    }

    fn caller_subject(&self) -> &CallerSubject {
        &self.caller_subject
    }

    fn host_identity(&self) -> &HostIdentity {
        &self.host_identity
    }

    fn work_order_id(&self) -> &WorkOrderId {
        &self.work_order_id
    }

    fn run_id(&self) -> &RunId {
        &self.run_id
    }

    fn role(&self) -> AgentRole {
        self.role
    }

    fn service_generation(&self) -> ServiceClockGeneration {
        self.service_generation
    }
}

struct Seal;

pub(crate) struct VerifiedReadiness {
    binding: ReadinessBinding,
    checked_at: UtcTimestamp,
    valid_until: UtcTimestamp,
    checked_monotonic: MonotonicMoment,
    valid_until_monotonic: MonotonicMoment,
    _seal: Seal,
}

impl VerifiedReadiness {
    fn mint(
        binding: ReadinessBinding,
        checked_at: UtcTimestamp,
        valid_until: UtcTimestamp,
        checked_monotonic: MonotonicMoment,
        valid_until_monotonic: MonotonicMoment,
    ) -> Result<Self, ReadinessEvidenceError> {
        if !checked_at.is_before(&valid_until) {
            return Err(ReadinessEvidenceError::Expired);
        }
        if checked_monotonic.as_nanoseconds() == 0 {
            return Err(ReadinessEvidenceError::InvalidEvidence);
        }
        if checked_monotonic >= valid_until_monotonic {
            return Err(ReadinessEvidenceError::InvalidEvidence);
        }
        Ok(Self {
            binding,
            checked_at,
            valid_until,
            checked_monotonic,
            valid_until_monotonic,
            _seal: Seal,
        })
    }

    pub(crate) fn prepare_execution(
        &self,
        current: &ReadinessBinding,
        sample: &ClockSample,
    ) -> Result<PreparedExecution, ReadinessEvidenceError> {
        let qualification = current_platform_qualification();
        self.validate_execution(current, sample, qualification)
    }

    fn validate_execution(
        &self,
        current: &ReadinessBinding,
        sample: &ClockSample,
        qualification: PlatformQualification,
    ) -> Result<PreparedExecution, ReadinessEvidenceError> {
        match qualification {
            PlatformQualification::Unsupported => Err(ReadinessEvidenceError::UnsupportedPlatform),
            PlatformQualification::Supported => {
                if &self.binding != current {
                    return Err(ReadinessEvidenceError::BindingMismatch);
                }

                if sample.service_generation().get() == 0
                    || current.service_generation().get() == 0
                    || self.binding.service_generation().get() == 0
                    || sample.service_generation() != self.binding.service_generation()
                    || current.service_generation() != self.binding.service_generation()
                {
                    return Err(ReadinessEvidenceError::InvalidEvidence);
                }

                if sample.monotonic() < self.checked_monotonic {
                    return Err(ReadinessEvidenceError::ClockRegression);
                }
                if sample.monotonic() >= self.valid_until_monotonic {
                    return Err(ReadinessEvidenceError::Expired);
                }

                if sample.wall().is_before(&self.checked_at) {
                    return Err(ReadinessEvidenceError::ClockRegression);
                }
                if !sample.wall().is_before(&self.valid_until) {
                    return Err(ReadinessEvidenceError::Expired);
                }

                let service_generation = self.binding.service_generation();
                Ok(PreparedExecution {
                    binding: self.binding.clone(),
                    validated_monotonic: sample.monotonic(),
                    service_generation,
                    _seal: Seal,
                })
            }
        }
    }

    #[cfg(test)]
    fn test_mint(
        binding: ReadinessBinding,
        checked_at: UtcTimestamp,
        valid_until: UtcTimestamp,
        checked_monotonic: MonotonicMoment,
        valid_until_monotonic: MonotonicMoment,
    ) -> Result<Self, ReadinessEvidenceError> {
        Self::mint(
            binding,
            checked_at,
            valid_until,
            checked_monotonic,
            valid_until_monotonic,
        )
    }
}

impl std::fmt::Debug for VerifiedReadiness {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("VerifiedReadiness([redacted])")
    }
}

pub(crate) struct PreparedExecution {
    binding: ReadinessBinding,
    validated_monotonic: MonotonicMoment,
    service_generation: ServiceClockGeneration,
    _seal: Seal,
}

impl PreparedExecution {
    pub(crate) fn installation_uid(&self) -> &InstallationUid {
        self.binding.installation_uid()
    }

    pub(crate) fn profile_uid(&self) -> &ProfileUid {
        self.binding.profile_uid()
    }

    pub(crate) fn profile_ref(&self) -> &ProfileRef {
        self.binding.profile_ref()
    }

    pub(crate) fn provider(&self) -> Provider {
        self.binding.provider()
    }

    pub(crate) fn config_digest(&self) -> &Sha256Digest {
        self.binding.config_digest()
    }

    pub(crate) fn policy_digest(&self) -> &Sha256Digest {
        self.binding.policy_digest()
    }

    pub(crate) fn authority_epoch_digest(&self) -> &Sha256Digest {
        self.binding.authority_epoch_digest()
    }

    pub(crate) fn execution_epoch_digest(&self) -> &Sha256Digest {
        self.binding.execution_epoch_digest()
    }

    pub(crate) fn caller_subject(&self) -> &CallerSubject {
        self.binding.caller_subject()
    }

    pub(crate) fn host_identity(&self) -> &HostIdentity {
        self.binding.host_identity()
    }

    pub(crate) fn work_order_id(&self) -> &WorkOrderId {
        self.binding.work_order_id()
    }

    pub(crate) fn run_id(&self) -> &RunId {
        self.binding.run_id()
    }

    pub(crate) fn role(&self) -> AgentRole {
        self.binding.role()
    }

    pub(crate) fn validated_monotonic(&self) -> &MonotonicMoment {
        &self.validated_monotonic
    }

    pub(crate) fn service_generation(&self) -> ServiceClockGeneration {
        self.service_generation
    }
}

impl std::fmt::Debug for PreparedExecution {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PreparedExecution([redacted])")
    }
}

#[derive(Clone, Copy)]
enum PlatformQualification {
    Supported,
    Unsupported,
}

impl PlatformQualification {
    const fn current() -> Self {
        #[cfg(target_os = "linux")]
        {
            Self::Supported
        }
        #[cfg(not(target_os = "linux"))]
        {
            Self::Unsupported
        }
    }
}

fn current_platform_qualification() -> PlatformQualification {
    PlatformQualification::current()
}

#[cfg(test)]
mod tests {
    use super::{
        PlatformQualification, ReadinessBinding, ReadinessEvidenceError, VerifiedReadiness,
    };
    use crate::{
        automation::{
            contracts::{
                AgentRole, CallerSubject, HostIdentity, ProfileRef, ProfileUid, Provider, RunId,
                Sha256Digest, UtcTimestamp, WorkOrderId,
            },
            lease::{ClockSample, MonotonicMoment, ServiceClockGeneration},
        },
        model::InstallationUid,
    };

    fn binding() -> ReadinessBinding {
        ReadinessBinding::new(
            InstallationUid::parse("installation_01ARZ3NDEKTSV4RRFFQ69G5FAV")
                .unwrap_or_else(|_| panic!("installation")),
            ProfileUid::parse("profile_01ARZ3NDEKTSV4RRFFQ69G5FAV")
                .unwrap_or_else(|_| panic!("profile")),
            ProfileRef::parse("claude:default").unwrap_or_else(|_| panic!("profile reference")),
            Provider::Claude,
            Sha256Digest::hash("config"),
            Sha256Digest::hash("policy"),
            Sha256Digest::hash("authority"),
            Sha256Digest::hash("execution"),
            CallerSubject::parse("caller:test").unwrap_or_else(|_| panic!("caller")),
            HostIdentity::parse("host:test").unwrap_or_else(|_| panic!("host")),
            WorkOrderId::parse("wo-test").unwrap_or_else(|_| panic!("work order")),
            RunId::parse("run-test").unwrap_or_else(|_| panic!("run")),
            AgentRole::Implementer,
            ServiceClockGeneration::from_value(1),
        )
        .unwrap_or_else(|_| panic!("binding"))
    }

    fn timestamp(value: &str) -> UtcTimestamp {
        UtcTimestamp::parse(value).unwrap_or_else(|_| panic!("timestamp"))
    }

    fn sample(wall: &str, monotonic: u128) -> ClockSample {
        ClockSample::new(
            timestamp(wall),
            MonotonicMoment::from_nanoseconds(monotonic),
            ServiceClockGeneration::from_value(1),
        )
    }

    fn readiness(binding: ReadinessBinding) -> VerifiedReadiness {
        VerifiedReadiness::test_mint(
            binding,
            timestamp("2026-01-01T00:00:00Z"),
            timestamp("2026-01-01T00:01:00Z"),
            MonotonicMoment::from_nanoseconds(100),
            MonotonicMoment::from_nanoseconds(200),
        )
        .unwrap_or_else(|_| panic!("readiness"))
    }

    fn assert_binding_mismatch(current: &ReadinessBinding) {
        let result = readiness(binding()).validate_execution(
            current,
            &sample("2026-01-01T00:00:30Z", 150),
            PlatformQualification::Supported,
        );
        assert!(matches!(
            result,
            Err(ReadinessEvidenceError::BindingMismatch)
        ));
    }

    #[test]
    fn mint_accepts_ordered_wall_and_monotonic_bounds() {
        let readiness = VerifiedReadiness::test_mint(
            binding(),
            timestamp("2026-01-01T00:00:00Z"),
            timestamp("2026-01-01T00:01:00Z"),
            MonotonicMoment::from_nanoseconds(1),
            MonotonicMoment::from_nanoseconds(2),
        );
        assert!(readiness.is_ok());
    }

    #[test]
    fn mint_rejects_zero_or_non_increasing_monotonic_bounds() {
        let result = VerifiedReadiness::test_mint(
            binding(),
            timestamp("2026-01-01T00:00:00Z"),
            timestamp("2026-01-01T00:01:00Z"),
            MonotonicMoment::from_nanoseconds(0),
            MonotonicMoment::from_nanoseconds(2),
        );
        assert!(matches!(
            result,
            Err(ReadinessEvidenceError::InvalidEvidence)
        ));

        let result = VerifiedReadiness::test_mint(
            binding(),
            timestamp("2026-01-01T00:00:00Z"),
            timestamp("2026-01-01T00:01:00Z"),
            MonotonicMoment::from_nanoseconds(2),
            MonotonicMoment::from_nanoseconds(2),
        );
        assert!(matches!(
            result,
            Err(ReadinessEvidenceError::InvalidEvidence)
        ));
    }

    #[test]
    fn binding_mismatch_covers_every_identity_and_digest_component() {
        macro_rules! mismatch {
            ($field:ident, $value:expr) => {
                let mut current = binding();
                current.$field = $value;
                assert_binding_mismatch(&current);
            };
        }

        mismatch!(
            installation_uid,
            InstallationUid::parse("installation_01ARZ3NDEKTSV4RRFFQ69G5FAW")
                .unwrap_or_else(|_| panic!("installation"))
        );
        mismatch!(
            profile_uid,
            ProfileUid::parse("profile_01ARZ3NDEKTSV4RRFFQ69G5FAW")
                .unwrap_or_else(|_| panic!("profile"))
        );
        mismatch!(
            profile_ref,
            ProfileRef::parse("claude:alternate").unwrap_or_else(|_| panic!("profile reference"))
        );
        mismatch!(provider, Provider::Codex);
        mismatch!(config_digest, Sha256Digest::hash("alternate-config-digest"));
        mismatch!(policy_digest, Sha256Digest::hash("alternate-policy-digest"));
        mismatch!(
            authority_epoch_digest,
            Sha256Digest::hash("alternate-authority-digest")
        );
        mismatch!(
            execution_epoch_digest,
            Sha256Digest::hash("alternate-execution-digest")
        );
        mismatch!(
            caller_subject,
            CallerSubject::parse("caller:alternate").unwrap_or_else(|_| panic!("caller"))
        );
        mismatch!(
            host_identity,
            HostIdentity::parse("host:alternate").unwrap_or_else(|_| panic!("host"))
        );
        mismatch!(
            work_order_id,
            WorkOrderId::parse("wo-alternate").unwrap_or_else(|_| panic!("work order"))
        );
        mismatch!(
            run_id,
            RunId::parse("run-alternate").unwrap_or_else(|_| panic!("run"))
        );
        mismatch!(role, AgentRole::LocalReviewer);
    }

    #[test]
    fn revalidation_accepts_current_sample_and_preserves_binding() {
        let binding = binding();
        let readiness = readiness(binding.clone());
        let prepared = readiness
            .validate_execution(
                &binding,
                &sample("2026-01-01T00:00:30Z", 150),
                PlatformQualification::Supported,
            )
            .unwrap_or_else(|_| panic!("prepared execution"));

        assert_eq!(prepared.installation_uid(), binding.installation_uid());
        assert_eq!(prepared.profile_uid(), binding.profile_uid());
        assert_eq!(prepared.profile_ref(), binding.profile_ref());
        assert_eq!(prepared.provider(), binding.provider());
        assert_eq!(prepared.config_digest(), binding.config_digest());
        assert_eq!(prepared.policy_digest(), binding.policy_digest());
        assert_eq!(
            prepared.authority_epoch_digest(),
            binding.authority_epoch_digest()
        );
        assert_eq!(
            prepared.execution_epoch_digest(),
            binding.execution_epoch_digest()
        );
        assert_eq!(prepared.caller_subject(), binding.caller_subject());
        assert_eq!(prepared.host_identity(), binding.host_identity());
        assert_eq!(prepared.work_order_id(), binding.work_order_id());
        assert_eq!(prepared.run_id(), binding.run_id());
        assert_eq!(prepared.role(), binding.role());
        assert_eq!(
            prepared.validated_monotonic(),
            &MonotonicMoment::from_nanoseconds(150)
        );
        assert_eq!(prepared.service_generation(), binding.service_generation());
    }

    #[test]
    fn revalidation_rejects_monotonic_regression_and_expiry() {
        let binding = binding();
        let readiness = readiness(binding.clone());

        let result = readiness.validate_execution(
            &binding,
            &sample("2026-01-01T00:00:30Z", 99),
            PlatformQualification::Supported,
        );
        assert!(matches!(
            result,
            Err(ReadinessEvidenceError::ClockRegression)
        ));

        let result = readiness.validate_execution(
            &binding,
            &sample("2026-01-01T00:00:30Z", 200),
            PlatformQualification::Supported,
        );
        assert!(matches!(result, Err(ReadinessEvidenceError::Expired)));
    }

    #[test]
    fn revalidation_rejects_wall_regression_and_expiry() {
        let binding = binding();
        let readiness = readiness(binding.clone());

        let result = readiness.validate_execution(
            &binding,
            &sample("2025-12-31T23:59:59Z", 150),
            PlatformQualification::Supported,
        );
        assert!(matches!(
            result,
            Err(ReadinessEvidenceError::ClockRegression)
        ));

        let result = readiness.validate_execution(
            &binding,
            &sample("2026-01-01T00:01:00Z", 150),
            PlatformQualification::Supported,
        );
        assert!(matches!(result, Err(ReadinessEvidenceError::Expired)));
    }

    #[test]
    fn revalidation_accepts_the_checked_at_boundaries() {
        let binding = binding();
        let result = readiness(binding.clone()).validate_execution(
            &binding,
            &sample("2026-01-01T00:00:00Z", 100),
            PlatformQualification::Supported,
        );
        assert!(result.is_ok());
    }

    #[test]
    fn invalid_clock_generation_fails_closed() {
        let binding = binding();
        let readiness = readiness(binding.clone());
        let result = readiness.validate_execution(
            &binding,
            &ClockSample::new(
                timestamp("2026-01-01T00:00:30Z"),
                MonotonicMoment::from_nanoseconds(150),
                ServiceClockGeneration::from_value(0),
            ),
            PlatformQualification::Supported,
        );
        assert!(matches!(
            result,
            Err(ReadinessEvidenceError::InvalidEvidence)
        ));
    }

    #[test]
    fn unsupported_platform_fails_closed() {
        let binding = binding();
        let result = readiness(binding.clone()).validate_execution(
            &binding,
            &sample("2026-01-01T00:00:30Z", 150),
            PlatformQualification::Unsupported,
        );
        assert!(matches!(
            result,
            Err(ReadinessEvidenceError::UnsupportedPlatform)
        ));
    }

    #[test]
    fn debug_output_redacts_readiness_and_prepared_execution() {
        let mut binding = binding();
        binding.caller_subject =
            CallerSubject::parse("caller:debug-secret-caller").unwrap_or_else(|_| panic!("caller"));
        binding.host_identity =
            HostIdentity::parse("host:debug-secret-host").unwrap_or_else(|_| panic!("host"));
        binding.work_order_id =
            WorkOrderId::parse("wo-debug-secret").unwrap_or_else(|_| panic!("work order"));
        binding.run_id = RunId::parse("run-debug-secret").unwrap_or_else(|_| panic!("run"));
        binding.config_digest = Sha256Digest::hash("debug-secret-digest");

        let readiness = readiness(binding.clone());
        let debug = format!("{readiness:?}");
        assert_eq!(debug, "VerifiedReadiness([redacted])");
        assert!(!debug.contains("debug-secret"));

        let prepared = readiness
            .validate_execution(
                &binding,
                &sample("2026-01-01T00:00:30Z", 150),
                PlatformQualification::Supported,
            )
            .unwrap_or_else(|_| panic!("prepared execution"));
        let debug = format!("{prepared:?}");
        assert_eq!(debug, "PreparedExecution([redacted])");
        assert!(!debug.contains("debug-secret"));
    }
}
