//! Fixed, credential-free fake harness boundary for execution qualification.
//!
//! This module deliberately stops at an in-process session handoff. It does
//! not spawn, open files, connect to a provider, or accept executable/path,
//! argv, environment, or credential input. A real provider harness must be a
//! later, separately qualified implementation behind this closed boundary.

use std::fmt;

use super::{
    contracts::{FencingGeneration, Sha256Digest},
    lease::ServiceClockGeneration,
};

const FAKE_HARNESS_DIGEST_DOMAIN: &[u8] = b"ctxlane.fixed-fake-harness/v1\0";

/// The only harness identity currently admitted by this qualification seam.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum FixedHarnessIdentity {
    FakeProviderV1,
}

/// Closed harness configuration. There are deliberately no path, executable,
/// argv, environment, provider-home, or credential-reference fields.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct FixedHarnessConfig {
    identity: FixedHarnessIdentity,
}

impl FixedHarnessConfig {
    /// Return the sole fixed fake-provider configuration.
    #[must_use]
    pub(crate) const fn fake_provider_v1() -> Self {
        Self {
            identity: FixedHarnessIdentity::FakeProviderV1,
        }
    }

    #[must_use]
    pub(crate) const fn identity(self) -> FixedHarnessIdentity {
        self.identity
    }

    /// Stable digest used by the existing execution configuration binding.
    #[must_use]
    #[allow(clippy::unused_self)]
    pub(crate) fn digest(self) -> Sha256Digest {
        Sha256Digest::hash(FAKE_HARNESS_DIGEST_DOMAIN)
    }
}

impl fmt::Debug for FixedHarnessConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("FixedHarnessConfig")
            .field("identity", &self.identity)
            .finish()
    }
}

/// Binding carried into a fake session. All values are non-secret digests or
/// bounded generation numbers; no lease capability or execution handle is
/// retained here.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct HarnessBinding {
    service_generation: ServiceClockGeneration,
    fencing_generation: FencingGeneration,
    policy_digest: Sha256Digest,
    execution_request_digest: Sha256Digest,
}

impl HarnessBinding {
    #[must_use]
    pub(crate) const fn new(
        service_generation: ServiceClockGeneration,
        fencing_generation: FencingGeneration,
        policy_digest: Sha256Digest,
        execution_request_digest: Sha256Digest,
    ) -> Self {
        Self {
            service_generation,
            fencing_generation,
            policy_digest,
            execution_request_digest,
        }
    }

    #[must_use]
    pub(crate) const fn service_generation(self) -> ServiceClockGeneration {
        self.service_generation
    }

    #[must_use]
    pub(crate) const fn fencing_generation(self) -> FencingGeneration {
        self.fencing_generation
    }

    #[must_use]
    pub(crate) const fn policy_digest(self) -> Sha256Digest {
        self.policy_digest
    }

    #[must_use]
    pub(crate) const fn execution_request_digest(self) -> Sha256Digest {
        self.execution_request_digest
    }

    fn validate(self) -> Result<(), FixedHarnessError> {
        if self.service_generation.get() == 0 {
            return Err(FixedHarnessError::InvalidBinding);
        }
        Ok(())
    }
}

/// The only token states accepted from store execution admission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AdmissionTokenState {
    Prepared,
    AlreadyJournaled,
}

/// Narrow adapter implemented by the private store token without exposing
/// the token type or its internals outside the store module.
pub(crate) trait AdmissionToken {
    fn state(&self) -> AdmissionTokenState;
}

/// Stable fake-session states. No `Running` state is exposed because this seam
/// does not spawn or connect to anything.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum FixedHarnessStatus {
    Prepared,
    AlreadyJournaled,
    Cancelled,
}

/// Non-secret in-process handoff result from durable execution admission.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct FixedHarnessSession {
    config: FixedHarnessConfig,
    binding: HarnessBinding,
    status: FixedHarnessStatus,
}

impl fmt::Debug for FixedHarnessSession {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("FixedHarnessSession")
            .field("config", &self.config)
            .field("binding", &"<redacted>")
            .field("status", &self.status)
            .finish()
    }
}

impl FixedHarnessSession {
    #[must_use]
    pub(crate) const fn status(&self) -> FixedHarnessStatus {
        self.status
    }

    #[must_use]
    pub(crate) const fn config(&self) -> FixedHarnessConfig {
        self.config
    }

    #[must_use]
    pub(crate) const fn binding(&self) -> HarnessBinding {
        self.binding
    }

    /// Deterministically cancel this fake session. Repeated cancellation is
    /// idempotent and never performs an external effect.
    pub(crate) fn cancel(&mut self) {
        self.status = FixedHarnessStatus::Cancelled;
    }
}

/// Fail-closed errors for the fake harness boundary. Variants carry no
/// request, path, provider, or credential detail.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum FixedHarnessError {
    UnsupportedPlatform,
    InvalidBinding,
    StaleGeneration,
    PolicyMismatch,
    RequestBindingMismatch,
}

/// Consume and hand off a store admission token into the fixed fake harness
/// boundary. The by-value handoff prevents replaying one admission token.
///
/// On Linux this only creates an in-process, cancellable session record. On
/// every other target it refuses before any session state is created.
pub(crate) fn handoff<T: AdmissionToken>(
    token: T,
    config: FixedHarnessConfig,
    requested: HarnessBinding,
    current: HarnessBinding,
) -> Result<FixedHarnessSession, FixedHarnessError> {
    if !cfg!(target_os = "linux") {
        return Err(FixedHarnessError::UnsupportedPlatform);
    }
    requested.validate()?;
    current.validate()?;
    if requested.service_generation != current.service_generation
        || requested.fencing_generation != current.fencing_generation
    {
        return Err(FixedHarnessError::StaleGeneration);
    }
    if requested.policy_digest != current.policy_digest {
        return Err(FixedHarnessError::PolicyMismatch);
    }
    if requested.execution_request_digest != current.execution_request_digest {
        return Err(FixedHarnessError::RequestBindingMismatch);
    }

    let status = match token.state() {
        AdmissionTokenState::Prepared => FixedHarnessStatus::Prepared,
        AdmissionTokenState::AlreadyJournaled => FixedHarnessStatus::AlreadyJournaled,
    };
    drop(token);
    Ok(FixedHarnessSession {
        config,
        binding: current,
        status,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Token(AdmissionTokenState);

    impl AdmissionToken for Token {
        fn state(&self) -> AdmissionTokenState {
            self.0
        }
    }

    fn binding(generation: u64, policy: u8, request: u8) -> HarnessBinding {
        HarnessBinding::new(
            ServiceClockGeneration::from_value(generation),
            FencingGeneration::from_value(1).unwrap_or_else(|_| panic!("valid fencing generation")),
            Sha256Digest::hash([policy]),
            Sha256Digest::hash([request]),
        )
    }

    #[test]
    fn fixed_config_has_no_caller_supplied_launch_surface() {
        let config = FixedHarnessConfig::fake_provider_v1();
        assert_eq!(config.identity(), FixedHarnessIdentity::FakeProviderV1);
        assert_eq!(
            config.digest(),
            Sha256Digest::hash(FAKE_HARNESS_DIGEST_DOMAIN)
        );
        let debug = format!("{config:?}");
        assert!(!debug.contains("argv"));
        assert!(!debug.contains("credential"));
        assert!(!debug.contains('/'));
    }

    #[test]
    fn prepared_and_already_journaled_states_are_preserved() {
        for state in [
            AdmissionTokenState::Prepared,
            AdmissionTokenState::AlreadyJournaled,
        ] {
            let result = handoff(
                Token(state),
                FixedHarnessConfig::fake_provider_v1(),
                binding(3, 1, 2),
                binding(3, 1, 2),
            );
            if cfg!(target_os = "linux") {
                let expected = match state {
                    AdmissionTokenState::Prepared => FixedHarnessStatus::Prepared,
                    AdmissionTokenState::AlreadyJournaled => FixedHarnessStatus::AlreadyJournaled,
                };
                assert_eq!(
                    result.unwrap_or_else(|_| panic!("handoff")).status(),
                    expected
                );
            } else {
                assert_eq!(result, Err(FixedHarnessError::UnsupportedPlatform));
            }
        }
    }

    #[test]
    fn stale_generation_policy_and_request_bindings_fail_closed() {
        let requested = binding(3, 1, 2);
        for current in [binding(4, 1, 2), binding(3, 9, 2), binding(3, 1, 9)] {
            let result = handoff(
                Token(AdmissionTokenState::Prepared),
                FixedHarnessConfig::fake_provider_v1(),
                requested,
                current,
            );
            if cfg!(target_os = "linux") {
                let expected = if current.service_generation() != requested.service_generation()
                    || current.fencing_generation() != requested.fencing_generation()
                {
                    FixedHarnessError::StaleGeneration
                } else if current.policy_digest() != requested.policy_digest() {
                    FixedHarnessError::PolicyMismatch
                } else {
                    FixedHarnessError::RequestBindingMismatch
                };
                assert_eq!(result, Err(expected));
            } else {
                assert_eq!(result, Err(FixedHarnessError::UnsupportedPlatform));
            }
        }
    }

    #[test]
    fn cancellation_is_deterministic_and_debug_is_redacted() {
        let result = handoff(
            Token(AdmissionTokenState::Prepared),
            FixedHarnessConfig::fake_provider_v1(),
            binding(3, 1, 2),
            binding(3, 1, 2),
        );
        if cfg!(target_os = "linux") {
            let mut session = result.unwrap_or_else(|_| panic!("handoff"));
            assert_eq!(session.status(), FixedHarnessStatus::Prepared);
            session.cancel();
            session.cancel();
            assert_eq!(session.status(), FixedHarnessStatus::Cancelled);
            let debug = format!("{session:?}");
            assert!(debug.contains("<redacted>"));
            assert!(!debug.contains("sha256:"));
        } else {
            assert_eq!(result, Err(FixedHarnessError::UnsupportedPlatform));
        }
    }

    #[test]
    fn zero_service_generation_fails_closed_before_handoff() {
        let zero = HarnessBinding::new(
            ServiceClockGeneration::from_value(0),
            FencingGeneration::from_value(1).unwrap_or_else(|_| panic!("valid fencing generation")),
            Sha256Digest::hash(b"policy"),
            Sha256Digest::hash(b"request"),
        );
        let result = handoff(
            Token(AdmissionTokenState::Prepared),
            FixedHarnessConfig::fake_provider_v1(),
            zero,
            zero,
        );
        if cfg!(target_os = "linux") {
            assert_eq!(result, Err(FixedHarnessError::InvalidBinding));
        } else {
            assert_eq!(result, Err(FixedHarnessError::UnsupportedPlatform));
        }
    }
}
