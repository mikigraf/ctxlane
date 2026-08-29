//! Sealed service for authenticated automation lease requests with store integration.
mod activation;
mod channel;
mod error;
mod execution;
mod mcp;
mod observability;
#[cfg(target_os = "linux")]
mod private_lifecycle_wire;
mod rate_limit;
mod runtime;
// The supervisor owns the pure lifecycle state and signal handoff. Runtime
// integration keeps listener/store cleanup in the synchronous service loop.
mod supervisor;
#[allow(unused_imports)]
pub(crate) use self::activation::ResolvedActivation;
use self::activation::{
    AutomationActivationResolver, ProviderReadinessActivationResolver, readiness_refusal,
};
pub(crate) use self::error::{FinalizationFailures, ServiceError};
pub(crate) use self::observability::ServiceObservabilitySnapshot;
use self::rate_limit::{RateLimitKind, ServiceRateLimiter};
#[cfg(all(test, target_os = "linux"))]
use self::runtime::{LinuxServiceListener, service_socket_accepting, validate_stop_marker};
#[cfg(target_os = "linux")]
pub(crate) use self::runtime::{request_service_stop, service_status, start_service};
use crate::automation::lease::MonotonicMoment;
use crate::{
    automation::{
        attestation::AuthenticatedMessage,
        authority::{ControllerRateLimits, PreparedAuthority, VerifiedWorkOrder},
        contracts::{
            AgentRole, AutomationError, AutomationOperation, CallerSubject, ClientRequestId,
            HostIdentity, IdentityLeaseRequest, IdentityLeaseResponse, ProbeTimeoutMilliseconds,
            RefusalCode, UtcTimestamp,
        },
        lease::{ClockSample, ServiceClockGeneration},
        store::{HeldFixedHarness, ReadyStore, RecoveringStore, ServiceStartEvidence},
    },
    config::AppPaths,
    model::InstallationUid,
};
use std::{sync::Arc, time::Instant};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ServiceLifecycleStatus {
    Stopped,
    Running,
    Unsupported,
    Unsafe,
}
pub(crate) struct AutomationService {
    authority: Arc<PreparedAuthority>,
    store: ReadyStore,
    held_fixed_harnesses:
        std::collections::BTreeMap<crate::automation::contracts::LeaseId, HeldFixedHarness>,
    activation_resolver: Option<Box<dyn AutomationActivationResolver>>,
    readiness_adapter:
        Option<Arc<dyn crate::automation::profile_readiness::ProviderReadinessAdapter>>,
    rate_limiter: ServiceRateLimiter,
    observability: ServiceObservabilitySnapshot,
    paths: AppPaths,
}
pub(crate) fn parse_request(payload: &[u8]) -> Result<IdentityLeaseRequest, ServiceError> {
    crate::automation::json::validate_unique_document(payload)
        .map_err(|_| ServiceError::InvalidPayload)?;
    serde_json::from_slice(payload).map_err(|_| ServiceError::InvalidPayload)
}
pub(crate) fn encode_lease_response(
    response: &IdentityLeaseResponse,
) -> Result<Vec<u8>, ServiceError> {
    serde_json::to_vec(response).map_err(|_| ServiceError::StoreFailed)
}
/// Encode the capability-free outward service-wire lease view.
pub(crate) fn encode_capability_free_lease_response(
    response: &IdentityLeaseResponse,
) -> Result<Vec<u8>, ServiceError> {
    serde_json::to_vec(&crate::automation::mcp::LeaseResult::from_response(
        response,
    ))
    .map_err(|_| ServiceError::StoreFailed)
}
pub(crate) fn encode_automation_error(error: &AutomationError) -> Result<Vec<u8>, ServiceError> {
    serde_json::to_vec(error).map_err(|_| ServiceError::StoreFailed)
}

fn attempt_all_finalizers<K: Clone>(
    items: impl IntoIterator<Item = K>,
    mut finalize: impl FnMut(K) -> Result<(), ServiceError>,
) -> (Vec<K>, FinalizationFailures) {
    let mut finished = Vec::new();
    let mut failures = FinalizationFailures::default();
    for item in items {
        match finalize(item.clone()) {
            Ok(()) => finished.push(item),
            Err(error) => failures.push(error),
        }
    }
    (finished, failures)
}

/// Send one bounded execution-admission request over the private local
/// channel.  The receiver authenticates the caller from Linux kernel record
/// credentials; this helper never turns a lease ID into a local capability.
#[cfg(target_os = "linux")]
pub(crate) fn request_execution_admission(
    paths: &AppPaths,
    lease_id: &crate::automation::contracts::LeaseId,
    service_generation: u64,
    approved_harness_args: &[std::ffi::OsString],
) -> Result<Vec<u8>, ServiceError> {
    let payload = execution::encode_request(lease_id, service_generation, approved_harness_args)?;
    execution::request_local(&paths.automation_controller_socket(), &payload)
}
/// Project authenticated lease acquisition onto the published private wire.
pub(crate) fn wire_from_lease_acquire_outcome(
    outcome: Result<IdentityLeaseResponse, ServiceError>,
    client_request_id: Option<ClientRequestId>,
) -> Result<Vec<u8>, ServiceError> {
    match outcome {
        Ok(response) => encode_lease_response(&response),
        Err(error) => encode_automation_error(
            &error.automation_error(AutomationOperation::LeaseAcquire, client_request_id),
        ),
    }
}
impl AutomationService {
    fn fatal_channel_error(error: &ServiceError) -> bool {
        match error {
            ServiceError::StoreFailed
            | ServiceError::FatalDrainFailed { .. }
            | ServiceError::FinalizationFailed { .. } => true,
            ServiceError::Store(error) => !matches!(
                error,
                crate::automation::store::StoreError::InvalidRequest
                    | crate::automation::store::StoreError::IdempotencyConflict
                    | crate::automation::store::StoreError::InvalidTransition
                    | crate::automation::store::StoreError::LeaseNotFound
                    | crate::automation::store::StoreError::ConcurrentMutation
                    | crate::automation::store::StoreError::ServiceBusy
            ),
            _ => false,
        }
    }

    pub(crate) fn open(
        paths: &AppPaths,
        installation_uid: &InstallationUid,
        authority: PreparedAuthority,
        now: &UtcTimestamp,
        evidence: ServiceStartEvidence,
    ) -> Result<Self, ServiceError> {
        Self::open_with_activation_resolver(paths, installation_uid, authority, now, evidence, None)
    }
    pub(crate) fn open_with_activation_resolver(
        paths: &AppPaths,
        installation_uid: &InstallationUid,
        authority: PreparedAuthority,
        now: &UtcTimestamp,
        evidence: ServiceStartEvidence,
        activation_resolver: Option<Box<dyn AutomationActivationResolver>>,
    ) -> Result<Self, ServiceError> {
        Self::open_with_activation_resolver_shared(
            paths,
            installation_uid,
            Arc::new(authority),
            now,
            evidence,
            activation_resolver,
            None,
        )
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn open_with_clock(
        paths: &AppPaths,
        installation_uid: &InstallationUid,
        authority: PreparedAuthority,
        now: &UtcTimestamp,
        evidence: ServiceStartEvidence,
        monotonic: MonotonicMoment,
    ) -> Result<Self, ServiceError> {
        Self::open_with_activation_resolver_shared(
            paths,
            installation_uid,
            Arc::new(authority),
            now,
            evidence,
            None,
            Some(monotonic),
        )
    }

    fn open_with_activation_resolver_shared(
        paths: &AppPaths,
        installation_uid: &InstallationUid,
        authority: Arc<PreparedAuthority>,
        now: &UtcTimestamp,
        evidence: ServiceStartEvidence,
        activation_resolver: Option<Box<dyn AutomationActivationResolver>>,
        startup_monotonic: Option<MonotonicMoment>,
    ) -> Result<Self, ServiceError> {
        let recovering = RecoveringStore::open(paths, installation_uid, now, evidence)?;
        let startup_clock = startup_monotonic.map(|monotonic| {
            ClockSample::new(
                now.clone(),
                monotonic,
                recovering.service_clock_generation(),
            )
        });
        #[cfg(target_os = "linux")]
        let store = match startup_clock {
            Some(clock) => recovering.into_ready_with_clock(&clock)?,
            None => recovering.into_ready(now)?,
        };
        #[cfg(not(target_os = "linux"))]
        let store = {
            if startup_clock.is_some() {
                return Err(ServiceError::UnsupportedPlatform);
            }
            recovering.into_ready(now)?
        };
        Ok(Self {
            authority,
            store,
            held_fixed_harnesses: std::collections::BTreeMap::new(),
            activation_resolver,
            readiness_adapter: None,
            rate_limiter: ServiceRateLimiter::new(),
            observability: ServiceObservabilitySnapshot::new(),
            paths: paths.clone(),
        })
    }

    /// Open the service with an explicitly injected non-secret provider
    /// adapter.  This is a qualification seam for deterministic fake/provider
    /// implementations; no adapter is installed by the production entrypoint.
    pub(crate) fn open_with_provider_adapter(
        paths: &AppPaths,
        installation_uid: &InstallationUid,
        authority: PreparedAuthority,
        now: &UtcTimestamp,
        evidence: ServiceStartEvidence,
        adapter: Arc<dyn crate::automation::profile_readiness::ProviderReadinessAdapter>,
    ) -> Result<Self, ServiceError> {
        let config = crate::config::MetadataStore::new(paths.clone())
            .load_config_for_diagnostics()
            .map_err(|_| ServiceError::InvalidRequest)?;
        let authority = Arc::new(authority);
        let resolver = ProviderReadinessActivationResolver::from_operator_metadata(
            config,
            Arc::clone(&authority),
            Arc::clone(&adapter),
        )
        .map_err(|_| ServiceError::InvalidRequest)?;
        let mut service = Self::open_with_activation_resolver_shared(
            paths,
            installation_uid,
            authority,
            now,
            evidence,
            Some(Box::new(resolver)),
            None,
        )?;
        service.readiness_adapter = Some(adapter);
        Ok(service)
    }

    /// Open a service with the deterministic, credential-free provider fake.
    ///
    /// This constructor exists only for crate tests and qualification fixtures.
    /// It accepts typed non-secret evidence and never changes the production
    /// entrypoint, which still uses [`Self::open`] and therefore refuses
    /// activation without a provider adapter.
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn open_with_fixed_fake_provider_adapter(
        paths: &AppPaths,
        installation_uid: &InstallationUid,
        authority: PreparedAuthority,
        now: &UtcTimestamp,
        evidence: ServiceStartEvidence,
        profile_uid: crate::automation::contracts::ProfileUid,
        profile_ref: crate::automation::contracts::ProfileRef,
        provider_evidence: crate::automation::profile_readiness::ProviderReadinessEvidence,
    ) -> Result<Self, ServiceError> {
        let adapter = Arc::new(
            crate::automation::profile_readiness::FixedFakeProviderAdapter::new(
                profile_uid,
                profile_ref,
                provider_evidence,
            ),
        );
        Self::open_with_provider_adapter(paths, installation_uid, authority, now, evidence, adapter)
    }

    pub(crate) fn service_clock_generation(&self) -> ServiceClockGeneration {
        self.store.service_clock_generation()
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn publish_service_lock_record(
        &mut self,
        record: &[u8],
    ) -> Result<(), ServiceError> {
        self.store
            .publish_service_lock_record(record)
            .map_err(ServiceError::from)
    }

    /// Return generation-local, body-free service counters.  This snapshot is
    /// diagnostic only: it carries no lease/request/profile/caller labels and
    /// never participates in authorization or readiness decisions.
    pub(crate) fn observability_snapshot(&self) -> ServiceObservabilitySnapshot {
        self.observability.clone()
    }

    /// Encode the diagnostic metrics projection for an operator-owned sink.
    pub(crate) fn encode_observability_metrics(&self) -> Result<Vec<u8>, ServiceError> {
        self.observability.encode()
    }

    fn allow_controller_rate(
        &mut self,
        now: Instant,
        kind: RateLimitKind,
        caller: &CallerSubject,
        host: &HostIdentity,
    ) -> bool {
        let Some(limits): Option<ControllerRateLimits> = self
            .authority
            .controllers()
            .iter()
            .find(|controller| controller.subject() == caller)
            .map(super::authority::PreparedController::rate_limits)
        else {
            return false;
        };
        self.rate_limiter.allow(now, kind, caller, host, limits)
    }

    /// Finalize every fixed fake-harness session retained by this service.
    /// The store owns the journal/process CAS and the held map owns the
    /// opaque process token; a failed finalization leaves that token retained
    /// for recovery instead of dropping live authority silently.
    pub(crate) fn finish_held_fixed_harnesses(
        &mut self,
        now: &ClockSample,
    ) -> FinalizationFailures {
        let lease_ids: Vec<_> = self.held_fixed_harnesses.keys().cloned().collect();
        let (finished, failures) = attempt_all_finalizers(lease_ids, |lease_id| {
            let Some(held) = self.held_fixed_harnesses.get_mut(&lease_id) else {
                return Err(ServiceError::StoreFailed);
            };
            self.store
                .finish_fixed_harness(held, now)
                .map_err(ServiceError::Store)
        });
        for lease_id in finished {
            self.held_fixed_harnesses.remove(&lease_id);
        }
        failures
    }

    /// Finalize one harness after its lease has already reached a terminal
    /// state through the private lifecycle journal.  The store verifies the
    /// exact retained process token and terminal lease CAS before it records
    /// the stop intent; a failed signal or exit proof leaves the token held
    /// for recovery and never reports lifecycle success to the caller.
    pub(crate) fn finish_held_fixed_harness_for_lease(
        &mut self,
        lease_id: &crate::automation::contracts::LeaseId,
        now: &ClockSample,
    ) -> Result<(), ServiceError> {
        let Some(held) = self.held_fixed_harnesses.get_mut(lease_id) else {
            return Ok(());
        };
        self.store
            .finish_fixed_harness(held, now)
            .map_err(ServiceError::from)?;
        self.held_fixed_harnesses.remove(lease_id);
        Ok(())
    }

    /// Reconcile children that exited without a service-issued stop.  The
    /// process holder remains in memory until the store records the
    /// worker-failed terminal transition and releases its capacity/fence.
    pub(crate) fn reap_exited_fixed_harnesses(
        &mut self,
        now: &ClockSample,
    ) -> Result<(), ServiceError> {
        let lease_ids: Vec<_> = self.held_fixed_harnesses.keys().cloned().collect();
        for lease_id in lease_ids {
            let exited = {
                let held = self
                    .held_fixed_harnesses
                    .get_mut(&lease_id)
                    .ok_or(ServiceError::StoreFailed)?;
                ReadyStore::fixed_harness_has_exited(held).map_err(ServiceError::from)?
            };
            if !exited {
                continue;
            }
            let held = self
                .held_fixed_harnesses
                .get_mut(&lease_id)
                .ok_or(ServiceError::StoreFailed)?;
            self.store
                .finish_fixed_harness(held, now)
                .map_err(ServiceError::from)?;
            self.held_fixed_harnesses.remove(&lease_id);
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn evaluate_profile_readiness(
        &mut self,
        caller: &CallerSubject,
        host: &HostIdentity,
        profile_uid: &crate::automation::contracts::ProfileUid,
        profile_ref: &crate::automation::contracts::ProfileRef,
        environment: &crate::automation::contracts::EnvironmentName,
        role: AgentRole,
        timeout: ProbeTimeoutMilliseconds,
        now: &UtcTimestamp,
    ) -> Result<crate::automation::contracts::AutomationReadiness, ServiceError> {
        let started = Instant::now();
        let result = self.evaluate_profile_readiness_unobserved(
            caller,
            host,
            profile_uid,
            profile_ref,
            environment,
            role,
            timeout,
            now,
        );
        self.observability
            .record_readiness(&result, started.elapsed());
        if result.as_ref().is_ok_and(|readiness| {
            readiness.checks.provider_principal_verified.reason_code
                == Some(crate::automation::contracts::ReadinessReasonCode::PrincipalMismatch)
        }) {
            self.observability.record_principal_mismatch();
        }
        result
    }

    #[allow(clippy::too_many_arguments)]
    fn evaluate_profile_readiness_unobserved(
        &mut self,
        caller: &CallerSubject,
        host: &HostIdentity,
        profile_uid: &crate::automation::contracts::ProfileUid,
        profile_ref: &crate::automation::contracts::ProfileRef,
        environment: &crate::automation::contracts::EnvironmentName,
        role: AgentRole,
        timeout: ProbeTimeoutMilliseconds,
        now: &UtcTimestamp,
    ) -> Result<crate::automation::contracts::AutomationReadiness, ServiceError> {
        // The limiter is generation-local and keyed only by typed caller and
        // host references.  It runs before any provider adapter or metadata
        // probe, so repeated readiness failures cannot become an ambient
        // provider-access oracle.
        if !self.allow_controller_rate(Instant::now(), RateLimitKind::ReadinessProbe, caller, host)
        {
            return Err(ServiceError::RateLimited);
        }
        let config = crate::config::MetadataStore::new(self.paths.clone())
            .load_config_for_diagnostics()
            .map_err(|_| ServiceError::InvalidRequest)?;
        // Explicit test/qualification adapters retain precedence.  On the
        // production service path, select only a configured Codex WIF probe
        // for this exact profile.  The selector does not read the token; the
        // adapter opens it only during this bounded readiness request.  No
        // activation resolver is installed by `open`, so this evidence can
        // never qualify a lease or provider execution.
        let readiness = if self.readiness_adapter.is_some() {
            crate::automation::profile_readiness::evaluate_profile_with_bounded_adapter(
                &config,
                &self.authority,
                caller,
                host,
                profile_uid,
                profile_ref,
                environment,
                role,
                timeout,
                now,
                Arc::clone(
                    self.readiness_adapter
                        .as_ref()
                        .ok_or(ServiceError::InvalidRequest)?,
                ),
            )
        } else {
            let profile = profile_ref
                .as_str()
                .parse::<crate::model::ProfileId>()
                .ok()
                .and_then(|profile_id| config.profiles.get(&profile_id));
            match profile.and_then(|profile| {
                crate::automation::profile_readiness::production_adapter_for_profile(
                    profile_uid,
                    profile_ref,
                    profile,
                )
            }) {
                Some(adapter) => {
                    crate::automation::profile_readiness::evaluate_profile_with_bounded_adapter(
                        &config,
                        &self.authority,
                        caller,
                        host,
                        profile_uid,
                        profile_ref,
                        environment,
                        role,
                        timeout,
                        now,
                        Arc::new(adapter),
                    )
                }
                None => crate::automation::profile_readiness::evaluate_profile(
                    &config,
                    &self.authority,
                    caller,
                    host,
                    profile_uid,
                    profile_ref,
                    environment,
                    role,
                    timeout,
                    now,
                ),
            }
        };
        let readiness = readiness.map_err(|_| ServiceError::InvalidRequest)?;
        if readiness.checks.provider_principal_verified.reason_code
            == Some(crate::automation::contracts::ReadinessReasonCode::PrincipalMismatch)
            && !self.allow_controller_rate(
                Instant::now(),
                RateLimitKind::PrincipalMismatch,
                caller,
                host,
            )
        {
            return Err(ServiceError::RateLimited);
        }
        Ok(readiness)
    }
    fn refuse_requested(
        &mut self,
        caller_subject: &CallerSubject,
        host_identity: &HostIdentity,
        lease_id: &crate::automation::contracts::LeaseId,
        row_version: u64,
        refusal: RefusalCode,
        now: &ClockSample,
    ) -> Result<IdentityLeaseResponse, ServiceError> {
        let control = crate::automation::store::AuthenticatedRequestControl::new(
            lease_id,
            row_version,
            caller_subject,
            host_identity,
        );
        let mutation = self
            .store
            .refuse_requested_with_code(&control, refusal, now.wall())?;
        let response = mutation
            .committed_response()
            .cloned()
            .ok_or(ServiceError::StoreFailed)?;
        response.validate().map_err(|_| ServiceError::StoreFailed)?;
        Ok(response)
    }
    fn activate_requested(
        &mut self,
        request: &IdentityLeaseRequest,
        verified: &VerifiedWorkOrder,
        message: &AuthenticatedMessage<'_>,
        lease_id: &crate::automation::contracts::LeaseId,
        row_version: u64,
        now: &ClockSample,
    ) -> Result<IdentityLeaseResponse, ServiceError> {
        let Some(resolver) = self.activation_resolver.as_ref() else {
            return self.refuse_requested(
                message.subject(),
                message.host_identity(),
                lease_id,
                row_version,
                RefusalCode::ProfileNotReady,
                now,
            );
        };

        let activation = match resolver.resolve(request, verified, now) {
            Ok(activation) => activation,
            Err(refusal) => {
                let refusal = if refusal == RefusalCode::CapacityExceeded {
                    RefusalCode::ProfileNotReady
                } else {
                    refusal
                };
                return self.refuse_requested(
                    message.subject(),
                    message.host_identity(),
                    lease_id,
                    row_version,
                    refusal,
                    now,
                );
            }
        };

        if !activation.policy.matches_request_binding(
            request,
            verified.caller_subject(),
            verified.host_identity(),
        ) {
            return self.refuse_requested(
                message.subject(),
                message.host_identity(),
                lease_id,
                row_version,
                RefusalCode::PolicyDigestMismatch,
                now,
            );
        }

        let control = crate::automation::store::AuthenticatedRequestControl::new(
            lease_id,
            row_version,
            message.subject(),
            message.host_identity(),
        );
        let mutation = self.store.activate_requested_with_policy(
            &control,
            &activation.policy,
            activation.resolution,
            now,
        )?;
        let response = mutation
            .committed_response()
            .cloned()
            .ok_or(ServiceError::StoreFailed)?;
        response.validate().map_err(|_| ServiceError::StoreFailed)?;
        Ok(response)
    }
    pub(crate) fn acquire_from_authenticated_message(
        &mut self,
        message: &AuthenticatedMessage<'_>,
        now: &ClockSample,
    ) -> Result<IdentityLeaseResponse, ServiceError> {
        let request = parse_request(message.payload())?;

        self.acquire_from_authenticated_request(message, &request, now)
    }
    pub(crate) fn acquire_from_authenticated_request(
        &mut self,
        message: &AuthenticatedMessage<'_>,
        request: &IdentityLeaseRequest,
        now: &ClockSample,
    ) -> Result<IdentityLeaseResponse, ServiceError> {
        let started = Instant::now();
        let result = self.acquire_from_authenticated_request_unobserved(message, request, now);
        self.observability
            .record_acquisition(&result, started.elapsed());
        result
    }

    fn acquire_from_authenticated_request_unobserved(
        &mut self,
        message: &AuthenticatedMessage<'_>,
        request: &IdentityLeaseRequest,
        now: &ClockSample,
    ) -> Result<IdentityLeaseResponse, ServiceError> {
        if let Some(response) = self.store.replay_acquire_before_authorization(
            request,
            message.subject(),
            message.host_identity(),
        )? {
            return Ok(response);
        }
        if !self.allow_controller_rate(
            Instant::now(),
            RateLimitKind::Acquisition,
            message.subject(),
            message.host_identity(),
        ) {
            return Err(ServiceError::RateLimited);
        }
        request
            .validate_authorization_binding()
            .map_err(|_| ServiceError::InvalidRequest)?;

        request
            .validate_authorization(now.wall())
            .map_err(|_| ServiceError::AuthorizationInvalid)?;

        let verified = self.authority.verify_work_order(
            message,
            &request.work_order_authorization,
            now.wall(),
        )?;

        if verified.authorization() != &request.work_order_authorization {
            return Err(ServiceError::AuthorizationInvalid);
        }

        let result =
            self.store
                .begin_acquire(request, message.subject(), message.host_identity(), now)?;

        if result.outcome().response().status
            != crate::automation::contracts::LeaseStatus::Requested
        {
            return Ok(result.outcome().response().clone());
        }

        self.activate_requested(
            request,
            &verified,
            message,
            result.outcome().lease_id(),
            result.row_version(),
            now,
        )
    }
    pub(crate) fn acquire_response_from_authenticated_message(
        &mut self,
        message: &AuthenticatedMessage<'_>,
        now: &ClockSample,
    ) -> Result<IdentityLeaseResponse, ServiceError> {
        let response = self.acquire_from_authenticated_message(message, now)?;
        response.validate().map_err(|_| ServiceError::StoreFailed)?;
        Ok(response)
    }
    pub(crate) fn acquire_wire_from_authenticated_message(
        &mut self,
        message: &AuthenticatedMessage<'_>,
        now: &ClockSample,
    ) -> Result<Vec<u8>, ServiceError> {
        let client_request_id = parse_request(message.payload())
            .ok()
            .map(|request| request.client_request_id);
        let outcome = self.acquire_response_from_authenticated_message(message, now);
        if let Err(error) = &outcome
            && Self::fatal_channel_error(error)
        {
            return Err(error.clone());
        }
        wire_from_lease_acquire_outcome(outcome, client_request_id)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn install_request_deadline(
        &self,
        deadline: Instant,
    ) -> Result<crate::automation::store::RequestDeadlineGuard, ServiceError> {
        self.store
            .install_request_deadline(deadline)
            .map_err(Into::into)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn clear_request_deadline(
        &self,
        guard: &crate::automation::store::RequestDeadlineGuard,
    ) -> Result<crate::automation::store::RequestDeadlineOutcome, ServiceError> {
        self.store.clear_request_deadline(guard).map_err(Into::into)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn response_for_authenticated_message(
        &mut self,
        message: &AuthenticatedMessage<'_>,
        now: &ClockSample,
    ) -> Result<Vec<u8>, ServiceError> {
        if crate::automation::private_lifecycle::is_private_lifecycle_frame(message.payload()) {
            return match self.private_lifecycle_wire_from_authenticated_message(message, now) {
                Ok(response) => Ok(response),
                Err(error) if Self::fatal_channel_error(&error) => Err(error),
                Err(_) => Ok(Vec::new()),
            };
        }
        if execution::is_execution_frame(message.payload()) {
            return match execution::wire_from_authenticated_message(
                self,
                message,
                message.payload(),
                now,
            ) {
                Ok(response) => Ok(response),
                Err(error) if Self::fatal_channel_error(&error) => Err(error),
                Err(error) => {
                    let request_id = execution::request_id_from_payload(message.payload())
                        .ok()
                        .and_then(|id| ClientRequestId::parse(id).ok());
                    encode_automation_error(
                        &error.automation_error(AutomationOperation::ExecutionStart, request_id),
                    )
                }
            };
        }
        if crate::automation::mcp::is_mcp_frame(message.payload()) {
            return match mcp::mcp_wire_from_authenticated_message(self, message, now) {
                Ok(response) => Ok(response),
                Err(error) if Self::fatal_channel_error(&error) => Err(error),
                Err(_) => Ok(crate::automation::mcp::handle_service_failure(
                    message.payload(),
                )),
            };
        }
        match self.acquire_wire_from_authenticated_message(message, now) {
            Ok(response) => Ok(response),
            Err(error) if Self::fatal_channel_error(&error) => Err(error),
            Err(error) => encode_automation_error(
                &error.automation_error(AutomationOperation::LeaseAcquire, None),
            ),
        }
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn record_authentication_failure(&mut self, now: Instant) {
        let allowed = self.rate_limiter.allow_global(
            now,
            RateLimitKind::AuthenticationFailure,
            self.authority.failed_authentication_rate(),
        );
        self.observability.record_authentication_failure(!allowed);
    }
}
#[cfg(test)]
mod tests;
