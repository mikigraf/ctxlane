//! Authenticated execution-admission checkpoint.
//!
//! The only launched target is the store-owned fixed fake harness.  The
//! request remains bounded and structured, while the lease, current policy,
//! process journal, and launch binding are all resolved inside the service.

use std::ffi::OsString;

#[cfg(target_os = "linux")]
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::automation::{
    attestation::AuthenticatedMessage,
    contracts::{
        AutomationError, AutomationErrorCode, AutomationErrorSchema, AutomationOperation,
        ClientRequestId, LeaseId, LeaseStatus,
    },
    lease::ClockSample,
    service::{AutomationService, FinalizationFailures, ServiceError},
};

// Every frame on this channel is matched by byte-for-byte string equality,
// never by prefix, case folding, or version range.
const EXECUTION_SCHEMA: &str = "ctxlane.execution-request/v1";
const EXECUTION_OPERATION: &str = "provider-harness";
const EXECUTION_RESULT_SCHEMA: &str = "ctxlane.execution-result/v1";
const EXECUTION_RESULT_OPERATION: &str = "execution-start";
const EXECUTION_RESULT_HARNESS: &str = "fixed-fake-provider-v1";
const EXECUTION_STATUS_STARTED: &str = "started";
const EXECUTION_STATUS_ALREADY_JOURNALED: &str = "already-journaled";
const MAX_REQUEST_ID_BYTES: usize = 64;
const MAX_HARNESS_ARGS: usize = 2;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ExecutionAdmissionRequest {
    pub(super) schema: String,
    pub(super) operation: String,
    pub(super) request_id: String,
    pub(super) lease_id: LeaseId,
    pub(super) service_generation: u64,
    #[serde(default)]
    pub(super) approved_harness_args: Vec<String>,
}

impl ExecutionAdmissionRequest {
    fn validate(&self) -> Result<(), ServiceError> {
        if self.schema != EXECUTION_SCHEMA
            || self.operation != EXECUTION_OPERATION
            || !valid_request_id(&self.request_id)
            || self.service_generation == 0
            || self.approved_harness_args.len() > MAX_HARNESS_ARGS
            || !valid_harness_args(&self.approved_harness_args)
        {
            return Err(ServiceError::InvalidRequest);
        }
        Ok(())
    }

    /// The correlation id this request will be answered under.
    ///
    /// [`valid_request_id`] accepts a strict subset of the `ClientRequestId`
    /// rule, so a validated request always has a representable correlation id
    /// and a refusal can always be bound back to it.
    fn correlation_id(&self) -> Result<ClientRequestId, ServiceError> {
        self.validate()?;
        ClientRequestId::parse(self.request_id.clone()).map_err(|_| ServiceError::InvalidRequest)
    }
}

/// A bounded, log-safe correlation id.
///
/// The leading byte must be alphanumeric so that every accepted request id is
/// also a valid `ClientRequestId`: refusal frames carry the id in that typed
/// field, and a client refuses any refusal it cannot match exactly.
fn valid_request_id(request_id: &str) -> bool {
    !request_id.is_empty()
        && request_id.len() <= MAX_REQUEST_ID_BYTES
        && request_id
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && request_id.bytes().all(|byte| {
            matches!(
                byte,
                b'a'..=b'z'
                    | b'A'..=b'Z'
                    | b'0'..=b'9'
                    | b'.'
                    | b'_'
                    | b':'
                    | b'-'
            )
        })
}

/// The published success frame of one execution admission.
///
/// The frame is strictly modelled on both ends: unknown fields are rejected so
/// a response can never smuggle an unmodelled launch surface past the client,
/// and `request_id` echoes the caller-supplied correlation id so the client can
/// prove the frame answers *its* request rather than a concurrent one.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ExecutionAdmissionResult {
    schema: String,
    operation: String,
    status: String,
    request_id: String,
    harness: String,
    production_qualified: bool,
}

#[cfg(any(target_os = "linux", test))]
impl ExecutionAdmissionResult {
    /// Accept only a fully modelled success frame whose correlation id is
    /// byte-for-byte the one this caller sent.
    fn validate(&self, expected_request_id: &str) -> Result<(), ServiceError> {
        if self.schema != EXECUTION_RESULT_SCHEMA
            || self.operation != EXECUTION_RESULT_OPERATION
            || !matches!(
                self.status.as_str(),
                EXECUTION_STATUS_STARTED | EXECUTION_STATUS_ALREADY_JOURNALED
            )
            || self.harness != EXECUTION_RESULT_HARNESS
            || self.production_qualified
            || self.request_id != expected_request_id
        {
            return Err(ServiceError::StoreFailed);
        }
        Ok(())
    }
}

fn valid_harness_args(args: &[String]) -> bool {
    match args {
        [] => true,
        [flag, value] => flag == "--session" && value == "fixed",
        _ => false,
    }
}

pub(super) fn is_execution_frame(payload: &[u8]) -> bool {
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(payload) else {
        return false;
    };
    value.get("schema").and_then(serde_json::Value::as_str) == Some(EXECUTION_SCHEMA)
}

/// Recover the bounded request ID an execution frame will be answered under.
///
/// The frame is revalidated here rather than trusted, so neither the parent
/// service nor a client can correlate against an id this checkpoint would
/// itself refuse.  This is a transport correlation guard, not authority.
pub(super) fn request_id_from_payload(payload: &[u8]) -> Result<String, ServiceError> {
    crate::automation::json::validate_unique_document(payload)
        .map_err(|_| ServiceError::InvalidPayload)?;
    let request: ExecutionAdmissionRequest =
        serde_json::from_slice(payload).map_err(|_| ServiceError::InvalidPayload)?;
    request.validate()?;
    Ok(request.request_id)
}

pub(super) fn encode_request(
    lease_id: &LeaseId,
    service_generation: u64,
    approved_harness_args: &[OsString],
) -> Result<Vec<u8>, ServiceError> {
    let mut args = Vec::with_capacity(approved_harness_args.len());
    for value in approved_harness_args {
        args.push(
            value
                .to_str()
                .ok_or(ServiceError::InvalidRequest)?
                .to_owned(),
        );
    }
    if service_generation == 0 || args.len() > MAX_HARNESS_ARGS || !valid_harness_args(&args) {
        return Err(ServiceError::InvalidRequest);
    }
    let request = ExecutionAdmissionRequest {
        schema: EXECUTION_SCHEMA.to_owned(),
        operation: EXECUTION_OPERATION.to_owned(),
        request_id: format!("exec-{}", lease_id.as_str()),
        lease_id: lease_id.clone(),
        service_generation,
        approved_harness_args: args,
    };
    serde_json::to_vec(&request).map_err(|_| ServiceError::StoreFailed)
}

pub(super) fn wire_from_authenticated_message(
    service: &mut AutomationService,
    message: &AuthenticatedMessage<'_>,
    payload: &[u8],
    now: &ClockSample,
    request_deadline: crate::automation::profile_readiness::ProbeDeadline,
) -> Result<Vec<u8>, ServiceError> {
    crate::automation::json::validate_unique_document(payload)
        .map_err(|_| ServiceError::InvalidPayload)?;
    let request: ExecutionAdmissionRequest =
        serde_json::from_slice(payload).map_err(|_| ServiceError::InvalidPayload)?;
    let client_request_id = request.correlation_id()?;

    match start_for_service(service, message, &request, now, Some(request_deadline))? {
        ExecutionStartOutcome::Refused(code) => {
            let error = AutomationError {
                schema: AutomationErrorSchema,
                operation: AutomationOperation::ExecutionStart,
                code,
                client_request_id: Some(client_request_id),
                lease_id: Some(request.lease_id),
            };
            error.validate().map_err(|_| ServiceError::StoreFailed)?;
            serde_json::to_vec(&error).map_err(|_| ServiceError::StoreFailed)
        }
        ExecutionStartOutcome::Started { already_journaled } => {
            let output = execution_result_wire(&request.request_id, already_journaled);
            serde_json::to_vec(&output).map_err(|_| ServiceError::StoreFailed)
        }
    }
}

/// Build the success frame, echoing the validated caller correlation id.
///
/// The id is the caller's own request id, already bounded by
/// [`valid_request_id`], so echoing it discloses nothing the caller did not
/// itself send on this private channel.
fn execution_result_wire(request_id: &str, already_journaled: bool) -> ExecutionAdmissionResult {
    ExecutionAdmissionResult {
        schema: EXECUTION_RESULT_SCHEMA.to_owned(),
        operation: EXECUTION_RESULT_OPERATION.to_owned(),
        status: if already_journaled {
            EXECUTION_STATUS_ALREADY_JOURNALED.to_owned()
        } else {
            EXECUTION_STATUS_STARTED.to_owned()
        },
        request_id: request_id.to_owned(),
        harness: EXECUTION_RESULT_HARNESS.to_owned(),
        production_qualified: false,
    }
}

enum ExecutionStartOutcome {
    Refused(AutomationErrorCode),
    Started { already_journaled: bool },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ExpiredStartedCleanupDecision {
    Finished,
    RecoverySealed(crate::automation::store::StoreError),
    RetainUnresolved(crate::automation::store::StoreError),
}

fn expired_started_cleanup_decision(
    outcome: crate::automation::store::FixedHarnessFinalization,
) -> ExpiredStartedCleanupDecision {
    match outcome {
        crate::automation::store::FixedHarnessFinalization::Finished => {
            ExpiredStartedCleanupDecision::Finished
        }
        crate::automation::store::FixedHarnessFinalization::RecoverySealed(error) => {
            ExpiredStartedCleanupDecision::RecoverySealed(error)
        }
        crate::automation::store::FixedHarnessFinalization::RetryUnresolved(error) => {
            ExpiredStartedCleanupDecision::RetainUnresolved(error)
        }
    }
}

fn start_for_service(
    service: &mut AutomationService,
    message: &AuthenticatedMessage<'_>,
    request: &ExecutionAdmissionRequest,
    now: &ClockSample,
    request_deadline: Option<crate::automation::profile_readiness::ProbeDeadline>,
) -> Result<ExecutionStartOutcome, ServiceError> {
    let refusal = refusal_for_service(service, message, request, now, request_deadline)?;
    if refusal != AutomationErrorCode::HarnessUntrusted {
        return Ok(ExecutionStartOutcome::Refused(refusal));
    }

    let stored_request = service
        .store
        .authenticated_request_for_lifecycle(
            &request.lease_id,
            message.subject(),
            message.host_identity(),
        )
        .map_err(ServiceError::from)?;
    let verified = service
        .authority
        .verify_work_order(
            message,
            &stored_request.work_order_authorization,
            now.wall(),
        )
        .map_err(ServiceError::from)?;
    let Some(resolver) = service.activation_resolver.as_ref() else {
        return Ok(ExecutionStartOutcome::Refused(
            AutomationErrorCode::HarnessUntrusted,
        ));
    };
    let activation = resolver
        .resolve(&stored_request, &verified, now, request_deadline)
        .map_err(|_| ServiceError::InvalidRequest)?;
    if !activation.policy.matches_request_binding(
        &stored_request,
        message.subject(),
        message.host_identity(),
    ) {
        return Ok(ExecutionStartOutcome::Refused(
            AutomationErrorCode::HarnessUntrusted,
        ));
    }

    // A live in-process bridge is already the exact idempotent outcome for
    // this lease.  Do not ask the store to spawn a second child and then drop
    // the newly-created opaque holder if insertion races with this map.
    if service.held_fixed_harnesses.contains_key(&request.lease_id) {
        return Ok(ExecutionStartOutcome::Started {
            already_journaled: true,
        });
    }

    let execution_request_id = crate::automation::store::ExecutionRequestId::parse(format!(
        "exec-{}",
        request.lease_id.as_str()
    ))
    .map_err(ServiceError::from)?;
    let admission = service
        .store
        .admit_fixed_harness_session_authenticated(
            &request.lease_id,
            message.subject(),
            message.host_identity(),
            &activation.policy,
            service.service_clock_generation(),
            now,
            &execution_request_id,
        )
        .map_err(execution_store_error)?;
    match admission {
        crate::automation::store::FixedHarnessAdmission::Started(mut held) => {
            if let Err(expired) = crate::automation::store::check_request_deadline_before_effect() {
                let outcome = crate::automation::store::compensate_expired_request(|| {
                    service.store.finalize_fixed_harness(&mut held, now)
                });
                return match expired_started_cleanup_decision(outcome) {
                    ExpiredStartedCleanupDecision::Finished => Err(ServiceError::Store(expired)),
                    ExpiredStartedCleanupDecision::RecoverySealed(error) => {
                        let mut failures = FinalizationFailures::default();
                        failures.push(ServiceError::Store(error));
                        Err(ServiceError::with_finalization_failures(
                            ServiceError::Store(expired),
                            failures,
                        ))
                    }
                    ExpiredStartedCleanupDecision::RetainUnresolved(error) => {
                        held.push_cleanup_cause(expired);
                        if service.retain_fixed_harness_custody(
                            request.lease_id.clone(),
                            *held,
                            Some(error),
                        ) {
                            let mut failures = FinalizationFailures::default();
                            failures.push(ServiceError::Store(error));
                            Err(ServiceError::with_finalization_failures(
                                ServiceError::Store(expired),
                                failures,
                            ))
                        } else {
                            Err(ServiceError::StoreFailed)
                        }
                    }
                };
            }
            if !service.retain_fixed_harness_custody(request.lease_id.clone(), *held, None) {
                return Err(ServiceError::StoreFailed);
            }
            Ok(ExecutionStartOutcome::Started {
                already_journaled: false,
            })
        }
        crate::automation::store::FixedHarnessAdmission::CleanupPending { held, primary } => {
            let retained = service.retain_fixed_harness_custody(
                request.lease_id.clone(),
                *held,
                Some(primary),
            );
            if !retained {
                return Err(ServiceError::StoreFailed);
            }
            Err(crate::automation::service::unresolved_custody_error(
                primary,
            ))
        }
        crate::automation::store::FixedHarnessAdmission::AlreadyJournaled => {
            Ok(ExecutionStartOutcome::Started {
                already_journaled: true,
            })
        }
    }
}

/// Revalidate the lease and current provider readiness before refusing to
/// launch. The current bridge may only start the credential-free fixed fake
/// harness; native provider execution remains explicitly unqualified.
pub(super) fn refusal_for_service(
    service: &mut AutomationService,
    message: &AuthenticatedMessage<'_>,
    request: &ExecutionAdmissionRequest,
    now: &ClockSample,
    request_deadline: Option<crate::automation::profile_readiness::ProbeDeadline>,
) -> Result<AutomationErrorCode, ServiceError> {
    if request.service_generation != service.service_clock_generation().get() {
        return Ok(AutomationErrorCode::GenerationMismatch);
    }

    let inspection = match service.store.inspect_authenticated(
        &request.lease_id,
        message.subject(),
        message.host_identity(),
    ) {
        Ok(inspection) => inspection,
        Err(error) => {
            if AutomationService::fatal_channel_error(&ServiceError::Store(error)) {
                return Err(ServiceError::Store(error));
            }
            return Ok(error.inspect_automation_error(None, &request.lease_id).code);
        }
    };
    let status_code = execution_lease_refusal(inspection.status);
    if let Some(code) = status_code {
        return Ok(code);
    }
    if inspection.effective_policy_digest.is_none()
        || inspection.isolation
            == Some(crate::automation::contracts::IsolationClassification::Unproven)
    {
        return Ok(AutomationErrorCode::IsolationUnproven);
    }

    let readiness = match service.evaluate_profile_readiness_with_deadline(
        message.subject(),
        message.host_identity(),
        &inspection.profile_uid,
        &inspection.profile_ref,
        &inspection.environment,
        inspection.role,
        crate::automation::contracts::ProbeTimeoutMilliseconds::from_value(5_000)
            .map_err(|_| ServiceError::InvalidRequest)?,
        now.wall(),
        request_deadline,
    ) {
        Ok(readiness) => readiness,
        Err(error) if AutomationService::fatal_channel_error(&error) => return Err(error),
        Err(_) => return Ok(AutomationErrorCode::ProfileNotReady),
    };
    if !readiness.ready {
        return Ok(
            crate::automation::service::readiness_refusal(&readiness).into_execution_error_code()
        );
    }

    Ok(AutomationErrorCode::HarnessUntrusted)
}

fn execution_lease_refusal(status: LeaseStatus) -> Option<AutomationErrorCode> {
    match status {
        LeaseStatus::Active => None,
        LeaseStatus::Expired => Some(AutomationErrorCode::LeaseExpired),
        LeaseStatus::Revoked => Some(AutomationErrorCode::LeaseRevoked),
        _ => Some(AutomationErrorCode::LeaseNotActive),
    }
}

fn execution_store_error(error: crate::automation::store::StoreError) -> ServiceError {
    match error {
        crate::automation::store::StoreError::UnsupportedPlatform => {
            ServiceError::UnsupportedPlatform
        }
        crate::automation::store::StoreError::InvalidTransition
        | crate::automation::store::StoreError::ConcurrentMutation => ServiceError::InvalidRequest,
        error => ServiceError::Store(error),
    }
}

trait ExecutionRefusalCode {
    fn into_execution_error_code(self) -> AutomationErrorCode;
}

impl ExecutionRefusalCode for crate::automation::contracts::RefusalCode {
    fn into_execution_error_code(self) -> AutomationErrorCode {
        match self {
            crate::automation::contracts::RefusalCode::IdentityTokenStale => {
                AutomationErrorCode::IdentityTokenStale
            }
            crate::automation::contracts::RefusalCode::HarnessUntrusted => {
                AutomationErrorCode::HarnessUntrusted
            }
            crate::automation::contracts::RefusalCode::PrincipalUnverified => {
                AutomationErrorCode::PrincipalUnverified
            }
            crate::automation::contracts::RefusalCode::PrincipalMismatch => {
                AutomationErrorCode::PrincipalMismatch
            }
            crate::automation::contracts::RefusalCode::OrganizationMismatch => {
                AutomationErrorCode::OrganizationMismatch
            }
            crate::automation::contracts::RefusalCode::WorkspaceMismatch => {
                AutomationErrorCode::WorkspaceMismatch
            }
            crate::automation::contracts::RefusalCode::IsolationUnproven => {
                AutomationErrorCode::IsolationUnproven
            }
            _ => AutomationErrorCode::ProfileNotReady,
        }
    }
}

/// Bind one local response to the exact request that produced it.
///
/// This channel is a bare datagram pair with no envelope, so correlation is
/// the only thing standing between a caller and a frame meant for someone
/// else.  Both published shapes are parsed strictly and matched on the
/// correlation id: a success frame must carry it in `request_id`, a refusal
/// must carry it in `client_request_id` and name the execution-start
/// operation.  Anything else on this channel is discarded rather than
/// forwarded, so an uncorrelated frame can never be read as this request's
/// outcome.
#[cfg(any(target_os = "linux", test))]
fn ensure_correlated_response(
    expected_request_id: &str,
    response: &[u8],
) -> Result<(), ServiceError> {
    crate::automation::json::validate_unique_document(response)
        .map_err(|_| ServiceError::StoreFailed)?;
    let value: serde_json::Value =
        serde_json::from_slice(response).map_err(|_| ServiceError::StoreFailed)?;
    match value.get("schema").and_then(serde_json::Value::as_str) {
        Some(crate::automation::contracts::AUTOMATION_ERROR_SCHEMA) => {
            let error: AutomationError =
                serde_json::from_value(value).map_err(|_| ServiceError::StoreFailed)?;
            let expected = ClientRequestId::parse(expected_request_id.to_owned())
                .map_err(|_| ServiceError::StoreFailed)?;
            if error.operation != AutomationOperation::ExecutionStart
                || error.client_request_id.as_ref() != Some(&expected)
            {
                return Err(ServiceError::StoreFailed);
            }
            Ok(())
        }
        Some(EXECUTION_RESULT_SCHEMA) => {
            let result: ExecutionAdmissionResult =
                serde_json::from_value(value).map_err(|_| ServiceError::StoreFailed)?;
            result.validate(expected_request_id)
        }
        _ => Err(ServiceError::StoreFailed),
    }
}

#[cfg(target_os = "linux")]
pub(super) fn request_local(path: &Path, payload: &[u8]) -> Result<Vec<u8>, ServiceError> {
    // The outbound frame is revalidated rather than trusted, so a caller can
    // never correlate against an id the service would itself refuse.
    let expected_request_id = request_id_from_payload(payload)?;
    let expected_socket = crate::automation::mcp_stdio::snapshot_service_socket(path)
        .map_err(|()| ServiceError::InvalidRequest)?;
    let socket = crate::automation::local_transport::connect(
        path,
        crate::automation::local_transport::CLIENT_IO_TIMEOUT,
    )
    .map_err(|()| ServiceError::CallerUnauthenticated)?;
    if crate::automation::mcp_stdio::snapshot_service_socket(path)
        .map_err(|()| ServiceError::CallerUnauthenticated)?
        != expected_socket
    {
        return Err(ServiceError::CallerUnauthenticated);
    }
    crate::automation::local_transport::send(
        &socket,
        payload,
        crate::automation::local_transport::CLIENT_IO_TIMEOUT,
    )
    .map_err(|()| ServiceError::CallerUnauthenticated)?;
    let response = crate::automation::local_transport::receive(
        &socket,
        crate::automation::mcp::MAX_RECORD_BYTES,
        crate::automation::local_transport::CLIENT_IO_TIMEOUT,
    )
    .map_err(|()| ServiceError::StoreFailed)?;
    ensure_correlated_response(&expected_request_id, &response)?;
    Ok(response)
}

#[cfg(test)]
#[path = "execution_tests.rs"]
mod tests;
