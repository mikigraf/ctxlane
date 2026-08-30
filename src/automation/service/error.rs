use thiserror::Error;

use crate::automation::{
    authority::ProofError,
    contracts::{
        AutomationError, AutomationErrorCode, AutomationErrorSchema, AutomationOperation,
        ClientRequestId,
    },
    store::StoreError,
};

#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub(crate) enum ServiceError {
    #[error("the request payload is invalid")]
    InvalidPayload,
    #[error("the work-order proof is invalid")]
    ProofInvalid,
    #[error("the request authorization is invalid")]
    AuthorizationInvalid,
    #[error("the request is invalid")]
    InvalidRequest,
    #[error("the service rate limit was exceeded")]
    RateLimited,
    #[error("store operation failed")]
    StoreFailed,
    #[error("store operation failed")]
    Store(StoreError),
    #[error("lease lifecycle mutation is unavailable without durable operation replay")]
    LifecycleMutationUnavailable,
    #[error("the caller is not authenticated")]
    CallerUnauthenticated,
    #[error("this platform does not support the automation service")]
    UnsupportedPlatform,
    #[error("service is draining unresolved process custody: primary={primary:?}")]
    UnresolvedCustody { primary: ServiceFailureCause },
    #[error(
        "service failed and fixed-harness finalization also failed: primary={primary:?}, finalization={finalization:?}"
    )]
    FatalDrainFailed {
        primary: ServiceFailureCause,
        finalization: FinalizationFailures,
    },
    #[error("service finalization failed: {finalization:?}")]
    FinalizationFailed { finalization: FinalizationFailures },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ServiceFailureCause {
    InvalidPayload,
    ProofInvalid,
    AuthorizationInvalid,
    InvalidRequest,
    RateLimited,
    StoreFailed,
    Store(StoreError),
    LifecycleMutationUnavailable,
    CallerUnauthenticated,
    UnsupportedPlatform,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct FinalizationFailures {
    causes: Vec<ServiceFailureCause>,
}

impl FinalizationFailures {
    pub(crate) fn from_causes(causes: Vec<ServiceFailureCause>) -> Self {
        Self { causes }
    }

    pub(crate) fn push(&mut self, error: ServiceError) {
        self.causes.push(error.into());
    }

    pub(crate) fn append(&mut self, other: &mut Self) {
        self.causes.append(&mut other.causes);
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.causes.is_empty()
    }

    #[cfg(test)]
    pub(crate) fn causes(&self) -> &[ServiceFailureCause] {
        &self.causes
    }
}

impl From<ServiceError> for ServiceFailureCause {
    fn from(error: ServiceError) -> Self {
        match error {
            ServiceError::InvalidPayload => Self::InvalidPayload,
            ServiceError::ProofInvalid => Self::ProofInvalid,
            ServiceError::AuthorizationInvalid => Self::AuthorizationInvalid,
            ServiceError::InvalidRequest => Self::InvalidRequest,
            ServiceError::RateLimited => Self::RateLimited,
            ServiceError::StoreFailed => Self::StoreFailed,
            ServiceError::Store(error) => Self::Store(error),
            ServiceError::LifecycleMutationUnavailable => Self::LifecycleMutationUnavailable,
            ServiceError::CallerUnauthenticated => Self::CallerUnauthenticated,
            ServiceError::UnsupportedPlatform => Self::UnsupportedPlatform,
            ServiceError::UnresolvedCustody { primary }
            | ServiceError::FatalDrainFailed { primary, .. } => primary,
            ServiceError::FinalizationFailed { finalization } => finalization
                .causes
                .into_iter()
                .next()
                .unwrap_or(Self::StoreFailed),
        }
    }
}

impl ServiceError {
    pub(crate) fn with_finalization_failures(
        primary: Self,
        mut finalization: FinalizationFailures,
    ) -> Self {
        if let Self::FatalDrainFailed {
            primary,
            finalization: mut prior,
        } = primary
        {
            prior.append(&mut finalization);
            return Self::FatalDrainFailed {
                primary,
                finalization: prior,
            };
        }
        Self::FatalDrainFailed {
            primary: primary.into(),
            finalization,
        }
    }

    pub(crate) fn finalization_failed(finalization: FinalizationFailures) -> Self {
        Self::FinalizationFailed { finalization }
    }
}

impl From<ProofError> for ServiceError {
    fn from(_: ProofError) -> Self {
        Self::ProofInvalid
    }
}

impl From<StoreError> for ServiceError {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

impl ServiceError {
    pub(crate) fn automation_error(
        self,
        operation: AutomationOperation,
        client_request_id: Option<ClientRequestId>,
    ) -> AutomationError {
        let code = match self {
            Self::InvalidPayload | Self::InvalidRequest | Self::AuthorizationInvalid => {
                AutomationErrorCode::InvalidRequest
            }
            Self::RateLimited => AutomationErrorCode::RateLimited,
            Self::ProofInvalid => AutomationErrorCode::CallerUnauthorized,
            Self::CallerUnauthenticated => AutomationErrorCode::CallerUnauthenticated,
            Self::StoreFailed
            | Self::LifecycleMutationUnavailable
            | Self::UnresolvedCustody { .. }
            | Self::FatalDrainFailed { .. }
            | Self::FinalizationFailed { .. } => AutomationErrorCode::StoreUnavailable,
            Self::Store(error) => {
                if operation == AutomationOperation::LeaseAcquire {
                    return error.acquire_automation_error(client_request_id);
                }
                AutomationErrorCode::StoreUnavailable
            }
            // Mutation retries must return the original committed result. The
            // current store has no operation journal keyed by the MCP request
            // ID, so keep this boundary explicitly closed rather than exposing
            // a non-idempotent terminal mutator through MCP.
            Self::UnsupportedPlatform => AutomationErrorCode::UnsupportedPlatform,
        };

        AutomationError {
            schema: AutomationErrorSchema,
            operation,
            code,
            client_request_id,
            lease_id: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::automation::store::StoreError;

    #[test]
    fn store_error_idempotency_conflict_projects_identically() {
        let store_error = StoreError::IdempotencyConflict;
        let service_error = ServiceError::Store(store_error);

        let service_projection =
            service_error.automation_error(AutomationOperation::LeaseAcquire, None);
        let store_projection = store_error.acquire_automation_error(None);

        assert_eq!(service_projection.code, store_projection.code);
        assert_eq!(
            service_projection.code,
            AutomationErrorCode::IdempotencyConflict
        );
    }

    #[test]
    fn store_error_unsupported_schema_projects_identically() {
        let store_error = StoreError::UnsupportedSchema;
        let service_error = ServiceError::Store(store_error);

        let service_projection =
            service_error.automation_error(AutomationOperation::LeaseAcquire, None);
        let store_projection = store_error.acquire_automation_error(None);

        assert_eq!(service_projection.code, store_projection.code);
        assert_eq!(
            service_projection.code,
            AutomationErrorCode::UnsupportedSchema
        );
    }

    #[test]
    fn store_error_recovery_required_projects_identically() {
        let store_error = StoreError::RecoveryRequired;
        let service_error = ServiceError::Store(store_error);

        let service_projection =
            service_error.automation_error(AutomationOperation::LeaseAcquire, None);
        let store_projection = store_error.acquire_automation_error(None);

        assert_eq!(service_projection.code, store_projection.code);
        assert_eq!(
            service_projection.code,
            AutomationErrorCode::ServiceRecovering
        );
    }

    #[test]
    fn store_error_invalid_request_projects_identically() {
        let store_error = StoreError::InvalidRequest;
        let service_error = ServiceError::Store(store_error);

        let service_projection =
            service_error.automation_error(AutomationOperation::LeaseAcquire, None);
        let store_projection = store_error.acquire_automation_error(None);

        assert_eq!(service_projection.code, store_projection.code);
        assert_eq!(service_projection.code, AutomationErrorCode::InvalidRequest);
    }

    #[test]
    fn store_error_concurrent_mutation_projects_identically() {
        let store_error = StoreError::ConcurrentMutation;
        let service_error = ServiceError::Store(store_error);

        let service_projection =
            service_error.automation_error(AutomationOperation::LeaseAcquire, None);
        let store_projection = store_error.acquire_automation_error(None);

        assert_eq!(service_projection.code, store_projection.code);
        assert_eq!(
            service_projection.code,
            AutomationErrorCode::StoreUnavailable
        );
    }

    #[test]
    fn store_error_projections_have_no_lease_id() {
        let store_error = StoreError::IdempotencyConflict;
        let service_error = ServiceError::Store(store_error);

        let service_projection =
            service_error.automation_error(AutomationOperation::LeaseAcquire, None);

        assert!(service_projection.lease_id.is_none());
    }

    #[test]
    fn lifecycle_mutation_unavailability_is_a_typed_common_refusal() {
        let client_request_id: ClientRequestId = "req_01ARZ3NDEKTSV4RRFFQ69G5FAV"
            .parse()
            .unwrap_or_else(|error| panic!("client request id: {error}"));
        let projected = ServiceError::LifecycleMutationUnavailable.automation_error(
            AutomationOperation::LeaseClose,
            Some(client_request_id.clone()),
        );
        assert_eq!(projected.code, AutomationErrorCode::StoreUnavailable);
        assert_eq!(projected.client_request_id, Some(client_request_id));
        assert!(projected.lease_id.is_none());
        assert!(projected.validate().is_ok());
    }

    #[test]
    fn rate_limit_projects_to_the_stable_wire_code() {
        let projected =
            ServiceError::RateLimited.automation_error(AutomationOperation::ProfileReadiness, None);
        assert_eq!(projected.code, AutomationErrorCode::RateLimited);
        assert!(projected.validate().is_ok());
    }

    #[test]
    fn fatal_drain_failure_preserves_both_store_causes() {
        let combined = ServiceError::with_finalization_failures(
            ServiceError::Store(StoreError::DatabaseUnavailable),
            FinalizationFailures::from_causes(vec![
                ServiceFailureCause::Store(StoreError::IntegrityCheckFailed),
                ServiceFailureCause::Store(StoreError::ObservationUnavailable),
            ]),
        );
        assert_eq!(
            combined,
            ServiceError::FatalDrainFailed {
                primary: ServiceFailureCause::Store(StoreError::DatabaseUnavailable),
                finalization: FinalizationFailures::from_causes(vec![
                    ServiceFailureCause::Store(StoreError::IntegrityCheckFailed),
                    ServiceFailureCause::Store(StoreError::ObservationUnavailable),
                ]),
            }
        );
    }

    #[test]
    fn unresolved_custody_becomes_drain_failure_only_when_finalization_fails() {
        let primary = ServiceFailureCause::Store(StoreError::RequestDeadlineExceeded);
        let combined = ServiceError::with_finalization_failures(
            ServiceError::UnresolvedCustody { primary },
            FinalizationFailures::from_causes(vec![ServiceFailureCause::Store(
                StoreError::ObservationUnavailable,
            )]),
        );

        assert_eq!(
            combined,
            ServiceError::FatalDrainFailed {
                primary,
                finalization: FinalizationFailures::from_causes(vec![ServiceFailureCause::Store(
                    StoreError::ObservationUnavailable
                ),]),
            }
        );
    }
}
