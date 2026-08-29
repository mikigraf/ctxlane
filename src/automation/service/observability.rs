//! Body-free, generation-local service metrics.
//!
//! These counters are intentionally narrower than the durable audit journal:
//! they describe service admission behavior without carrying profile names,
//! principals, repositories, caller identities, request IDs, lease IDs, or
//! any provider material.  They are a diagnostic export seam for a future
//! operator sink, not ambient telemetry and not an authority input.

use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::automation::{
    contracts::{IdentityLeaseResponse, LeaseStatus, SERVICE_METRICS_SCHEMA},
    service::ServiceError,
};

const NANOS_PER_MICROSECOND: u128 = 1_000;

/// Stable, capability-free metrics exported by one service generation.
///
/// All values are monotonic counters or cumulative duration totals.  There
/// are deliberately no metric labels: labels such as profile, principal,
/// repository, caller, lease, or request ID are high-risk attribution data
/// and are not needed for the service-level refusal/readiness budget.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ServiceObservabilitySnapshot {
    pub(crate) schema: &'static str,
    pub(crate) acquisition_attempts: u64,
    pub(crate) acquisition_successes: u64,
    pub(crate) acquisition_refusals: u64,
    pub(crate) acquisition_failures: u64,
    pub(crate) acquisition_rate_limited: u64,
    pub(crate) acquisition_latency_micros_total: u64,
    pub(crate) acquisition_latency_samples: u64,
    pub(crate) readiness_probes: u64,
    pub(crate) readiness_ready: u64,
    pub(crate) readiness_not_ready: u64,
    pub(crate) readiness_failures: u64,
    pub(crate) readiness_rate_limited: u64,
    pub(crate) readiness_latency_micros_total: u64,
    pub(crate) readiness_latency_samples: u64,
    pub(crate) principal_mismatches: u64,
    pub(crate) authentication_failures: u64,
    pub(crate) authentication_rate_limited: u64,
}

impl ServiceObservabilitySnapshot {
    #[must_use]
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Return a bounded JSON object suitable for an operator-owned sink.
    /// Serialization failure is mapped to the same redacted service error as
    /// the other local service projections.
    pub(crate) fn encode(&self) -> Result<Vec<u8>, ServiceError> {
        serde_json::to_vec(self).map_err(|_| ServiceError::StoreFailed)
    }

    fn add_duration(total: &mut u64, duration: Duration) {
        let micros = duration.as_nanos() / NANOS_PER_MICROSECOND;
        let micros = u64::try_from(micros).unwrap_or(u64::MAX);
        *total = total.saturating_add(micros);
    }

    pub(crate) fn record_acquisition(
        &mut self,
        result: &Result<IdentityLeaseResponse, ServiceError>,
        elapsed: Duration,
    ) {
        self.acquisition_attempts = self.acquisition_attempts.saturating_add(1);
        self.acquisition_latency_samples = self.acquisition_latency_samples.saturating_add(1);
        Self::add_duration(&mut self.acquisition_latency_micros_total, elapsed);
        match result {
            Ok(response) if response.status == LeaseStatus::Active => {
                self.acquisition_successes = self.acquisition_successes.saturating_add(1);
            }
            Ok(response) if response.status == LeaseStatus::Refused => {
                self.acquisition_refusals = self.acquisition_refusals.saturating_add(1);
            }
            Err(ServiceError::RateLimited) => {
                self.acquisition_rate_limited = self.acquisition_rate_limited.saturating_add(1);
                self.acquisition_failures = self.acquisition_failures.saturating_add(1);
            }
            Ok(_) | Err(_) => {
                self.acquisition_failures = self.acquisition_failures.saturating_add(1);
            }
        }
    }

    pub(crate) fn record_readiness(
        &mut self,
        result: &Result<crate::automation::contracts::AutomationReadiness, ServiceError>,
        elapsed: Duration,
    ) {
        self.readiness_probes = self.readiness_probes.saturating_add(1);
        self.readiness_latency_samples = self.readiness_latency_samples.saturating_add(1);
        Self::add_duration(&mut self.readiness_latency_micros_total, elapsed);
        match result {
            Ok(readiness) if readiness.ready => {
                self.readiness_ready = self.readiness_ready.saturating_add(1);
            }
            Ok(_) => {
                self.readiness_not_ready = self.readiness_not_ready.saturating_add(1);
            }
            Err(ServiceError::RateLimited) => {
                self.readiness_rate_limited = self.readiness_rate_limited.saturating_add(1);
                self.readiness_failures = self.readiness_failures.saturating_add(1);
            }
            Err(_) => {
                self.readiness_failures = self.readiness_failures.saturating_add(1);
            }
        }
    }

    pub(crate) fn record_principal_mismatch(&mut self) {
        self.principal_mismatches = self.principal_mismatches.saturating_add(1);
    }

    pub(crate) fn record_authentication_failure(&mut self, rate_limited: bool) {
        self.authentication_failures = self.authentication_failures.saturating_add(1);
        if rate_limited {
            self.authentication_rate_limited = self.authentication_rate_limited.saturating_add(1);
        }
    }
}

impl Default for ServiceObservabilitySnapshot {
    fn default() -> Self {
        Self {
            schema: SERVICE_METRICS_SCHEMA,
            acquisition_attempts: 0,
            acquisition_successes: 0,
            acquisition_refusals: 0,
            acquisition_failures: 0,
            acquisition_rate_limited: 0,
            acquisition_latency_micros_total: 0,
            acquisition_latency_samples: 0,
            readiness_probes: 0,
            readiness_ready: 0,
            readiness_not_ready: 0,
            readiness_failures: 0,
            readiness_rate_limited: 0,
            readiness_latency_micros_total: 0,
            readiness_latency_samples: 0,
            principal_mismatches: 0,
            authentication_failures: 0,
            authentication_rate_limited: 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn empty_metrics_are_schema_stable_and_secret_free() {
        let snapshot = ServiceObservabilitySnapshot::new();
        let bytes = snapshot
            .encode()
            .unwrap_or_else(|error| panic!("encode metrics: {error:?}"));
        let value: serde_json::Value = serde_json::from_slice(&bytes)
            .unwrap_or_else(|error| panic!("decode metrics: {error}"));
        assert_eq!(value["schema"], SERVICE_METRICS_SCHEMA);
        assert_eq!(value["acquisition_attempts"], 0);
        assert_eq!(value["readiness_probes"], 0);
        assert_eq!(value.as_object().map(serde_json::Map::len), Some(18));
        let rendered = String::from_utf8_lossy(&bytes);
        // The metric names intentionally include aggregate categories such as
        // `principal_mismatches`; the assertion is about secret-bearing values
        // and attribution labels, not those fixed schema keys.
        for forbidden in [
            "service-account:",
            "github:",
            "lease_01",
            "request_01",
            "sha256:",
            "token-value",
        ] {
            assert!(!rendered.contains(forbidden), "metric contains {forbidden}");
        }
    }

    #[test]
    fn failure_classes_are_counted_without_labels() {
        let mut snapshot = ServiceObservabilitySnapshot::new();
        snapshot.record_acquisition(&Err(ServiceError::RateLimited), Duration::from_micros(12));
        snapshot.record_authentication_failure(true);
        snapshot.record_principal_mismatch();
        assert_eq!(snapshot.acquisition_attempts, 1);
        assert_eq!(snapshot.acquisition_rate_limited, 1);
        assert_eq!(snapshot.acquisition_latency_micros_total, 12);
        assert_eq!(snapshot.authentication_failures, 1);
        assert_eq!(snapshot.authentication_rate_limited, 1);
        assert_eq!(snapshot.principal_mismatches, 1);
    }
}
