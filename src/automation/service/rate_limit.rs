//! In-memory service admission rate limits.
//!
//! The limiter is deliberately scoped to one service generation.  It keeps
//! only typed caller/host references and counters; payloads, credentials, and
//! provider identity material never enter the key or the diagnostic surface.

use std::{collections::HashMap, time::Instant};

use crate::automation::{
    authority::{ControllerRateLimits, RateLimit},
    contracts::{CallerSubject, HostIdentity},
};

const MAX_KEYS: usize = 256;
const NANOS_PER_MINUTE: u128 = 60_000_000_000;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) enum RateLimitKind {
    Acquisition,
    ReadinessProbe,
    AuthenticationFailure,
    PrincipalMismatch,
}

#[derive(Clone, Copy, Debug)]
struct Counter {
    last_refill: Instant,
    tokens: u32,
    fractional_nanos: u128,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct CallerHostKey {
    caller: CallerSubject,
    host: HostIdentity,
}

/// A bounded, generation-local token bucket.
pub(crate) struct ServiceRateLimiter {
    keyed: HashMap<(CallerHostKey, RateLimitKind), Counter>,
    global: HashMap<RateLimitKind, Counter>,
}

impl ServiceRateLimiter {
    #[must_use]
    pub(crate) fn new() -> Self {
        Self {
            keyed: HashMap::new(),
            global: HashMap::new(),
        }
    }

    /// Consume one keyed admission token using the caller's operator-configured
    /// budget. Provider work is never performed while this gate runs.
    pub(crate) fn allow(
        &mut self,
        now: Instant,
        kind: RateLimitKind,
        caller: &CallerSubject,
        host: &HostIdentity,
        limits: ControllerRateLimits,
    ) -> bool {
        let Some(budget) = keyed_budget(kind, limits) else {
            return false;
        };
        let key = CallerHostKey {
            caller: caller.clone(),
            host: host.clone(),
        };
        Self::allow_counter(now, &mut self.keyed, (key, kind), budget)
    }

    /// Consume one global token for failures where no authenticated caller is
    /// available (for example, malformed peer credentials). The budget is
    /// service-global and comes from the operator authority configuration.
    pub(crate) fn allow_global(
        &mut self,
        now: Instant,
        kind: RateLimitKind,
        budget: RateLimit,
    ) -> bool {
        Self::allow_counter(now, &mut self.global, kind, budget)
    }

    fn allow_counter<K: Eq + std::hash::Hash>(
        now: Instant,
        counters: &mut HashMap<K, Counter>,
        key: K,
        budget: RateLimit,
    ) -> bool {
        if counters.len() >= MAX_KEYS && !counters.contains_key(&key) {
            return false;
        }
        let counter = counters.entry(key).or_insert(Counter {
            last_refill: now,
            tokens: budget.burst,
            fractional_nanos: 0,
        });
        refill(counter, now, budget);
        if counter.tokens == 0 {
            false
        } else {
            counter.tokens -= 1;
            true
        }
    }
}

fn keyed_budget(kind: RateLimitKind, limits: ControllerRateLimits) -> Option<RateLimit> {
    match kind {
        RateLimitKind::Acquisition => Some(limits.acquire),
        RateLimitKind::ReadinessProbe => Some(limits.readiness),
        RateLimitKind::PrincipalMismatch => Some(limits.principal_mismatch),
        RateLimitKind::AuthenticationFailure => None,
    }
}

fn refill(counter: &mut Counter, now: Instant, budget: RateLimit) {
    if budget.burst == 0 || budget.refill_per_minute == 0 {
        counter.tokens = 0;
        counter.fractional_nanos = 0;
        counter.last_refill = now;
        return;
    }

    let elapsed = now.duration_since(counter.last_refill).as_nanos();
    let scaled = elapsed
        .saturating_mul(u128::from(budget.refill_per_minute))
        .saturating_add(counter.fractional_nanos);
    let produced = scaled / NANOS_PER_MINUTE;
    counter.fractional_nanos = scaled % NANOS_PER_MINUTE;
    counter.last_refill = now;

    if produced == 0 {
        return;
    }

    let produced = u32::try_from(produced).unwrap_or(u32::MAX);
    let available = budget.burst.saturating_sub(counter.tokens);
    counter.tokens = counter.tokens.saturating_add(produced.min(available));
    if produced >= available {
        // Refill beyond the bucket capacity is intentionally discarded.
        counter.fractional_nanos = 0;
    }
}

impl Default for ServiceRateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn caller(value: &str) -> CallerSubject {
        CallerSubject::parse(format!("caller:{value}")).unwrap_or_else(|_| panic!("caller"))
    }

    fn host(value: &str) -> HostIdentity {
        HostIdentity::parse(format!("host:{value}")).unwrap_or_else(|_| panic!("host"))
    }

    fn rate(refill_per_minute: u32, burst: u32) -> RateLimit {
        RateLimit {
            refill_per_minute,
            burst,
        }
    }

    fn limits() -> ControllerRateLimits {
        ControllerRateLimits {
            acquire: rate(60, 2),
            readiness: rate(60, 3),
            principal_mismatch: rate(60, 4),
        }
    }

    #[test]
    fn keyed_budgets_use_each_configured_controller_limit() {
        let mut limiter = ServiceRateLimiter::new();
        let now = Instant::now();
        let caller_one = caller("one");
        let host = host("one");
        let limits = limits();

        for _ in 0..2 {
            assert!(limiter.allow(now, RateLimitKind::Acquisition, &caller_one, &host, limits));
        }
        assert!(!limiter.allow(now, RateLimitKind::Acquisition, &caller_one, &host, limits));

        for _ in 0..3 {
            assert!(limiter.allow(
                now,
                RateLimitKind::ReadinessProbe,
                &caller_one,
                &host,
                limits
            ));
        }
        assert!(!limiter.allow(
            now,
            RateLimitKind::ReadinessProbe,
            &caller_one,
            &host,
            limits
        ));

        for _ in 0..4 {
            assert!(limiter.allow(
                now,
                RateLimitKind::PrincipalMismatch,
                &caller_one,
                &host,
                limits
            ));
        }
        assert!(!limiter.allow(
            now,
            RateLimitKind::PrincipalMismatch,
            &caller_one,
            &host,
            limits
        ));

        assert!(limiter.allow(
            now,
            RateLimitKind::Acquisition,
            &caller("two"),
            &host,
            limits
        ));
    }

    #[test]
    fn configured_refill_restores_one_token_without_exceeding_burst() {
        let mut limiter = ServiceRateLimiter::new();
        let start = Instant::now();
        let caller_one = caller("one");
        let host = host("one");
        let limits = ControllerRateLimits {
            acquire: rate(60, 2),
            readiness: rate(1, 1),
            principal_mismatch: rate(1, 1),
        };
        assert!(limiter.allow(
            start,
            RateLimitKind::Acquisition,
            &caller_one,
            &host,
            limits
        ));
        assert!(limiter.allow(
            start,
            RateLimitKind::Acquisition,
            &caller_one,
            &host,
            limits
        ));
        assert!(!limiter.allow(
            start,
            RateLimitKind::Acquisition,
            &caller_one,
            &host,
            limits
        ));
        let one_second_later = start + std::time::Duration::from_secs(1);
        assert!(limiter.allow(
            one_second_later,
            RateLimitKind::Acquisition,
            &caller_one,
            &host,
            limits
        ));
        assert!(!limiter.allow(
            one_second_later,
            RateLimitKind::Acquisition,
            &caller_one,
            &host,
            limits
        ));
    }

    #[test]
    fn configured_global_auth_budget_is_enforced_and_refills() {
        let mut limiter = ServiceRateLimiter::new();
        let start = Instant::now();
        let budget = rate(60, 2);
        for _ in 0..2 {
            assert!(limiter.allow_global(start, RateLimitKind::AuthenticationFailure, budget));
        }
        assert!(!limiter.allow_global(start, RateLimitKind::AuthenticationFailure, budget));
        for _ in 0..32 {
            assert!(!limiter.allow_global(start, RateLimitKind::AuthenticationFailure, budget));
        }
        assert!(
            limiter.allow(
                start,
                RateLimitKind::Acquisition,
                &caller("still-available"),
                &host("still-available"),
                limits(),
            ),
            "an exhausted authentication budget must not poison authenticated admission"
        );
        let one_second_later = start + std::time::Duration::from_secs(1);
        assert!(limiter.allow_global(
            one_second_later,
            RateLimitKind::AuthenticationFailure,
            budget
        ));
        assert!(!limiter.allow_global(
            one_second_later,
            RateLimitKind::AuthenticationFailure,
            budget
        ));
    }
}
