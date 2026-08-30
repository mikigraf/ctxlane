//! Pure profile-readiness evaluation for the authenticated MCP service.
//!
//! This evaluator never reads credentials, performs provider requests, starts
//! a harness, or grants a lease. Missing runtime evidence is represented as a
//! closed readiness failure/unknown result, so a caller cannot turn metadata
//! alone into execution authority.

use crate::{
    automation::policy::{ControllerPolicy, ProfilePolicy},
    automation::{
        authority::PreparedAuthority,
        contracts::{
            AgentRole, AutomationAuthMode, AutomationReadiness, CallerSubject, EnvironmentName,
            ExecutionHandle, HostIdentity, IsolationClassification, PrincipalRef, ProbeCost,
            ProbeTimeoutMilliseconds, ProfileRef, ProfileUid, Provider, ReadinessCheck,
            ReadinessChecks, ReadinessReasonCode, ReadinessSchema, ReadinessStatus, UtcTimestamp,
            WorkspaceRef,
        },
    },
    model::{ClaudeAuth, CodexAuth, Config, Profile},
};
use std::{
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};

#[path = "codex_wif_readiness.rs"]
mod codex_wif_readiness;
#[allow(unused_imports)]
pub(crate) use codex_wif_readiness::CodexWifReadinessAdapter;

/// Build the production provider probe for one configured profile.
///
/// This is deliberately a per-request selector instead of a startup-time
/// adapter registry: loading the service must not inspect token files, and a
/// stale/changed profile cannot reuse an adapter bound to another profile.
/// Only Codex WIF has a trust-root-backed probe today.  Every other provider
/// or authentication mode remains on the sealed, fail-closed path.
pub(crate) fn production_adapter_for_profile(
    profile_uid: &ProfileUid,
    profile_ref: &ProfileRef,
    profile: &Profile,
) -> Option<CodexWifReadinessAdapter> {
    let Profile::Codex {
        auth: CodexAuth::Wif,
        wif: Some(wif),
        ..
    } = profile
    else {
        return None;
    };

    // Readiness receipts do not carry an execution handle.  The adapter's
    // internal evidence shape predates this reporting-only path and requires
    // one, so use a fixed opaque sentinel that can never identify a running
    // process.  Production service construction does not install an
    // activation resolver, and this adapter must never be used for lease
    // activation.
    let execution_handle = "exec_00000000000000000000000000".parse().ok()?;
    Some(CodexWifReadinessAdapter::new(
        profile_uid.clone(),
        profile_ref.clone(),
        wif,
        execution_handle,
    ))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ReadinessRefusal {
    InvalidMetadata,
    CallerUnauthorized,
    ProfileNotFound,
    ProviderMismatch,
    ProbeTimedOut,
}

/// Monotonic, capability-free cancellation boundary for one provider probe.
/// Adapters must check it before and after every potentially blocking step.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ProbeDeadline(Instant);

impl ProbeDeadline {
    #[must_use]
    #[allow(dead_code)] // Runtime-only absolute request-deadline constructor.
    pub(crate) const fn at(deadline: Instant) -> Self {
        Self(deadline)
    }

    #[must_use]
    pub(crate) fn after(timeout: Duration) -> Self {
        let now = Instant::now();
        Self(now.checked_add(timeout).unwrap_or(now))
    }

    #[must_use]
    pub(crate) fn expired(self) -> bool {
        Instant::now() >= self.0
    }

    #[must_use]
    pub(crate) fn remaining(self) -> Duration {
        self.0.saturating_duration_since(Instant::now())
    }

    pub(crate) fn check(self) -> Result<(), ReadinessRefusal> {
        if self.expired() {
            Err(ReadinessRefusal::ProbeTimedOut)
        } else {
            Ok(())
        }
    }

    #[must_use]
    pub(crate) fn capped_by(self, enclosing: Option<Self>) -> Self {
        enclosing.map_or(self, |deadline| Self(self.0.min(deadline.0)))
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) const fn instant(self) -> Instant {
        self.0
    }
}

/// The non-secret runtime evidence supplied by an explicitly selected
/// provider adapter.  This is deliberately an evidence value rather than a
/// credential transport: it contains no token, path, vendor home, or
/// environment value.  The production service has no default adapter, so
/// absent evidence continues to refuse activation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ProviderReadinessEvidence {
    pub(crate) credential_source_available: ReadinessCheck,
    pub(crate) identity_token_current: ReadinessCheck,
    pub(crate) harness_trusted: ReadinessCheck,
    pub(crate) provider_principal_verified: ReadinessCheck,
    pub(crate) expected_tenant_verified: ReadinessCheck,
    pub(crate) isolation: IsolationClassification,
    pub(crate) principal_ref: PrincipalRef,
    pub(crate) workspace_ref: WorkspaceRef,
    pub(crate) execution_handle: ExecutionHandle,
    pub(crate) probe_cost: ProbeCost,
    /// Unix expiry of a provider credential, when the injected adapter can
    /// prove one.  This is retained only to bound the readiness receipt; it
    /// is never serialized or exposed to the provider worker.
    pub(crate) credential_expires_at: Option<i64>,
}

impl ProviderReadinessEvidence {
    /// Construct deterministic all-pass evidence for a fake/provider adapter.
    /// The caller supplies only non-secret attribution handles; no credential
    /// source or token is accepted here.
    #[allow(dead_code)] // Injected-only seam: production installs no adapter.
    pub(crate) fn ready(
        auth_mode: AutomationAuthMode,
        principal_ref: PrincipalRef,
        workspace_ref: WorkspaceRef,
        execution_handle: ExecutionHandle,
        isolation: IsolationClassification,
    ) -> Self {
        Self {
            credential_source_available: ReadinessCheck {
                status: ReadinessStatus::Pass,
                reason_code: None,
            },
            identity_token_current: if auth_mode == AutomationAuthMode::Wif {
                ReadinessCheck {
                    status: ReadinessStatus::Pass,
                    reason_code: None,
                }
            } else {
                ReadinessCheck {
                    status: ReadinessStatus::NotApplicable,
                    reason_code: Some(ReadinessReasonCode::NotApplicable),
                }
            },
            harness_trusted: ReadinessCheck {
                status: ReadinessStatus::Pass,
                reason_code: None,
            },
            provider_principal_verified: ReadinessCheck {
                status: ReadinessStatus::Pass,
                reason_code: None,
            },
            expected_tenant_verified: ReadinessCheck {
                status: ReadinessStatus::Pass,
                reason_code: None,
            },
            isolation,
            principal_ref,
            workspace_ref,
            execution_handle,
            probe_cost: ProbeCost::None,
            credential_expires_at: None,
        }
    }
}

/// Query passed to a provider adapter.  All fields are bounded, non-secret
/// attribution; an adapter cannot obtain a profile path or credential from
/// this interface.
#[allow(dead_code)] // Read only by injected adapters, never by production code.
pub(crate) struct ProviderReadinessQuery<'a> {
    pub(crate) profile_uid: &'a ProfileUid,
    pub(crate) profile_ref: &'a ProfileRef,
    pub(crate) provider: Provider,
    pub(crate) auth_mode: AutomationAuthMode,
    pub(crate) environment: &'a EnvironmentName,
    pub(crate) role: AgentRole,
    pub(crate) now: &'a UtcTimestamp,
    pub(crate) deadline: ProbeDeadline,
}

/// Explicit provider-runtime seam.  Implementations must return fresh,
/// non-secret evidence for the exact query; they do not receive credentials.
pub(crate) trait ProviderReadinessAdapter: Send + Sync {
    fn probe(
        &self,
        query: &ProviderReadinessQuery<'_>,
    ) -> Result<ProviderReadinessEvidence, ReadinessRefusal>;
}

const BOUNDED_PROBE_WORKERS: usize = 4;
const BOUNDED_PROBE_QUEUE: usize = 8;
static BOUNDED_PROBE_POOL: OnceLock<Result<ProbePool, ProbePoolCreateError>> = OnceLock::new();

#[derive(Default)]
struct ProbeWorkCounters {
    active: AtomicUsize,
    queued: AtomicUsize,
    peak_active: AtomicUsize,
    peak_queued: AtomicUsize,
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ProbeWorkSnapshot {
    active: usize,
    queued: usize,
    peak_active: usize,
    peak_queued: usize,
}

impl ProbeWorkCounters {
    #[cfg(test)]
    fn snapshot(&self) -> ProbeWorkSnapshot {
        ProbeWorkSnapshot {
            active: self.active.load(Ordering::Relaxed),
            queued: self.queued.load(Ordering::Relaxed),
            peak_active: self.peak_active.load(Ordering::Relaxed),
            peak_queued: self.peak_queued.load(Ordering::Relaxed),
        }
    }
}

struct OwnedProviderReadinessQuery {
    profile_uid: ProfileUid,
    profile_ref: ProfileRef,
    provider: Provider,
    auth_mode: AutomationAuthMode,
    environment: EnvironmentName,
    role: AgentRole,
    now: UtcTimestamp,
    deadline: ProbeDeadline,
}

impl OwnedProviderReadinessQuery {
    fn from_borrowed(query: &ProviderReadinessQuery<'_>) -> Self {
        Self {
            profile_uid: query.profile_uid.clone(),
            profile_ref: query.profile_ref.clone(),
            provider: query.provider,
            auth_mode: query.auth_mode,
            environment: query.environment.clone(),
            role: query.role,
            now: query.now.clone(),
            deadline: query.deadline,
        }
    }

    fn borrowed(&self) -> ProviderReadinessQuery<'_> {
        ProviderReadinessQuery {
            profile_uid: &self.profile_uid,
            profile_ref: &self.profile_ref,
            provider: self.provider,
            auth_mode: self.auth_mode,
            environment: &self.environment,
            role: self.role,
            now: &self.now,
            deadline: self.deadline,
        }
    }
}

struct ProbeJob {
    adapter: Arc<dyn ProviderReadinessAdapter>,
    query: OwnedProviderReadinessQuery,
    reply: mpsc::SyncSender<Result<ProviderReadinessEvidence, ReadinessRefusal>>,
    counters: Arc<ProbeWorkCounters>,
}

fn record_peak(peak: &AtomicUsize, value: usize) {
    let mut observed = peak.load(Ordering::Relaxed);
    while value > observed {
        match peak.compare_exchange_weak(observed, value, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => break,
            Err(next) => observed = next,
        }
    }
}

fn try_reserve_queued_probe(counters: &ProbeWorkCounters) -> bool {
    let mut queued = counters.queued.load(Ordering::Relaxed);
    loop {
        if queued >= BOUNDED_PROBE_QUEUE {
            return false;
        }
        match counters.queued.compare_exchange_weak(
            queued,
            queued + 1,
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => {
                record_peak(&counters.peak_queued, queued + 1);
                return true;
            }
            Err(next) => queued = next,
        }
    }
}

fn run_probe_job(job: ProbeJob) {
    run_probe_job_with_gate(job, || {});
}

fn run_probe_job_with_gate(job: ProbeJob, before_adapter: impl FnOnce()) {
    let ProbeJob {
        adapter,
        query,
        reply,
        counters,
    } = job;
    counters.queued.fetch_sub(1, Ordering::Relaxed);
    if query.deadline.expired() {
        let _ = reply.try_send(Err(ReadinessRefusal::ProbeTimedOut));
        return;
    }
    let active = counters.active.fetch_add(1, Ordering::Relaxed) + 1;
    record_peak(&counters.peak_active, active);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        before_adapter();
        query.deadline.check()?;
        adapter.probe(&query.borrowed())
    }))
    .unwrap_or(Err(ReadinessRefusal::ProbeTimedOut));
    counters.active.fetch_sub(1, Ordering::Relaxed);
    let result = if query.deadline.expired() {
        Err(ReadinessRefusal::ProbeTimedOut)
    } else {
        result
    };
    let _ = reply.try_send(result);
}

struct LiveProbeWorker(Arc<AtomicUsize>);

impl LiveProbeWorker {
    fn started(live_workers: Arc<AtomicUsize>) -> Self {
        live_workers.fetch_add(1, Ordering::Relaxed);
        Self(live_workers)
    }
}

impl Drop for LiveProbeWorker {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

#[derive(Debug)]
struct ProbePoolCreateError {
    #[allow(dead_code)]
    live_workers_after_cleanup: usize,
}

#[cfg(any(target_os = "linux", test))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ProbeShutdown {
    Complete,
    TimedOut,
}

struct ProbePool {
    sender: Mutex<Option<mpsc::SyncSender<ProbeJob>>>,
    #[allow(dead_code)] // owns worker joins on non-Linux library consumers
    workers: Mutex<Vec<std::thread::JoinHandle<()>>>,
    counters: Arc<ProbeWorkCounters>,
    #[allow(dead_code)]
    live_workers: Arc<AtomicUsize>,
}

impl ProbePool {
    fn create(simulated_spawn_failure: Option<usize>) -> Result<Self, ProbePoolCreateError> {
        let (sender, receiver) = mpsc::sync_channel::<ProbeJob>(BOUNDED_PROBE_QUEUE);
        let receiver = Arc::new(Mutex::new(receiver));
        let live_workers = Arc::new(AtomicUsize::new(0));
        let mut workers: Vec<std::thread::JoinHandle<()>> =
            Vec::with_capacity(BOUNDED_PROBE_WORKERS);
        for index in 0..BOUNDED_PROBE_WORKERS {
            if simulated_spawn_failure == Some(index) {
                drop(sender);
                for worker in workers {
                    let _ = worker.join();
                }
                return Err(ProbePoolCreateError {
                    live_workers_after_cleanup: live_workers.load(Ordering::Acquire),
                });
            }
            let receiver = Arc::clone(&receiver);
            let worker_lifecycle = Arc::clone(&live_workers);
            let Ok(worker) = std::thread::Builder::new()
                .name(format!("ctxlane-readiness-{index}"))
                .spawn(move || {
                    let _live = LiveProbeWorker::started(worker_lifecycle);
                    loop {
                        let job = {
                            let Ok(receiver) = receiver.lock() else {
                                return;
                            };
                            match receiver.recv() {
                                Ok(job) => job,
                                Err(_) => return,
                            }
                        };
                        run_probe_job(job);
                    }
                })
            else {
                drop(sender);
                for worker in workers {
                    let _ = worker.join();
                }
                return Err(ProbePoolCreateError {
                    live_workers_after_cleanup: live_workers.load(Ordering::Acquire),
                });
            };
            workers.push(worker);
        }
        Ok(Self {
            sender: Mutex::new(Some(sender)),
            workers: Mutex::new(workers),
            counters: Arc::new(ProbeWorkCounters::default()),
            live_workers,
        })
    }

    fn probe(
        &self,
        adapter: Arc<dyn ProviderReadinessAdapter>,
        query: &ProviderReadinessQuery<'_>,
    ) -> Result<ProviderReadinessEvidence, ReadinessRefusal> {
        self.probe_with_admission_gate(adapter, query, || {})
    }

    fn probe_with_admission_gate(
        &self,
        adapter: Arc<dyn ProviderReadinessAdapter>,
        query: &ProviderReadinessQuery<'_>,
        before_send: impl FnOnce(),
    ) -> Result<ProviderReadinessEvidence, ReadinessRefusal> {
        query.deadline.check()?;
        let sender = self
            .sender
            .lock()
            .ok()
            .and_then(|sender| sender.as_ref().cloned())
            .ok_or(ReadinessRefusal::ProbeTimedOut)?;
        if !try_reserve_queued_probe(&self.counters) {
            return Err(ReadinessRefusal::ProbeTimedOut);
        }
        let (reply, response) = mpsc::sync_channel(1);
        before_send();
        if query.deadline.check().is_err() {
            self.counters.queued.fetch_sub(1, Ordering::Relaxed);
            return Err(ReadinessRefusal::ProbeTimedOut);
        }
        if sender
            .try_send(ProbeJob {
                adapter,
                query: OwnedProviderReadinessQuery::from_borrowed(query),
                reply,
                counters: Arc::clone(&self.counters),
            })
            .is_err()
        {
            self.counters.queued.fetch_sub(1, Ordering::Relaxed);
            return Err(ReadinessRefusal::ProbeTimedOut);
        }
        let result = response
            .recv_timeout(query.deadline.remaining())
            .map_err(|_| ReadinessRefusal::ProbeTimedOut)?;
        query.deadline.check()?;
        let evidence = result?;
        query.deadline.check()?;
        Ok(evidence)
    }

    #[cfg(any(target_os = "linux", test))]
    fn shutdown(&self, timeout: Duration) -> ProbeShutdown {
        if let Ok(mut sender) = self.sender.lock() {
            sender.take();
        }
        let deadline = Instant::now()
            .checked_add(timeout)
            .unwrap_or_else(Instant::now);
        loop {
            let Ok(mut workers) = self.workers.lock() else {
                return ProbeShutdown::TimedOut;
            };
            let mut index = workers.len();
            while index > 0 {
                index -= 1;
                if workers[index].is_finished() {
                    let worker = workers.swap_remove(index);
                    let _ = worker.join();
                }
            }
            if workers.is_empty() {
                return ProbeShutdown::Complete;
            }
            drop(workers);
            if Instant::now() >= deadline {
                return ProbeShutdown::TimedOut;
            }
            std::thread::yield_now();
        }
    }

    #[cfg(test)]
    fn worker_count(&self) -> usize {
        self.workers.lock().map_or(0, |workers| workers.len())
    }

    #[cfg(test)]
    fn live_worker_count(&self) -> usize {
        self.live_workers.load(Ordering::Acquire)
    }

    #[cfg(test)]
    fn work_snapshot(&self) -> ProbeWorkSnapshot {
        self.counters.snapshot()
    }
}

#[cfg(test)]
fn create_probe_pool(
    simulated_spawn_failure: Option<usize>,
) -> Result<ProbePool, ProbePoolCreateError> {
    ProbePool::create(simulated_spawn_failure)
}

fn bounded_probe_pool() -> Result<&'static ProbePool, ReadinessRefusal> {
    BOUNDED_PROBE_POOL
        .get_or_init(|| ProbePool::create(None))
        .as_ref()
        .map_err(|_| ReadinessRefusal::ProbeTimedOut)
}

/// Close admission and join all fixed probe workers within the caller's
/// shutdown budget. Stalled trusted adapters retain only the already-fixed
/// worker ownership; no detached replacement threads are created.
#[cfg(target_os = "linux")]
pub(crate) fn shutdown_bounded_probe_pool(timeout: Duration) -> bool {
    match BOUNDED_PROBE_POOL.get() {
        None => true,
        Some(Ok(pool)) => pool.shutdown(timeout) == ProbeShutdown::Complete,
        Some(Err(_)) => true,
    }
}

/// Invoke a provider adapter through the fixed process-wide worker pool.
/// A deadline-ignoring adapter can occupy at most one of the fixed workers;
/// requests never create threads and queue saturation fails closed.
pub(crate) fn probe_with_bounded_executor(
    adapter: Arc<dyn ProviderReadinessAdapter>,
    query: &ProviderReadinessQuery<'_>,
) -> Result<ProviderReadinessEvidence, ReadinessRefusal> {
    query.deadline.check()?;
    bounded_probe_pool()?.probe(adapter, query)
}

#[cfg(test)]
fn bounded_probe_worker_count() -> usize {
    BOUNDED_PROBE_WORKERS
}

#[cfg(test)]
fn bounded_probe_work_snapshot() -> (usize, usize, usize, usize) {
    bounded_probe_pool().map_or((0, 0, 0, 0), |pool| {
        let snapshot = pool.work_snapshot();
        (
            snapshot.active,
            snapshot.queued,
            snapshot.peak_active,
            snapshot.peak_queued,
        )
    })
}

#[cfg(test)]
fn test_probe_job(
    adapter: Arc<dyn ProviderReadinessAdapter>,
    query: &ProviderReadinessQuery<'_>,
) -> ProbeJob {
    test_probe_job_with_response(adapter, query).0
}

#[cfg(test)]
fn test_probe_job_with_response(
    adapter: Arc<dyn ProviderReadinessAdapter>,
    query: &ProviderReadinessQuery<'_>,
) -> (
    ProbeJob,
    mpsc::Receiver<Result<ProviderReadinessEvidence, ReadinessRefusal>>,
) {
    let (reply, response) = mpsc::sync_channel(1);
    let counters = Arc::new(ProbeWorkCounters::default());
    assert!(try_reserve_queued_probe(&counters));
    (
        ProbeJob {
            adapter,
            query: OwnedProviderReadinessQuery::from_borrowed(query),
            reply,
            counters,
        },
        response,
    )
}

struct BoundedProviderReadinessAdapter {
    inner: Arc<dyn ProviderReadinessAdapter>,
}

impl ProviderReadinessAdapter for BoundedProviderReadinessAdapter {
    fn probe(
        &self,
        query: &ProviderReadinessQuery<'_>,
    ) -> Result<ProviderReadinessEvidence, ReadinessRefusal> {
        probe_with_bounded_executor(Arc::clone(&self.inner), query)
    }
}

/// Deterministic, credential-free adapter for local qualification and tests.
/// It is intentionally explicit and must be injected by the caller; it does
/// not claim native Claude/Codex WIF or provider authentication.
#[derive(Clone, Debug, Eq, PartialEq)]
#[allow(dead_code)] // Qualification adapter; production installs no default.
pub(crate) struct FixedFakeProviderAdapter {
    profile_uid: ProfileUid,
    profile_ref: ProfileRef,
    evidence: ProviderReadinessEvidence,
}

impl FixedFakeProviderAdapter {
    #[allow(dead_code)] // Constructed only by explicit qualification callers.
    pub(crate) fn new(
        profile_uid: ProfileUid,
        profile_ref: ProfileRef,
        evidence: ProviderReadinessEvidence,
    ) -> Self {
        Self {
            profile_uid,
            profile_ref,
            evidence,
        }
    }
}

impl ProviderReadinessAdapter for FixedFakeProviderAdapter {
    fn probe(
        &self,
        query: &ProviderReadinessQuery<'_>,
    ) -> Result<ProviderReadinessEvidence, ReadinessRefusal> {
        query.deadline.check()?;
        if query.profile_uid != &self.profile_uid
            || query.profile_ref != &self.profile_ref
            || query.provider != self.profile_ref.provider()
        {
            return Err(ReadinessRefusal::ProfileNotFound);
        }
        let _ = (&query.auth_mode, query.environment, query.role, query.now);
        query.deadline.check()?;
        Ok(self.evidence.clone())
    }
}

/// Closed readiness resolver used until qualified provider probes exist.
///
/// The resolver has no evidence-producing constructor and therefore cannot
/// claim credential, token, harness, principal, workspace, or isolation
/// readiness. It is deliberately a refusal-preserving seam for the future
/// host-side probes, not an execution authority.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct SealedReadinessResolver;

impl SealedReadinessResolver {
    #[allow(dead_code)]
    #[must_use]
    pub(crate) const fn new() -> Self {
        Self
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn resolve(
        config: &Config,
        authority: &PreparedAuthority,
        caller: &CallerSubject,
        host: &HostIdentity,
        profile_uid: &ProfileUid,
        profile_ref: &ProfileRef,
        environment: &EnvironmentName,
        role: AgentRole,
        probe_timeout: ProbeTimeoutMilliseconds,
        now: &UtcTimestamp,
    ) -> Result<AutomationReadiness, ReadinessRefusal> {
        evaluate_profile_inner(
            config,
            authority,
            caller,
            host,
            profile_uid,
            profile_ref,
            environment,
            role,
            probe_timeout,
            now,
            None,
        )
    }
}

/// Evaluate one exact profile binding. The returned object is a public,
/// capability-free readiness receipt; it is not a `VerifiedReadiness` mint.
#[allow(clippy::too_many_arguments)]
pub(crate) fn evaluate_profile(
    config: &Config,
    authority: &PreparedAuthority,
    caller: &CallerSubject,
    host: &HostIdentity,
    profile_uid: &ProfileUid,
    profile_ref: &ProfileRef,
    environment: &EnvironmentName,
    role: AgentRole,
    probe_timeout: ProbeTimeoutMilliseconds,
    now: &UtcTimestamp,
) -> Result<AutomationReadiness, ReadinessRefusal> {
    SealedReadinessResolver::resolve(
        config,
        authority,
        caller,
        host,
        profile_uid,
        profile_ref,
        environment,
        role,
        probe_timeout,
        now,
    )
}

/// Evaluate readiness using evidence from an explicitly injected adapter.
/// This is the only path that may produce a green runtime check; the sealed
/// evaluator above remains the fail-closed default when no adapter is wired.
#[allow(clippy::too_many_arguments)]
#[allow(dead_code)] // Standalone qualification wrapper; service uses explicit deadline.
pub(crate) fn evaluate_profile_with_adapter(
    config: &Config,
    authority: &PreparedAuthority,
    caller: &CallerSubject,
    host: &HostIdentity,
    profile_uid: &ProfileUid,
    profile_ref: &ProfileRef,
    environment: &EnvironmentName,
    role: AgentRole,
    probe_timeout: ProbeTimeoutMilliseconds,
    now: &UtcTimestamp,
    adapter: &dyn ProviderReadinessAdapter,
) -> Result<AutomationReadiness, ReadinessRefusal> {
    evaluate_profile_with_adapter_and_deadline(
        config,
        authority,
        caller,
        host,
        profile_uid,
        profile_ref,
        environment,
        role,
        probe_timeout,
        now,
        adapter,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn evaluate_profile_with_adapter_and_deadline(
    config: &Config,
    authority: &PreparedAuthority,
    caller: &CallerSubject,
    host: &HostIdentity,
    profile_uid: &ProfileUid,
    profile_ref: &ProfileRef,
    environment: &EnvironmentName,
    role: AgentRole,
    probe_timeout: ProbeTimeoutMilliseconds,
    now: &UtcTimestamp,
    adapter: &dyn ProviderReadinessAdapter,
    request_deadline: Option<ProbeDeadline>,
) -> Result<AutomationReadiness, ReadinessRefusal> {
    let (profile, controller_policy) =
        preflight_profile_scope(config, authority, caller, host, profile_uid, profile_ref)?;
    let automation = profile.automation();
    let scope_permits = controller_policy.environments.permits(environment)
        && controller_policy.roles.permits(&role)
        && controller_policy.caller_subjects.permits(caller)
        && automation.environments.contains(environment.as_str())
        && automation.roles.contains(&role_to_model(role))
        && automation.caller_subjects.contains(caller.as_str())
        && (!automation.authentication_exception_acknowledged
            || controller_policy.allow_authentication_exception)
        && (!automation.isolation_exception_acknowledged
            || controller_policy.allow_isolation_exception)
        && controller_policy.profile_uids.permits(profile_uid)
        && controller_policy.providers.permits(&profile.provider())
        && codex_wif_environment_permits(profile, environment);
    let non_wif_nonlocal_without_exception = auth_mode(profile) != AutomationAuthMode::Wif
        && environment.as_str() != "local-development"
        && !automation.authentication_exception_acknowledged;
    if !automation.eligible || !scope_permits || non_wif_nonlocal_without_exception {
        // A denied request must not trigger provider token/file probes. Return
        // the ordinary redacted readiness result without runtime evidence.
        return evaluate_profile_with_evidence(
            config,
            authority,
            caller,
            host,
            profile_uid,
            profile_ref,
            environment,
            role,
            probe_timeout,
            now,
            None,
        );
    }
    let evidence = adapter.probe(&ProviderReadinessQuery {
        profile_uid,
        profile_ref,
        provider: profile.provider(),
        auth_mode: auth_mode(profile),
        environment,
        role,
        now,
        deadline: ProbeDeadline::after(Duration::from_millis(u64::from(probe_timeout.get())))
            .capped_by(request_deadline),
    })?;
    evaluate_profile_with_evidence(
        config,
        authority,
        caller,
        host,
        profile_uid,
        profile_ref,
        environment,
        role,
        probe_timeout,
        now,
        Some(&evidence),
    )
}

/// Service-path adapter evaluation with an externally enforced monotonic
/// timeout and fixed worker/queue bounds.
#[allow(clippy::too_many_arguments)]
pub(crate) fn evaluate_profile_with_bounded_adapter(
    config: &Config,
    authority: &PreparedAuthority,
    caller: &CallerSubject,
    host: &HostIdentity,
    profile_uid: &ProfileUid,
    profile_ref: &ProfileRef,
    environment: &EnvironmentName,
    role: AgentRole,
    probe_timeout: ProbeTimeoutMilliseconds,
    now: &UtcTimestamp,
    adapter: Arc<dyn ProviderReadinessAdapter>,
    request_deadline: Option<ProbeDeadline>,
) -> Result<AutomationReadiness, ReadinessRefusal> {
    let bounded = BoundedProviderReadinessAdapter { inner: adapter };
    evaluate_profile_with_adapter_and_deadline(
        config,
        authority,
        caller,
        host,
        profile_uid,
        profile_ref,
        environment,
        role,
        probe_timeout,
        now,
        &bounded,
        request_deadline,
    )
}

/// Evaluate readiness from one already-probed evidence value and retain the
/// value for a resolver that needs its opaque execution/attribution handles.
#[allow(clippy::too_many_arguments)]
pub(crate) fn evaluate_profile_with_evidence(
    config: &Config,
    authority: &PreparedAuthority,
    caller: &CallerSubject,
    host: &HostIdentity,
    profile_uid: &ProfileUid,
    profile_ref: &ProfileRef,
    environment: &EnvironmentName,
    role: AgentRole,
    probe_timeout: ProbeTimeoutMilliseconds,
    now: &UtcTimestamp,
    evidence: Option<&ProviderReadinessEvidence>,
) -> Result<AutomationReadiness, ReadinessRefusal> {
    evaluate_profile_inner(
        config,
        authority,
        caller,
        host,
        profile_uid,
        profile_ref,
        environment,
        role,
        probe_timeout,
        now,
        evidence,
    )
}

#[allow(clippy::too_many_arguments)]
fn evaluate_profile_inner(
    config: &Config,
    authority: &PreparedAuthority,
    caller: &CallerSubject,
    host: &HostIdentity,
    profile_uid: &ProfileUid,
    profile_ref: &ProfileRef,
    environment: &EnvironmentName,
    role: AgentRole,
    probe_timeout: ProbeTimeoutMilliseconds,
    now: &UtcTimestamp,
    evidence: Option<&ProviderReadinessEvidence>,
) -> Result<AutomationReadiness, ReadinessRefusal> {
    let (profile, controller_policy) =
        preflight_profile_scope(config, authority, caller, host, profile_uid, profile_ref)?;
    let automation = profile.automation();
    // Provider adapters are an explicit qualification seam, but their
    // non-secret attribution must still be bound to the selected profile
    // before it can influence readiness.  In particular, an accidental
    // all-pass adapter must not turn evidence for another Codex principal or
    // workspace into a green WIF result.
    let evidence = evidence.map(|value| bind_evidence_to_profile(profile, value.clone()));
    let scope_permits = controller_policy.profile_uids.permits(profile_uid)
        && controller_policy.providers.permits(&profile.provider())
        && controller_policy.environments.permits(environment)
        && controller_policy.roles.permits(&role)
        && controller_policy.caller_subjects.permits(caller)
        && automation.environments.contains(environment.as_str())
        && automation.roles.contains(&role_to_model(role))
        && automation.caller_subjects.contains(caller.as_str())
        && (!automation.authentication_exception_acknowledged
            || controller_policy.allow_authentication_exception)
        && (!automation.isolation_exception_acknowledged
            || controller_policy.allow_isolation_exception)
        && codex_wif_environment_permits(profile, environment);

    let auth_mode = auth_mode(profile);
    let runtime = evidence.clone().map_or_else(
        || SealedRuntimeEvidence::unproven(auth_mode),
        SealedRuntimeEvidence::from_evidence,
    );
    let non_wif = auth_mode != AutomationAuthMode::Wif;
    let local = environment.as_str() == "local-development";
    let policy_check = if !automation.eligible || !scope_permits {
        ReadinessCheck {
            status: ReadinessStatus::Fail,
            reason_code: Some(ReadinessReasonCode::AutomationPolicyDenied),
        }
    } else if non_wif && !local && !automation.authentication_exception_acknowledged {
        ReadinessCheck {
            status: ReadinessStatus::Fail,
            reason_code: Some(ReadinessReasonCode::AuthenticationExceptionRequired),
        }
    } else if non_wif && !local {
        ReadinessCheck {
            status: ReadinessStatus::Warn,
            reason_code: Some(ReadinessReasonCode::AuthenticationExceptionAcknowledged),
        }
    } else {
        ReadinessCheck {
            status: ReadinessStatus::Pass,
            reason_code: None,
        }
    };
    let isolation_ack = automation.isolation_exception_acknowledged;
    let isolation = evidence
        .as_ref()
        .map_or(IsolationClassification::Unproven, |value| value.isolation);
    let isolation_check = match isolation {
        IsolationClassification::CredentialIsolated | IsolationClassification::PerLeaseIsolated => {
            ReadinessCheck {
                status: ReadinessStatus::Pass,
                reason_code: None,
            }
        }
        IsolationClassification::CopiedCredentialDevelopment if isolation_ack => ReadinessCheck {
            status: ReadinessStatus::Warn,
            reason_code: Some(ReadinessReasonCode::IsolationExceptionAcknowledged),
        },
        IsolationClassification::CopiedCredentialDevelopment => ReadinessCheck {
            status: ReadinessStatus::Fail,
            reason_code: Some(ReadinessReasonCode::IsolationExceptionRequired),
        },
        IsolationClassification::Unproven => ReadinessCheck {
            status: ReadinessStatus::Fail,
            reason_code: Some(ReadinessReasonCode::IsolationUnproven),
        },
    };
    let checks = ReadinessChecks {
        metadata_valid: ReadinessCheck {
            status: ReadinessStatus::Pass,
            reason_code: None,
        },
        credential_source_available: runtime.credential_source_available.clone(),
        identity_token_current: runtime.identity_token_current.clone(),
        harness_trusted: runtime.harness_trusted.clone(),
        provider_principal_verified: runtime.provider_principal_verified.clone(),
        expected_tenant_verified: runtime.expected_tenant_verified.clone(),
        automation_policy_permits: policy_check.clone(),
        credential_isolation_proven: isolation_check.clone(),
    };
    let authentication_ready = if auth_mode == AutomationAuthMode::Wif {
        checks.identity_token_current.status == ReadinessStatus::Pass
            && checks.automation_policy_permits.status == ReadinessStatus::Pass
    } else if local {
        checks.identity_token_current.status == ReadinessStatus::NotApplicable
            && checks.automation_policy_permits.status == ReadinessStatus::Pass
    } else {
        automation.authentication_exception_acknowledged
            && checks.identity_token_current.status == ReadinessStatus::NotApplicable
            && checks.automation_policy_permits.status == ReadinessStatus::Warn
    };
    let isolation_ready = matches!(
        isolation,
        IsolationClassification::CredentialIsolated | IsolationClassification::PerLeaseIsolated
    ) && isolation_check.status == ReadinessStatus::Pass
        || isolation == IsolationClassification::CopiedCredentialDevelopment
            && isolation_ack
            && isolation_check.status == ReadinessStatus::Warn
            && (local || role == AgentRole::PrReviewer);
    let ready = checks.metadata_valid.status == ReadinessStatus::Pass
        && checks.credential_source_available.status == ReadinessStatus::Pass
        && checks.harness_trusted.status == ReadinessStatus::Pass
        && checks.provider_principal_verified.status == ReadinessStatus::Pass
        && checks.expected_tenant_verified.status == ReadinessStatus::Pass
        && authentication_ready
        && isolation_ready;
    let readiness = AutomationReadiness {
        schema: ReadinessSchema,
        profile_uid: profile_uid.clone(),
        profile_ref: profile_ref.clone(),
        provider: profile.provider(),
        environment: environment.clone(),
        role,
        auth_mode,
        ready,
        isolation,
        authentication_exception_acknowledged: automation.authentication_exception_acknowledged,
        isolation_exception_acknowledged: isolation_ack,
        probe_cost: evidence
            .as_ref()
            .map_or(ProbeCost::None, |value| value.probe_cost),
        probe_timeout_milliseconds: probe_timeout,
        probe_interactive: false,
        checked_at: now.clone(),
        valid_until: valid_until(
            now,
            evidence
                .as_ref()
                .and_then(|value| value.credential_expires_at),
        )?,
        checks,
    };
    readiness
        .validate()
        .map_err(|_| ReadinessRefusal::InvalidMetadata)?;
    Ok(readiness)
}

fn preflight_profile_scope<'a>(
    config: &'a Config,
    authority: &PreparedAuthority,
    caller: &CallerSubject,
    host: &HostIdentity,
    profile_uid: &ProfileUid,
    profile_ref: &ProfileRef,
) -> Result<(&'a Profile, ControllerPolicy), ReadinessRefusal> {
    if !config.is_authoritative() || config.validate().is_err() || host != authority.host_identity()
    {
        return Err(ReadinessRefusal::InvalidMetadata);
    }
    let controller = authority
        .controllers()
        .iter()
        .find(|controller| controller.subject() == caller)
        .ok_or(ReadinessRefusal::CallerUnauthorized)?;
    let config_profile_id = profile_id_from_ref(profile_ref)?;
    let profile = config
        .profiles
        .get(&config_profile_id)
        .ok_or(ReadinessRefusal::ProfileNotFound)?;
    if profile.profile_uid() != profile_uid {
        return Err(ReadinessRefusal::ProfileNotFound);
    }
    if profile.provider() != profile_ref.provider() {
        return Err(ReadinessRefusal::ProviderMismatch);
    }
    let _ = ProfilePolicy::from_config(config, &config_profile_id)
        .map_err(|_| ReadinessRefusal::InvalidMetadata)?;
    let controller_policy = controller
        .exact_policy()
        .map_err(|_| ReadinessRefusal::InvalidMetadata)?;
    Ok((profile, controller_policy))
}

/// Bind non-secret provider identity evidence to the operator-owned profile.
///
/// Provider adapters are deliberately injectable qualification seams.  Their
/// output must therefore be normalized at this boundary before it is used for
/// either readiness or lease resolution; raw adapter evidence is never
/// execution authority.
pub(crate) fn bind_evidence_to_profile(
    profile: &Profile,
    mut evidence: ProviderReadinessEvidence,
) -> ProviderReadinessEvidence {
    let tenant_mismatch = match profile.provider() {
        Provider::Claude => ReadinessReasonCode::OrganizationMismatch,
        Provider::Codex => ReadinessReasonCode::WorkspaceMismatch,
    };
    if !evidence.workspace_ref.matches_provider(profile.provider()) {
        evidence.expected_tenant_verified = ReadinessCheck {
            status: ReadinessStatus::Fail,
            reason_code: Some(tenant_mismatch),
        };
    }

    if let Profile::Codex {
        auth: CodexAuth::Wif,
        wif: Some(wif),
        ..
    } = profile
    {
        if let Ok(expected_principal) = wif.expected_principal.parse::<PrincipalRef>()
            && evidence.principal_ref != expected_principal
        {
            evidence.provider_principal_verified = ReadinessCheck {
                status: ReadinessStatus::Fail,
                reason_code: Some(ReadinessReasonCode::PrincipalMismatch),
            };
        }
        if let Ok(expected_workspace) = wif.expected_workspace.parse::<WorkspaceRef>()
            && evidence.workspace_ref != expected_workspace
        {
            evidence.expected_tenant_verified = ReadinessCheck {
                status: ReadinessStatus::Fail,
                reason_code: Some(ReadinessReasonCode::WorkspaceMismatch),
            };
        }
    }
    if let Profile::Claude {
        expected_organization: Some(expected_organization),
        ..
    } = profile
    {
        let expected_workspace = format!("claude-organization:{expected_organization}");
        if evidence.workspace_ref.as_str() != expected_workspace {
            evidence.expected_tenant_verified = ReadinessCheck {
                status: ReadinessStatus::Fail,
                reason_code: Some(ReadinessReasonCode::OrganizationMismatch),
            };
        }
    }
    evidence
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct SealedRuntimeEvidence {
    credential_source_available: ReadinessCheck,
    identity_token_current: ReadinessCheck,
    harness_trusted: ReadinessCheck,
    provider_principal_verified: ReadinessCheck,
    expected_tenant_verified: ReadinessCheck,
}

impl SealedRuntimeEvidence {
    fn from_evidence(evidence: ProviderReadinessEvidence) -> Self {
        Self {
            credential_source_available: evidence.credential_source_available,
            identity_token_current: evidence.identity_token_current,
            harness_trusted: evidence.harness_trusted,
            provider_principal_verified: evidence.provider_principal_verified,
            expected_tenant_verified: evidence.expected_tenant_verified,
        }
    }

    fn unproven(auth_mode: AutomationAuthMode) -> Self {
        let harness_reason = if cfg!(target_os = "linux") {
            ReadinessReasonCode::HarnessUntrusted
        } else {
            ReadinessReasonCode::UnsupportedPlatform
        };
        Self {
            credential_source_available: ReadinessCheck {
                status: ReadinessStatus::Fail,
                reason_code: Some(ReadinessReasonCode::CredentialSourceUnavailable),
            },
            identity_token_current: if auth_mode == AutomationAuthMode::Wif {
                ReadinessCheck {
                    status: ReadinessStatus::Fail,
                    reason_code: Some(ReadinessReasonCode::IdentityTokenStale),
                }
            } else {
                ReadinessCheck {
                    status: ReadinessStatus::NotApplicable,
                    reason_code: Some(ReadinessReasonCode::NotApplicable),
                }
            },
            harness_trusted: ReadinessCheck {
                status: ReadinessStatus::Fail,
                reason_code: Some(harness_reason),
            },
            provider_principal_verified: ReadinessCheck {
                status: ReadinessStatus::Unknown,
                reason_code: Some(ReadinessReasonCode::ProbeNotRun),
            },
            expected_tenant_verified: ReadinessCheck {
                status: ReadinessStatus::Unknown,
                reason_code: Some(ReadinessReasonCode::ProbeNotRun),
            },
        }
    }
}

fn profile_id_from_ref(
    profile_ref: &ProfileRef,
) -> Result<crate::model::ProfileId, ReadinessRefusal> {
    // `ProfileRef::as_str()` already contains the provider prefix (for
    // example `codex:automation-production`). Reconstructing another prefix
    // here turns every valid reference into `codex:codex:...` and makes the
    // explicit automation selection fail closed as ProfileNotFound.
    profile_ref
        .as_str()
        .parse()
        .map_err(|_| ReadinessRefusal::ProfileNotFound)
}

fn codex_wif_environment_permits(profile: &Profile, environment: &EnvironmentName) -> bool {
    match profile {
        Profile::Codex {
            auth: CodexAuth::Wif,
            wif: Some(wif),
            ..
        } => wif.allowed_environments.contains(environment.as_str()),
        _ => true,
    }
}

fn role_to_model(role: AgentRole) -> crate::model::AutomationRole {
    match role {
        AgentRole::Implementer => crate::model::AutomationRole::Implementer,
        AgentRole::LocalReviewer => crate::model::AutomationRole::LocalReviewer,
        AgentRole::PrReviewer => crate::model::AutomationRole::PrReviewer,
    }
}

pub(crate) fn auth_mode(profile: &Profile) -> AutomationAuthMode {
    match profile {
        Profile::Claude { auth, .. } => match auth {
            ClaudeAuth::SubscriptionToken => AutomationAuthMode::SubscriptionToken,
            ClaudeAuth::ApiKey => AutomationAuthMode::ApiKey,
            ClaudeAuth::Wif => AutomationAuthMode::Wif,
        },
        Profile::Codex { auth, .. } => match auth {
            CodexAuth::Wif => AutomationAuthMode::Wif,
            CodexAuth::ChatgptOauth => AutomationAuthMode::ChatgptOauth,
            CodexAuth::ApiKey => AutomationAuthMode::ApiKey,
            CodexAuth::AccessToken => AutomationAuthMode::AccessToken,
        },
    }
}

fn valid_until(
    now: &UtcTimestamp,
    credential_expires_at: Option<i64>,
) -> Result<UtcTimestamp, ReadinessRefusal> {
    let parsed =
        time::OffsetDateTime::parse(now.as_str(), &time::format_description::well_known::Rfc3339)
            .map_err(|_| ReadinessRefusal::InvalidMetadata)?;
    let future = parsed + time::Duration::seconds(30);
    let future = if let Some(expires_at) = credential_expires_at {
        let expires_at = time::OffsetDateTime::from_unix_timestamp(expires_at)
            .map_err(|_| ReadinessRefusal::InvalidMetadata)?;
        future.min(expires_at)
    } else {
        future
    };
    if future <= parsed {
        return Err(ReadinessRefusal::InvalidMetadata);
    }
    let wire = format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        future.year(),
        future.month() as u8,
        future.day(),
        future.hour(),
        future.minute(),
        future.second()
    );
    UtcTimestamp::parse(wire).map_err(|_| ReadinessRefusal::InvalidMetadata)
}

#[cfg(test)]
#[path = "profile_readiness_tests.rs"]
mod tests;
