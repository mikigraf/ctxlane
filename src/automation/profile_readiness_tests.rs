use std::{
    collections::{BTreeMap, BTreeSet},
    io::Write,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};

#[cfg(unix)]
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use tempfile::NamedTempFile;

use ed25519_dalek::{Signer, SigningKey};

use crate::model::{CodexWifConfig, CodexWifTrustConfig};

use super::*;

#[test]
fn enclosing_request_deadline_caps_probe_deadline() {
    let request = ProbeDeadline::at(Instant::now() + Duration::from_millis(25));
    let ordinary = ProbeDeadline::after(Duration::from_secs(5));
    let capped = ordinary.capped_by(Some(request));

    assert_eq!(capped.instant(), request.instant());
    assert!(capped.remaining() <= Duration::from_millis(25));
}

#[test]
fn absent_request_deadline_preserves_ordinary_probe_bound() {
    let ordinary = ProbeDeadline::after(Duration::from_secs(1));
    assert_eq!(ordinary.capped_by(None).instant(), ordinary.instant());
}

fn id<T: std::str::FromStr>(value: &str) -> T
where
    T::Err: std::fmt::Debug,
{
    value
        .parse()
        .unwrap_or_else(|_| panic!("valid identifier: {value}"))
}

fn encode(value: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    let mut accumulator = 0u32;
    let mut bits = 0u8;
    for byte in value {
        accumulator = (accumulator << 8) | u32::from(*byte);
        bits += 8;
        while bits >= 6 {
            bits -= 6;
            out.push(TABLE[((accumulator >> bits) & 63) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(TABLE[((accumulator << (6 - bits)) & 63) as usize] as char);
    }
    out
}

fn token(exp: i64, subject: &str, workspace: &str) -> String {
    // This is deliberately only a structurally signed-looking fixture.  The
    // runtime adapter must keep principal/workspace checks unknown until a
    // trust-root-backed verifier is installed.
    let header = encode(br#"{"alg":"RS256","typ":"JWT"}"#);
    let claims = format!("{{\"exp\":{exp},\"sub\":\"{subject}\",\"workspace\":\"{workspace}\"}}");
    format!("{header}.{}.sig", encode(claims.as_bytes()))
}

fn signed_token_with_claims(
    signing_key: &SigningKey,
    exp: i64,
    subject: &str,
    workspace: &str,
    issuer: &str,
    audience: &str,
) -> String {
    let header = encode(br#"{"alg":"EdDSA","typ":"JWT"}"#);
    let claims = format!(
        "{{\"exp\":{exp},\"sub\":\"{subject}\",\"workspace\":\"{workspace}\",\"iss\":\"{issuer}\",\"aud\":\"{audience}\"}}"
    );
    let payload = encode(claims.as_bytes());
    let signing_input = format!("{header}.{payload}");
    let signature = signing_key.sign(signing_input.as_bytes());
    format!("{signing_input}.{}", encode(&signature.to_bytes()))
}

fn signed_token(signing_key: &SigningKey, exp: i64, issuer: &str, audience: &str) -> String {
    signed_token_with_claims(
        signing_key,
        exp,
        "service-account:factory",
        "chatgpt-workspace:factory",
        issuer,
        audience,
    )
}

fn canonical_temp_path(file: &NamedTempFile) -> PathBuf {
    file.path()
        .canonicalize()
        .unwrap_or_else(|_| panic!("canonical temp file path"))
}

fn codex_wif(path: &std::path::Path) -> CodexWifConfig {
    CodexWifConfig {
        federation_rule_id: "idpm_test".to_owned(),
        identity_token_file: path.to_owned(),
        expected_workspace: "chatgpt-workspace:factory".to_owned(),
        expected_principal: "service-account:factory".to_owned(),
        allowed_environments: BTreeSet::from(["production".to_owned()]),
        allowed_workload_labels: BTreeMap::new(),
        workload_identity_context: None,
        trust: None,
        minimum_codex_version: "0.148.0".to_owned(),
    }
}

fn trusted_codex_wif(path: &std::path::Path, signing_key: &SigningKey) -> CodexWifConfig {
    let mut config = codex_wif(path);
    config.trust = Some(CodexWifTrustConfig {
        issuer: "https://issuer.example".to_owned(),
        audience: "ctxlane".to_owned(),
        ed25519_public_key: encode(signing_key.verifying_key().as_bytes()),
    });
    config
}

fn adapter_query<'a>(
    profile_uid: &'a ProfileUid,
    profile_ref: &'a ProfileRef,
    environment: &'a EnvironmentName,
    now: &'a UtcTimestamp,
) -> ProviderReadinessQuery<'a> {
    ProviderReadinessQuery {
        profile_uid,
        profile_ref,
        provider: Provider::Codex,
        auth_mode: AutomationAuthMode::Wif,
        environment,
        role: AgentRole::Implementer,
        now,
        deadline: ProbeDeadline::after(Duration::from_secs(1)),
    }
}

struct CooperativeStall;

impl ProviderReadinessAdapter for CooperativeStall {
    fn probe(
        &self,
        query: &ProviderReadinessQuery<'_>,
    ) -> Result<ProviderReadinessEvidence, ReadinessRefusal> {
        while !query.deadline.expired() {
            std::thread::park_timeout(query.deadline.remaining().min(Duration::from_millis(1)));
        }
        Err(ReadinessRefusal::ProbeTimedOut)
    }
}

struct DeadlineIgnoringStall {
    release: Arc<AtomicBool>,
    entered: mpsc::Sender<()>,
}

impl ProviderReadinessAdapter for DeadlineIgnoringStall {
    fn probe(
        &self,
        _query: &ProviderReadinessQuery<'_>,
    ) -> Result<ProviderReadinessEvidence, ReadinessRefusal> {
        let _ = self.entered.send(());
        while !self.release.load(Ordering::Acquire) {
            std::thread::park_timeout(Duration::from_millis(1));
        }
        Err(ReadinessRefusal::InvalidMetadata)
    }
}

#[test]
fn provider_probe_deadline_bounds_a_cooperative_stall() {
    let profile_uid: ProfileUid = id("profile_01ARZ3NDEKTSV4RRFFQ69G5FAV");
    let profile_ref: ProfileRef = id("codex:automation");
    let environment: EnvironmentName = id("production");
    let now: UtcTimestamp = id("2026-08-24T10:00:00Z");
    let query = ProviderReadinessQuery {
        profile_uid: &profile_uid,
        profile_ref: &profile_ref,
        provider: Provider::Codex,
        auth_mode: AutomationAuthMode::Wif,
        environment: &environment,
        role: AgentRole::Implementer,
        now: &now,
        deadline: ProbeDeadline::after(Duration::from_millis(5)),
    };
    assert_eq!(
        CooperativeStall.probe(&query),
        Err(ReadinessRefusal::ProbeTimedOut)
    );
    assert!(query.deadline.expired());
}

#[test]
fn bounded_probe_pool_times_out_ignoring_adapters_without_worker_growth() {
    const ACTIVE_QUERY_TIMEOUT: Duration = Duration::from_millis(500);
    const QUEUED_QUERY_TIMEOUT: Duration = Duration::from_millis(25);

    let pool = Arc::new(ProbePool::create(None).unwrap_or_else(|_| panic!("create pool")));
    let adapter_release = Arc::new(AtomicBool::new(false));
    let (entered, entry_events) = mpsc::channel();
    let adapter: Arc<dyn ProviderReadinessAdapter> = Arc::new(DeadlineIgnoringStall {
        release: Arc::clone(&adapter_release),
        entered,
    });
    let profile_uid: ProfileUid = id("profile_01ARZ3NDEKTSV4RRFFQ69G5FAV");
    let profile_ref: ProfileRef = id("codex:automation");
    let environment: EnvironmentName = id("production");
    let now: UtcTimestamp = id("2026-08-24T10:00:00Z");
    let mut results = Vec::with_capacity(BOUNDED_PROBE_WORKERS * 2);

    // Each timed-out call leaves one adapter occupying a fixed worker. The
    // entry channel proves the job reached the deliberately uncooperative
    // adapter instead of expiring in the queue.
    for _ in 0..BOUNDED_PROBE_WORKERS {
        let query = ProviderReadinessQuery {
            deadline: ProbeDeadline::after(ACTIVE_QUERY_TIMEOUT),
            ..adapter_query(&profile_uid, &profile_ref, &environment, &now)
        };
        results.push(pool.probe(Arc::clone(&adapter), &query));
    }
    let entry_count = entry_events.try_iter().count();
    let workers_saturated = pool.work_snapshot();

    // With all workers held, later probes must remain bounded and queued;
    // they must not create replacement workers or invoke the adapter.
    for _ in 0..BOUNDED_PROBE_WORKERS {
        let query = ProviderReadinessQuery {
            deadline: ProbeDeadline::after(QUEUED_QUERY_TIMEOUT),
            ..adapter_query(&profile_uid, &profile_ref, &environment, &now)
        };
        results.push(pool.probe(Arc::clone(&adapter), &query));
    }
    let released_before_cleanup = adapter_release.load(Ordering::Acquire);
    let worker_count = pool.worker_count();
    let pool_saturated = pool.work_snapshot();
    let extra_entries_before_cleanup = entry_events.try_iter().count();
    let all_timed_out = results
        .iter()
        .all(|result| matches!(result, Err(ReadinessRefusal::ProbeTimedOut)));

    adapter_release.store(true, Ordering::Release);
    let shutdown = pool.shutdown(Duration::from_secs(5));
    let extra_entries_after_cleanup = entry_events.try_iter().count();

    assert_eq!(entry_count, BOUNDED_PROBE_WORKERS);
    assert_eq!(workers_saturated.active, BOUNDED_PROBE_WORKERS);
    assert_eq!(workers_saturated.queued, 0);
    assert_eq!(workers_saturated.peak_active, BOUNDED_PROBE_WORKERS);
    assert_eq!(results.len(), BOUNDED_PROBE_WORKERS * 2);
    assert!(all_timed_out);
    assert!(!released_before_cleanup);
    assert_eq!(worker_count, BOUNDED_PROBE_WORKERS);
    assert_eq!(pool_saturated.active, BOUNDED_PROBE_WORKERS);
    assert_eq!(pool_saturated.queued, BOUNDED_PROBE_WORKERS);
    assert_eq!(pool_saturated.peak_active, BOUNDED_PROBE_WORKERS);
    assert_eq!(pool_saturated.peak_queued, BOUNDED_PROBE_WORKERS);
    assert_eq!(extra_entries_before_cleanup, 0);
    assert_eq!(extra_entries_after_cleanup, 0);
    assert_eq!(shutdown, ProbeShutdown::Complete);
}

#[test]
fn expired_queued_probe_is_discarded_before_adapter_invocation() {
    struct CountingAdapter(Arc<AtomicUsize>);
    impl ProviderReadinessAdapter for CountingAdapter {
        fn probe(
            &self,
            _query: &ProviderReadinessQuery<'_>,
        ) -> Result<ProviderReadinessEvidence, ReadinessRefusal> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Err(ReadinessRefusal::InvalidMetadata)
        }
    }

    let profile_uid: ProfileUid = id("profile_01ARZ3NDEKTSV4RRFFQ69G5FAV");
    let profile_ref: ProfileRef = id("codex:automation");
    let environment: EnvironmentName = id("production");
    let now: UtcTimestamp = id("2026-08-24T10:00:00Z");
    let calls = Arc::new(AtomicUsize::new(0));
    let query = ProviderReadinessQuery {
        profile_uid: &profile_uid,
        profile_ref: &profile_ref,
        provider: Provider::Codex,
        auth_mode: AutomationAuthMode::Wif,
        environment: &environment,
        role: AgentRole::Implementer,
        now: &now,
        deadline: ProbeDeadline::after(Duration::from_millis(1)),
    };
    std::thread::sleep(Duration::from_millis(2));
    let job = test_probe_job(Arc::new(CountingAdapter(Arc::clone(&calls))), &query);
    run_probe_job(job);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[test]
fn expiry_at_queue_admission_gate_releases_reservation_without_invoking_adapter() {
    struct CountingAdapter(Arc<AtomicUsize>);
    impl ProviderReadinessAdapter for CountingAdapter {
        fn probe(
            &self,
            _query: &ProviderReadinessQuery<'_>,
        ) -> Result<ProviderReadinessEvidence, ReadinessRefusal> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Err(ReadinessRefusal::InvalidMetadata)
        }
    }

    let pool = ProbePool::create(None).unwrap_or_else(|_| panic!("create pool"));
    let profile_uid: ProfileUid = id("profile_01ARZ3NDEKTSV4RRFFQ69G5FAV");
    let profile_ref: ProfileRef = id("codex:automation");
    let environment: EnvironmentName = id("production");
    let now: UtcTimestamp = id("2026-08-24T10:00:00Z");
    let query = ProviderReadinessQuery {
        deadline: ProbeDeadline::after(Duration::from_millis(2)),
        ..adapter_query(&profile_uid, &profile_ref, &environment, &now)
    };
    let calls = Arc::new(AtomicUsize::new(0));
    assert_eq!(
        pool.probe_with_admission_gate(
            Arc::new(CountingAdapter(Arc::clone(&calls))),
            &query,
            || while !query.deadline.expired() {
                std::hint::spin_loop();
            },
        ),
        Err(ReadinessRefusal::ProbeTimedOut)
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_eq!(pool.work_snapshot().queued, 0);
    assert_eq!(
        pool.shutdown(Duration::from_millis(100)),
        ProbeShutdown::Complete
    );
}

#[test]
fn expiry_at_worker_invocation_gate_runs_no_adapter_effect() {
    struct CountingAdapter(Arc<AtomicUsize>);
    impl ProviderReadinessAdapter for CountingAdapter {
        fn probe(
            &self,
            _query: &ProviderReadinessQuery<'_>,
        ) -> Result<ProviderReadinessEvidence, ReadinessRefusal> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Err(ReadinessRefusal::InvalidMetadata)
        }
    }

    let profile_uid: ProfileUid = id("profile_01ARZ3NDEKTSV4RRFFQ69G5FAV");
    let profile_ref: ProfileRef = id("codex:automation");
    let environment: EnvironmentName = id("production");
    let now: UtcTimestamp = id("2026-08-24T10:00:00Z");
    let query = ProviderReadinessQuery {
        deadline: ProbeDeadline::after(Duration::from_millis(2)),
        ..adapter_query(&profile_uid, &profile_ref, &environment, &now)
    };
    let calls = Arc::new(AtomicUsize::new(0));
    let (job, response) =
        test_probe_job_with_response(Arc::new(CountingAdapter(Arc::clone(&calls))), &query);
    run_probe_job_with_gate(job, || {
        while !query.deadline.expired() {
            std::hint::spin_loop();
        }
    });
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        response.recv_timeout(Duration::from_millis(20)),
        Ok(Err(ReadinessRefusal::ProbeTimedOut))
    );
}

#[test]
fn probe_pool_worker_construction_failure_is_fail_closed() {
    assert!(create_probe_pool(Some(0)).is_err());
}

#[test]
fn late_success_is_refused_after_adapter_return() {
    struct LateSuccess;
    impl ProviderReadinessAdapter for LateSuccess {
        fn probe(
            &self,
            query: &ProviderReadinessQuery<'_>,
        ) -> Result<ProviderReadinessEvidence, ReadinessRefusal> {
            std::thread::sleep(query.deadline.remaining() + Duration::from_millis(2));
            Ok(ProviderReadinessEvidence::ready(
                AutomationAuthMode::Wif,
                id("service-account:late"),
                id("chatgpt-workspace:late"),
                id("exec_01ARZ3NDEKTSV4RRFFQ69G5FAV"),
                IsolationClassification::CredentialIsolated,
            ))
        }
    }

    let profile_uid: ProfileUid = id("profile_01ARZ3NDEKTSV4RRFFQ69G5FAV");
    let profile_ref: ProfileRef = id("codex:automation");
    let environment: EnvironmentName = id("production");
    let now: UtcTimestamp = id("2026-08-24T10:00:00Z");
    let query = ProviderReadinessQuery {
        profile_uid: &profile_uid,
        profile_ref: &profile_ref,
        provider: Provider::Codex,
        auth_mode: AutomationAuthMode::Wif,
        environment: &environment,
        role: AgentRole::Implementer,
        now: &now,
        deadline: ProbeDeadline::after(Duration::from_millis(2)),
    };
    let (job, response) = test_probe_job_with_response(Arc::new(LateSuccess), &query);
    run_probe_job(job);
    assert_eq!(
        response.recv_timeout(Duration::from_millis(20)),
        Ok(Err(ReadinessRefusal::ProbeTimedOut))
    );
}

#[test]
fn adapter_panic_is_contained_and_pool_remains_usable() {
    struct Panics;
    impl ProviderReadinessAdapter for Panics {
        fn probe(
            &self,
            _query: &ProviderReadinessQuery<'_>,
        ) -> Result<ProviderReadinessEvidence, ReadinessRefusal> {
            panic!("injected adapter panic")
        }
    }

    let pool = ProbePool::create(None).unwrap_or_else(|_| panic!("create pool"));
    let profile_uid: ProfileUid = id("profile_01ARZ3NDEKTSV4RRFFQ69G5FAV");
    let profile_ref: ProfileRef = id("codex:automation");
    let environment: EnvironmentName = id("production");
    let now: UtcTimestamp = id("2026-08-24T10:00:00Z");
    let query = adapter_query(&profile_uid, &profile_ref, &environment, &now);
    assert_eq!(
        pool.probe(Arc::new(Panics), &query),
        Err(ReadinessRefusal::ProbeTimedOut)
    );
    assert!(pool.worker_count() <= BOUNDED_PROBE_WORKERS);
    assert_eq!(
        pool.shutdown(Duration::from_millis(100)),
        ProbeShutdown::Complete
    );
}

#[test]
fn partial_spawn_failure_joins_every_started_worker() {
    let Err(error) = ProbePool::create(Some(2)) else {
        panic!("partial construction unexpectedly succeeded");
    };
    assert_eq!(error.live_workers_after_cleanup, 0);
}

#[test]
fn permanently_stalled_pool_stays_fixed_and_shutdown_closes_admission() {
    struct PermanentlyStalled;
    impl ProviderReadinessAdapter for PermanentlyStalled {
        fn probe(
            &self,
            _query: &ProviderReadinessQuery<'_>,
        ) -> Result<ProviderReadinessEvidence, ReadinessRefusal> {
            loop {
                std::thread::park();
            }
        }
    }

    let pool = ProbePool::create(None).unwrap_or_else(|_| panic!("create pool"));
    let profile_uid: ProfileUid = id("profile_01ARZ3NDEKTSV4RRFFQ69G5FAV");
    let profile_ref: ProfileRef = id("codex:automation");
    let environment: EnvironmentName = id("production");
    let now: UtcTimestamp = id("2026-08-24T10:00:00Z");
    for _ in 0..(BOUNDED_PROBE_WORKERS + BOUNDED_PROBE_QUEUE + 4) {
        let query = ProviderReadinessQuery {
            deadline: ProbeDeadline::after(Duration::from_millis(1)),
            ..adapter_query(&profile_uid, &profile_ref, &environment, &now)
        };
        assert_eq!(
            pool.probe(Arc::new(PermanentlyStalled), &query),
            Err(ReadinessRefusal::ProbeTimedOut)
        );
    }
    let snapshot = pool.work_snapshot();
    assert!(snapshot.active <= BOUNDED_PROBE_WORKERS);
    assert!(snapshot.queued <= BOUNDED_PROBE_QUEUE);
    assert!(snapshot.peak_active <= BOUNDED_PROBE_WORKERS);
    assert!(snapshot.peak_queued <= BOUNDED_PROBE_QUEUE);
    assert_eq!(
        pool.shutdown(Duration::from_millis(5)),
        ProbeShutdown::TimedOut
    );
    let query = adapter_query(&profile_uid, &profile_ref, &environment, &now);
    assert_eq!(
        pool.probe(Arc::new(PermanentlyStalled), &query),
        Err(ReadinessRefusal::ProbeTimedOut)
    );
    assert_eq!(pool.worker_count(), BOUNDED_PROBE_WORKERS);
    assert_eq!(pool.live_worker_count(), BOUNDED_PROBE_WORKERS);
}

fn probe_signed_claims(
    subject: &str,
    workspace: &str,
    expires_at: i64,
    trusted: bool,
) -> (NamedTempFile, ProviderReadinessEvidence) {
    let signing_key = SigningKey::from_bytes(&[7; 32]);
    let mut file = NamedTempFile::new().unwrap_or_else(|_| panic!("temp file"));
    file.as_file_mut()
        .write_all(
            signed_token_with_claims(
                &signing_key,
                expires_at,
                subject,
                workspace,
                "https://issuer.example",
                "ctxlane",
            )
            .as_bytes(),
        )
        .unwrap_or_else(|_| panic!("write token"));
    #[cfg(unix)]
    fs::set_permissions(file.path(), fs::Permissions::from_mode(0o600))
        .unwrap_or_else(|_| panic!("permissions"));

    let path = canonical_temp_path(&file);
    let metadata = if trusted {
        trusted_codex_wif(&path, &signing_key)
    } else {
        codex_wif(&path)
    };
    let profile_uid: ProfileUid = id("profile_01ARZ3NDEKTSV4RRFFQ69G5FAV");
    let profile_ref: ProfileRef = id("codex:automation");
    let adapter = CodexWifReadinessAdapter::new(
        profile_uid.clone(),
        profile_ref.clone(),
        &metadata,
        id("exec_01ARZ3NDEKTSV4RRFFQ69G5FAV"),
    );
    let environment: EnvironmentName = id("production");
    let evidence = adapter
        .probe(&adapter_query(
            &profile_uid,
            &profile_ref,
            &environment,
            &id("2026-08-24T10:00:00Z"),
        ))
        .unwrap_or_else(|_| panic!("probe signed token"));
    (file, evidence)
}

#[test]
fn valid_until_is_bounded_and_after_check() {
    let now = id::<UtcTimestamp>("2026-08-24T10:00:00Z");
    let until = valid_until(&now, None).unwrap_or_else(|_| panic!("valid until"));
    assert!(now.is_before(&until));
    assert!(!until.is_after(&id("2026-08-24T10:00:31Z")));
    let expiry = time::OffsetDateTime::parse(
        "2026-08-24T10:00:05Z",
        &time::format_description::well_known::Rfc3339,
    )
    .unwrap_or_else(|_| panic!("expiry"))
    .unix_timestamp();
    assert_eq!(
        valid_until(&now, Some(expiry)).unwrap_or_else(|_| panic!("bounded expiry")),
        id("2026-08-24T10:00:05Z")
    );
}

#[test]
fn sealed_runtime_evidence_refuses_without_provider_probes() {
    let evidence = SealedRuntimeEvidence::unproven(AutomationAuthMode::Wif);
    assert_eq!(
        evidence.identity_token_current,
        ReadinessCheck {
            status: ReadinessStatus::Fail,
            reason_code: Some(ReadinessReasonCode::IdentityTokenStale),
        }
    );
    assert_eq!(
        evidence.provider_principal_verified,
        ReadinessCheck {
            status: ReadinessStatus::Unknown,
            reason_code: Some(ReadinessReasonCode::ProbeNotRun),
        }
    );
}

#[test]
fn fixed_fake_adapter_is_explicit_and_exactly_bound() {
    let profile_uid: ProfileUid = id("profile_01ARZ3NDEKTSV4RRFFQ69G5FAV");
    let profile_ref: ProfileRef = id("codex:fake");
    let evidence = ProviderReadinessEvidence::ready(
        AutomationAuthMode::Wif,
        id("service-account:fake-provider"),
        id("chatgpt-workspace:fake-workspace"),
        id("exec_01ARZ3NDEKTSV4RRFFQ69G5FAV"),
        IsolationClassification::CredentialIsolated,
    );
    let adapter =
        FixedFakeProviderAdapter::new(profile_uid.clone(), profile_ref.clone(), evidence.clone());
    let environment: EnvironmentName = id("local-development");
    let now: UtcTimestamp = id("2026-08-24T10:00:00Z");
    let query = ProviderReadinessQuery {
        profile_uid: &profile_uid,
        profile_ref: &profile_ref,
        provider: Provider::Codex,
        auth_mode: AutomationAuthMode::Wif,
        environment: &environment,
        role: AgentRole::Implementer,
        now: &now,
        deadline: ProbeDeadline::after(Duration::from_secs(1)),
    };
    assert_eq!(adapter.probe(&query), Ok(evidence));
    let wrong_ref: ProfileRef = id("codex:other");
    let wrong_query = ProviderReadinessQuery {
        profile_ref: &wrong_ref,
        ..query
    };
    assert_eq!(
        adapter.probe(&wrong_query),
        Err(ReadinessRefusal::ProfileNotFound)
    );
}

#[test]
fn readiness_rebinds_injected_evidence_to_codex_wif_metadata() {
    let profile = Profile::Codex {
        profile_uid: id("profile_01ARZ3NDEKTSV4RRFFQ69G5FAV"),
        billing_domain: crate::model::BillingDomain::ChatgptSubscription,
        auth: CodexAuth::Wif,
        state_dir: PathBuf::from("/var/lib/ctxlane/codex-automation"),
        secret_ref: None,
        account_hint: None,
        expected_workspace_id: None,
        credential_store: crate::model::CodexCredentialStore::File,
        trusted_runners_only: false,
        wif: Some(codex_wif(PathBuf::from("/run/ctxlane/codex.jwt").as_path())),
        automation: crate::model::AutomationPolicy::default(),
    };
    let evidence = ProviderReadinessEvidence::ready(
        AutomationAuthMode::Wif,
        id("service-account:other"),
        id("chatgpt-workspace:other"),
        id("exec_01ARZ3NDEKTSV4RRFFQ69G5FAV"),
        IsolationClassification::CredentialIsolated,
    );
    let bound = bind_evidence_to_profile(&profile, evidence);
    assert_eq!(
        bound.provider_principal_verified,
        ReadinessCheck {
            status: ReadinessStatus::Fail,
            reason_code: Some(ReadinessReasonCode::PrincipalMismatch),
        }
    );
    assert_eq!(
        bound.expected_tenant_verified,
        ReadinessCheck {
            status: ReadinessStatus::Fail,
            reason_code: Some(ReadinessReasonCode::WorkspaceMismatch),
        }
    );
}

#[test]
fn readiness_rebinds_claude_organization_pin_before_activation() {
    let profile = Profile::Claude {
        profile_uid: id("profile_01ARZ3NDEKTSV4RRFFQ69G5FAV"),
        billing_domain: crate::model::BillingDomain::AnthropicApi,
        auth: ClaudeAuth::ApiKey,
        state_dir: PathBuf::from("/var/lib/ctxlane/claude-automation"),
        secret_ref: None,
        account_hint: None,
        expected_organization: Some("expected-org".to_owned()),
        wif: None,
        automation: crate::model::AutomationPolicy::default(),
    };
    let evidence = ProviderReadinessEvidence::ready(
        AutomationAuthMode::ApiKey,
        id("user:factory"),
        id("claude-organization:other-org"),
        id("exec_01ARZ3NDEKTSV4RRFFQ69G5FAV"),
        IsolationClassification::CredentialIsolated,
    );
    let bound = bind_evidence_to_profile(&profile, evidence);
    assert_eq!(
        bound.expected_tenant_verified,
        ReadinessCheck {
            status: ReadinessStatus::Fail,
            reason_code: Some(ReadinessReasonCode::OrganizationMismatch),
        }
    );
}

#[test]
fn codex_wif_adapter_binds_claims_and_keeps_native_checks_closed() {
    let mut file = NamedTempFile::new().unwrap_or_else(|_| panic!("temp file"));
    file.as_file_mut()
        .write_all(
            token(
                2_000_000_000,
                "service-account:factory",
                "chatgpt-workspace:factory",
            )
            .as_bytes(),
        )
        .unwrap_or_else(|_| panic!("write token"));
    #[cfg(unix)]
    fs::set_permissions(file.path(), fs::Permissions::from_mode(0o600))
        .unwrap_or_else(|_| panic!("permissions"));
    let path = canonical_temp_path(&file);

    let profile_uid: ProfileUid = id("profile_01ARZ3NDEKTSV4RRFFQ69G5FAV");
    let profile_ref: ProfileRef = id("codex:automation");
    let metadata = codex_wif(&path);
    let adapter = CodexWifReadinessAdapter::new(
        profile_uid.clone(),
        profile_ref.clone(),
        &metadata,
        id("exec_01ARZ3NDEKTSV4RRFFQ69G5FAV"),
    );
    let environment: EnvironmentName = id("production");
    let now: UtcTimestamp = id("2026-08-24T10:00:00Z");
    let query = adapter_query(&profile_uid, &profile_ref, &environment, &now);
    let evidence = adapter
        .probe(&query)
        .unwrap_or_else(|_| panic!("valid Codex WIF token"));
    assert_eq!(
        evidence.credential_source_available.status,
        ReadinessStatus::Fail
    );
    assert_eq!(
        evidence.identity_token_current.status,
        ReadinessStatus::Fail
    );
    assert_eq!(
        evidence.provider_principal_verified,
        ReadinessCheck {
            status: ReadinessStatus::Unknown,
            reason_code: Some(ReadinessReasonCode::PrincipalUnverified),
        }
    );
    assert_eq!(evidence.credential_expires_at, None);
    let debug = format!("{adapter:?}");
    assert!(debug.contains("redacted"));
    assert!(!debug.contains(file.path().to_string_lossy().as_ref()));

    let mut mismatch_file = NamedTempFile::new().unwrap_or_else(|_| panic!("temp file"));
    mismatch_file
        .as_file_mut()
        .write_all(
            token(
                2_000_000_000,
                "service-account:other",
                "chatgpt-workspace:factory",
            )
            .as_bytes(),
        )
        .unwrap_or_else(|_| panic!("write mismatch token"));
    #[cfg(unix)]
    fs::set_permissions(mismatch_file.path(), fs::Permissions::from_mode(0o600))
        .unwrap_or_else(|_| panic!("permissions"));
    let mismatch_path = canonical_temp_path(&mismatch_file);
    let mismatch_metadata = codex_wif(&mismatch_path);
    let mismatch_adapter = CodexWifReadinessAdapter::new(
        profile_uid.clone(),
        profile_ref.clone(),
        &mismatch_metadata,
        id("exec_01ARZ3NDEKTSV4RRFFQ69G5FAV"),
    );
    let mismatch = mismatch_adapter
        .probe(&query)
        .unwrap_or_else(|_| panic!("mismatch evidence"));
    assert_eq!(
        mismatch.provider_principal_verified,
        ReadinessCheck {
            status: ReadinessStatus::Unknown,
            reason_code: Some(ReadinessReasonCode::PrincipalUnverified),
        }
    );
    let other_ref: ProfileRef = id("codex:other");
    let wrong_profile_query = ProviderReadinessQuery {
        profile_ref: &other_ref,
        ..query
    };
    assert_eq!(
        adapter.probe(&wrong_profile_query),
        Err(ReadinessRefusal::ProfileNotFound)
    );
}

#[test]
fn codex_wif_adapter_revalidates_metadata_before_file_access() {
    let path = PathBuf::from("/definitely/not-a-token");
    let mut metadata = codex_wif(&path);
    metadata.minimum_codex_version = "0.147.0".to_owned();
    let profile_uid: ProfileUid = id("profile_01ARZ3NDEKTSV4RRFFQ69G5FAV");
    let profile_ref: ProfileRef = id("codex:automation");
    let adapter = CodexWifReadinessAdapter::new(
        profile_uid.clone(),
        profile_ref.clone(),
        &metadata,
        id("exec_01ARZ3NDEKTSV4RRFFQ69G5FAV"),
    );
    let environment: EnvironmentName = id("production");
    let now: UtcTimestamp = id("2026-08-24T10:00:00Z");
    assert_eq!(
        adapter.probe(&adapter_query(
            &profile_uid,
            &profile_ref,
            &environment,
            &now
        )),
        Err(ReadinessRefusal::InvalidMetadata)
    );
}

#[test]
#[cfg(unix)]
fn codex_wif_adapter_verifies_ed25519_issuer_and_audience() {
    let signing_key = SigningKey::from_bytes(&[7; 32]);
    let mut file = NamedTempFile::new().unwrap_or_else(|_| panic!("temp file"));
    file.as_file_mut()
        .write_all(
            signed_token(
                &signing_key,
                2_000_000_000,
                "https://issuer.example",
                "ctxlane",
            )
            .as_bytes(),
        )
        .unwrap_or_else(|_| panic!("write token"));
    #[cfg(unix)]
    fs::set_permissions(file.path(), fs::Permissions::from_mode(0o600))
        .unwrap_or_else(|_| panic!("permissions"));
    let path = canonical_temp_path(&file);
    let profile_uid: ProfileUid = id("profile_01ARZ3NDEKTSV4RRFFQ69G5FAV");
    let profile_ref: ProfileRef = id("codex:automation");
    let metadata = trusted_codex_wif(&path, &signing_key);
    let adapter = CodexWifReadinessAdapter::new(
        profile_uid.clone(),
        profile_ref.clone(),
        &metadata,
        id("exec_01ARZ3NDEKTSV4RRFFQ69G5FAV"),
    );
    let environment: EnvironmentName = id("production");
    let now: UtcTimestamp = id("2026-08-24T10:00:00Z");
    let evidence = adapter
        .probe(&adapter_query(
            &profile_uid,
            &profile_ref,
            &environment,
            &now,
        ))
        .unwrap_or_else(|_| panic!("signed Codex WIF token"));
    assert_eq!(
        evidence.provider_principal_verified.status,
        ReadinessStatus::Pass
    );
    assert_eq!(
        evidence.expected_tenant_verified.status,
        ReadinessStatus::Pass
    );
    assert_eq!(evidence.principal_ref.as_str(), "service-account:factory");
    assert_eq!(evidence.workspace_ref.as_str(), "chatgpt-workspace:factory");
    assert_eq!(evidence.harness_trusted.status, ReadinessStatus::Fail);
    assert_eq!(evidence.isolation, IsolationClassification::Unproven);
}

#[test]
#[cfg(unix)]
fn codex_wif_adapter_rejects_token_under_writable_parent() {
    let directory = tempfile::tempdir().unwrap_or_else(|_| panic!("temp directory"));
    let path = directory.path().join("identity.jwt");
    let signing_key = SigningKey::from_bytes(&[7; 32]);
    fs::write(
        &path,
        signed_token(
            &signing_key,
            2_000_000_000,
            "https://issuer.example",
            "ctxlane",
        ),
    )
    .unwrap_or_else(|_| panic!("write token"));
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
        .unwrap_or_else(|_| panic!("token permissions"));
    fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o777))
        .unwrap_or_else(|_| panic!("parent permissions"));

    let metadata = trusted_codex_wif(&path, &signing_key);
    let profile_uid: ProfileUid = id("profile_01ARZ3NDEKTSV4RRFFQ69G5FAV");
    let profile_ref: ProfileRef = id("codex:automation");
    let adapter = CodexWifReadinessAdapter::new(
        profile_uid.clone(),
        profile_ref.clone(),
        &metadata,
        id("exec_01ARZ3NDEKTSV4RRFFQ69G5FAV"),
    );
    let environment: EnvironmentName = id("production");
    let now: UtcTimestamp = id("2026-08-24T10:00:00Z");
    assert_eq!(
        adapter.probe(&adapter_query(
            &profile_uid,
            &profile_ref,
            &environment,
            &now,
        )),
        Err(ReadinessRefusal::InvalidMetadata)
    );
}

#[test]
#[cfg(unix)]
fn codex_wif_adapter_reports_signed_principal_mismatch_without_claiming_readiness() {
    let (_file, evidence) = probe_signed_claims(
        "service-account:other",
        "chatgpt-workspace:factory",
        2_000_000_000,
        true,
    );
    assert_eq!(
        evidence.provider_principal_verified,
        ReadinessCheck {
            status: ReadinessStatus::Fail,
            reason_code: Some(ReadinessReasonCode::PrincipalMismatch),
        }
    );
    assert_eq!(
        evidence.expected_tenant_verified.status,
        ReadinessStatus::Unknown
    );
    assert_eq!(evidence.harness_trusted.status, ReadinessStatus::Fail);
    assert_eq!(evidence.isolation, IsolationClassification::Unproven);
}

#[test]
#[cfg(unix)]
fn codex_wif_adapter_reports_signed_workspace_mismatch_without_claiming_readiness() {
    let (_file, evidence) = probe_signed_claims(
        "service-account:factory",
        "chatgpt-workspace:other",
        2_000_000_000,
        true,
    );
    assert_eq!(
        evidence.provider_principal_verified.status,
        ReadinessStatus::Unknown
    );
    assert_eq!(
        evidence.expected_tenant_verified,
        ReadinessCheck {
            status: ReadinessStatus::Fail,
            reason_code: Some(ReadinessReasonCode::WorkspaceMismatch),
        }
    );
    assert_eq!(evidence.harness_trusted.status, ReadinessStatus::Fail);
    assert_eq!(evidence.isolation, IsolationClassification::Unproven);
}

#[test]
#[cfg(unix)]
fn codex_wif_adapter_reports_expired_signed_token_as_stale() {
    let (_file, evidence) = probe_signed_claims(
        "service-account:factory",
        "chatgpt-workspace:factory",
        1_700_000_000,
        true,
    );
    assert_eq!(
        evidence.credential_source_available.status,
        ReadinessStatus::Pass
    );
    assert_eq!(
        evidence.identity_token_current,
        ReadinessCheck {
            status: ReadinessStatus::Fail,
            reason_code: Some(ReadinessReasonCode::IdentityTokenStale),
        }
    );
    assert_eq!(
        evidence.provider_principal_verified.reason_code,
        Some(ReadinessReasonCode::PrincipalUnverified)
    );
}

#[test]
#[cfg(not(unix))]
fn codex_wif_adapter_never_promotes_claims_without_owner_and_acl_proof() {
    let (_file, evidence) = probe_signed_claims(
        "service-account:factory",
        "chatgpt-workspace:factory",
        2_000_000_000,
        true,
    );
    assert_eq!(
        evidence.credential_source_available,
        ReadinessCheck {
            status: ReadinessStatus::Fail,
            reason_code: Some(ReadinessReasonCode::CredentialSourceUnavailable),
        }
    );
    assert_eq!(
        evidence.identity_token_current,
        ReadinessCheck {
            status: ReadinessStatus::Fail,
            reason_code: Some(ReadinessReasonCode::IdentityTokenStale),
        }
    );
    assert_eq!(
        evidence.provider_principal_verified,
        ReadinessCheck {
            status: ReadinessStatus::Unknown,
            reason_code: Some(ReadinessReasonCode::PrincipalUnverified),
        }
    );
    assert_eq!(
        evidence.expected_tenant_verified,
        ReadinessCheck {
            status: ReadinessStatus::Unknown,
            reason_code: Some(ReadinessReasonCode::ExpectedTenantUnverified),
        }
    );
    assert_eq!(
        evidence.harness_trusted,
        ReadinessCheck {
            status: ReadinessStatus::Fail,
            reason_code: Some(ReadinessReasonCode::UnsupportedPlatform),
        }
    );
    assert_eq!(evidence.credential_expires_at, None);
}

#[test]
fn codex_wif_adapter_requires_trust_before_using_claims() {
    let (file, evidence) = probe_signed_claims(
        "service-account:factory",
        "chatgpt-workspace:factory",
        2_000_000_000,
        false,
    );
    assert_eq!(
        evidence.credential_source_available,
        ReadinessCheck {
            status: ReadinessStatus::Fail,
            reason_code: Some(ReadinessReasonCode::CredentialSourceUnavailable),
        }
    );
    assert_eq!(
        evidence.provider_principal_verified,
        ReadinessCheck {
            status: ReadinessStatus::Unknown,
            reason_code: Some(ReadinessReasonCode::PrincipalUnverified),
        }
    );
    assert_eq!(
        evidence.expected_tenant_verified,
        ReadinessCheck {
            status: ReadinessStatus::Unknown,
            reason_code: Some(ReadinessReasonCode::ExpectedTenantUnverified),
        }
    );
    let debug = format!("{evidence:?}");
    assert!(!debug.contains(file.path().to_string_lossy().as_ref()));
}
