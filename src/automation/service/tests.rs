#![allow(clippy::expect_used)]

use super::{
    ServiceError, encode_automation_error, encode_capability_free_lease_response,
    encode_lease_response, parse_request, wire_from_lease_acquire_outcome,
};
use crate::automation::contracts::AutomationOperation;

#[test]
fn finalization_attempts_every_item_and_preserves_each_failure() {
    let mut attempted = Vec::new();
    let (finished, failures) = super::attempt_all_finalizers([1_u8, 2, 3], |item| {
        attempted.push(item);
        match item {
            1 => Err(ServiceError::Store(
                crate::automation::store::StoreError::IntegrityCheckFailed,
            )),
            2 => Ok(()),
            _ => Err(ServiceError::Store(
                crate::automation::store::StoreError::ObservationUnavailable,
            )),
        }
    });
    assert_eq!(attempted, vec![1, 2, 3]);
    assert_eq!(finished, vec![2]);
    assert_eq!(
        failures.causes(),
        &[
            super::error::ServiceFailureCause::Store(
                crate::automation::store::StoreError::IntegrityCheckFailed,
            ),
            super::error::ServiceFailureCause::Store(
                crate::automation::store::StoreError::ObservationUnavailable,
            ),
        ]
    );
}

#[test]
fn holder_finalization_removes_sealed_once_retries_only_unresolved_and_keeps_multiplicity() {
    use crate::automation::store::{FixedHarnessFinalization, StoreError};
    use std::collections::{BTreeMap, VecDeque};

    struct SyntheticHolder {
        attempts: usize,
        queued_causes: Vec<StoreError>,
        outcomes: VecDeque<FixedHarnessFinalization>,
    }

    let mut holders = BTreeMap::from([
        (
            "A",
            SyntheticHolder {
                attempts: 0,
                queued_causes: Vec::new(),
                outcomes: VecDeque::from([
                    FixedHarnessFinalization::RetryUnresolved(StoreError::ObservationUnavailable),
                    FixedHarnessFinalization::Finished,
                ]),
            },
        ),
        (
            "B",
            SyntheticHolder {
                attempts: 0,
                queued_causes: vec![StoreError::TerminationUnavailable],
                outcomes: VecDeque::from([FixedHarnessFinalization::RecoverySealed(
                    StoreError::TerminationUnavailable,
                )]),
            },
        ),
    ]);
    let mut attempts = BTreeMap::new();
    let mut first = super::finalize_keyed_holders(&mut holders, |key, holder| {
        holder.attempts += 1;
        attempts.insert(*key, holder.attempts);
        (
            std::mem::take(&mut holder.queued_causes),
            holder.outcomes.pop_front().expect("first-pass outcome"),
        )
    });
    assert!(holders.contains_key("A"));
    assert!(!holders.contains_key("B"));
    assert_eq!(attempts, BTreeMap::from([("A", 1), ("B", 1)]));

    let mut second = super::finalize_keyed_holders(&mut holders, |key, holder| {
        holder.attempts += 1;
        attempts.insert(*key, holder.attempts);
        (
            std::mem::take(&mut holder.queued_causes),
            holder.outcomes.pop_front().expect("retry outcome"),
        )
    });
    first.append(&mut second);
    assert!(holders.is_empty());
    assert_eq!(attempts, BTreeMap::from([("A", 2), ("B", 1)]));
    assert_eq!(
        first.causes(),
        &[
            super::error::ServiceFailureCause::Store(StoreError::ObservationUnavailable),
            super::error::ServiceFailureCause::Store(StoreError::TerminationUnavailable),
            super::error::ServiceFailureCause::Store(StoreError::TerminationUnavailable),
        ],
        "equal per-holder failures retain occurrence multiplicity and order"
    );

    let mut primary = BTreeMap::from([("lease", "original")]);
    let mut collisions = Vec::new();
    assert!(!super::retain_or_collide(
        &mut primary,
        &mut collisions,
        "lease",
        "incoming-custody",
    ));
    assert_eq!(primary.get("lease"), Some(&"original"));
    assert_eq!(collisions, vec!["incoming-custody"]);
}

#[test]
fn parse_request_rejects_malformed_and_unknown_fields() {
    assert_eq!(
        parse_request(b"{ invalid json"),
        Err(ServiceError::InvalidPayload)
    );
    let bytes = include_bytes!("../../../schemas/examples/identity-lease-request.v1.json");
    assert!(parse_request(bytes).is_ok());
    let mut json = serde_json::from_slice::<serde_json::Value>(bytes).expect("valid JSON");
    json["unknown"] = serde_json::json!("field");
    assert_eq!(
        parse_request(&serde_json::to_vec(&json).expect("serialize")),
        Err(ServiceError::InvalidPayload)
    );
    let mut duplicate = bytes.to_vec();
    while matches!(duplicate.last(), Some(b' ' | b'\n' | b'\r' | b'\t')) {
        duplicate.pop();
    }
    assert_eq!(duplicate.pop(), Some(b'}'));
    duplicate.extend_from_slice(br#","schema":"ctxlane.identity-lease-request/v1"}"#);
    assert_eq!(parse_request(&duplicate), Err(ServiceError::InvalidPayload));
}

#[test]
fn response_projection_preserves_the_v1_wire_shape() {
    let json_str = include_str!("../../../schemas/examples/identity-lease-active.v1.json");
    let response: crate::automation::contracts::IdentityLeaseResponse =
        serde_json::from_str(json_str).expect("valid");
    let decoded: serde_json::Value =
        serde_json::from_slice(&encode_lease_response(&response).expect("encode")).expect("parse");
    let expected = serde_json::from_str::<serde_json::Value>(json_str).expect("parse");
    assert_eq!(decoded, expected);
}

#[test]
fn outward_response_projection_excludes_capability_and_fencing_generation() {
    let response: crate::automation::contracts::IdentityLeaseResponse = serde_json::from_str(
        include_str!("../../../schemas/examples/identity-lease-active.v1.json"),
    )
    .expect("valid active response");
    let decoded: serde_json::Value = serde_json::from_slice(
        &encode_capability_free_lease_response(&response).expect("encode capability-free view"),
    )
    .expect("parse capability-free view");

    assert_eq!(decoded["schema"], "ctxlane.lease-view/v1");
    assert_eq!(decoded["lease_id"], response.lease_id.as_str());
    assert!(decoded.get("execution_handle").is_none());
    assert!(decoded.get("fencing_generation").is_none());
    assert!(decoded.get("authority").is_none());
}

#[test]
fn authenticated_wire_success_projection_is_full_identity_lease_v1() {
    let json_str = include_str!("../../../schemas/examples/identity-lease-active.v1.json");
    let response: crate::automation::contracts::IdentityLeaseResponse =
        serde_json::from_str(json_str).expect("valid active response");
    let wire = wire_from_lease_acquire_outcome(Ok(response), None).expect("encode success wire");
    let decoded: serde_json::Value = serde_json::from_slice(&wire).expect("parse success wire");
    let expected = serde_json::from_str::<serde_json::Value>(json_str).expect("parse expected");
    assert_eq!(decoded, expected);
    assert_eq!(decoded["schema"], "ctxlane.identity-lease/v1");
    assert!(decoded.get("execution_handle").is_some());
    assert!(decoded.get("profile_ref").is_some());
    assert!(decoded.get("principal_ref").is_some());
    assert!(decoded.get("effective_policy_digest").is_some());
}

#[test]
fn authenticated_wire_failure_projection_is_automation_error_v1() {
    let wire = wire_from_lease_acquire_outcome(Err(ServiceError::InvalidPayload), None)
        .expect("encode failure wire");
    let decoded: serde_json::Value = serde_json::from_slice(&wire).expect("parse failure wire");
    assert_eq!(decoded["schema"], "ctxlane.automation-error/v1");
    assert_eq!(decoded["operation"], "lease-acquire");
    assert_eq!(decoded["code"], "invalid-request");
}

#[test]
fn deliberate_lifecycle_and_busy_refusals_are_connection_local() {
    assert!(!super::AutomationService::fatal_channel_error(
        &ServiceError::LifecycleMutationUnavailable
    ));
    assert!(!super::AutomationService::fatal_channel_error(
        &ServiceError::Store(crate::automation::store::StoreError::ServiceBusy)
    ));
}

#[test]
fn unresolved_custody_is_loop_fatal_even_for_local_primary_errors() {
    let error =
        super::unresolved_custody_error(crate::automation::store::StoreError::ConcurrentMutation);
    assert!(super::AutomationService::fatal_channel_error(&error));
    assert_eq!(
        error,
        ServiceError::UnresolvedCustody {
            primary: super::ServiceFailureCause::Store(
                crate::automation::store::StoreError::ConcurrentMutation,
            ),
        }
    );
}

#[test]
fn database_unavailability_and_integrity_failure_are_loop_fatal() {
    assert!(super::AutomationService::fatal_channel_error(
        &ServiceError::Store(crate::automation::store::StoreError::DatabaseUnavailable)
    ));
    assert!(super::AutomationService::fatal_channel_error(
        &ServiceError::Store(crate::automation::store::StoreError::IntegrityCheckFailed)
    ));
    assert!(super::AutomationService::fatal_channel_error(
        &ServiceError::Store(crate::automation::store::StoreError::UnsafeStorage)
    ));
    assert!(super::AutomationService::fatal_channel_error(
        &ServiceError::Store(crate::automation::store::StoreError::EntropyUnavailable)
    ));
    assert!(super::AutomationService::fatal_channel_error(
        &ServiceError::Store(crate::automation::store::StoreError::RecoveryRequired)
    ));
    assert!(super::AutomationService::fatal_channel_error(
        &ServiceError::Store(crate::automation::store::StoreError::SpawnUnavailable)
    ));
    assert!(super::AutomationService::fatal_channel_error(
        &ServiceError::Store(crate::automation::store::StoreError::ObservationUnavailable)
    ));
    assert!(super::AutomationService::fatal_channel_error(
        &ServiceError::Store(crate::automation::store::StoreError::TerminationUnavailable)
    ));
}

#[test]
fn error_projection_is_code_only_and_correlated() {
    let bytes = include_bytes!("../../../schemas/examples/identity-lease-request.v1.json");
    let request: crate::automation::contracts::IdentityLeaseRequest =
        serde_json::from_slice(bytes).expect("published request is valid");
    let error = ServiceError::InvalidPayload.automation_error(
        AutomationOperation::LeaseAcquire,
        Some(request.client_request_id),
    );
    let decoded: serde_json::Value =
        serde_json::from_slice(&encode_automation_error(&error).expect("encode")).expect("decode");
    assert_eq!(decoded["schema"], "ctxlane.automation-error/v1");
    assert_eq!(decoded["operation"], "lease-acquire");
    assert_eq!(decoded["code"], "invalid-request");
    assert!(decoded["client_request_id"].is_string() && decoded["lease_id"].is_null());
}

#[test]
#[cfg(target_os = "linux")]
fn status_reflects_socket_state() {
    use super::{ServiceLifecycleStatus, service_status};
    use crate::config::AppPaths;
    use std::os::unix::fs::PermissionsExt;

    let tmpdir = tempfile::TempDir::new().expect("create tmpdir");
    let paths = AppPaths::for_root(tmpdir.path());
    assert!(matches!(
        service_status(&paths),
        Ok(ServiceLifecycleStatus::Stopped)
    ));
    std::fs::create_dir_all(paths.automation_state_dir()).expect("create automation state");
    std::fs::set_permissions(
        paths.automation_state_dir(),
        std::fs::Permissions::from_mode(0o700),
    )
    .expect("secure automation state");
    std::fs::File::create(paths.automation_controller_socket()).expect("create file");
    assert!(matches!(
        service_status(&paths),
        Ok(ServiceLifecycleStatus::Unsafe)
    ));
}

#[test]
#[cfg(target_os = "linux")]
fn listener_binds_and_cleans_only_its_path() {
    use super::LinuxServiceListener;
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let tmpdir = tempfile::TempDir::new().expect("create tmpdir");
    let socket_path = tmpdir.path().join("controller.sock");
    let listener = LinuxServiceListener::bind(&socket_path, 2).expect("bind listener");
    let m = std::fs::symlink_metadata(&socket_path).expect("socket metadata");
    assert!(m.file_type().is_socket() && (m.mode() & 0o7777) == 0o600);
    drop(listener);
    assert!(!socket_path.exists());
}

#[test]
#[cfg(target_os = "linux")]
fn service_socket_probe_rejects_stale_seqpacket_path() {
    use super::service_socket_accepting;
    let tmpdir = tempfile::TempDir::new().expect("create tmpdir");
    let socket_path = tmpdir.path().join("controller.sock");
    let socket = rustix::net::socket_with(
        rustix::net::AddressFamily::UNIX,
        rustix::net::SocketType::SEQPACKET,
        rustix::net::SocketFlags::CLOEXEC,
        None,
    )
    .expect("create seqpacket socket");
    let address = rustix::net::SocketAddrUnix::new(&socket_path).expect("socket address");
    rustix::net::bind(&socket, &address).expect("bind seqpacket socket");
    rustix::net::listen(&socket, 1).expect("listen on seqpacket socket");

    assert!(service_socket_accepting(&socket_path));
    drop(socket);
    assert!(
        socket_path.exists(),
        "stale pathname should remain for the probe"
    );
    assert!(!service_socket_accepting(&socket_path));
}

#[test]
#[cfg(target_os = "linux")]
fn validate_stop_marker_exact_and_wrong_content() {
    use super::validate_stop_marker;
    use std::os::unix::fs::PermissionsExt;
    let tmpdir = tempfile::TempDir::new().expect("create tmpdir");
    let marker_path = tmpdir.path().join("stop_marker");
    std::fs::File::create(&marker_path).expect("create");
    std::fs::set_permissions(&marker_path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    std::fs::write(&marker_path, b"stop\n").expect("write exact");
    assert!(validate_stop_marker(&marker_path).ok().flatten().is_some());
    std::fs::write(&marker_path, b"wrong").expect("overwrite");
    assert!(validate_stop_marker(&marker_path).is_err());
}

#[cfg(target_os = "macos")]
mod macos_service_tests {
    use std::{fmt::Write as _, fs, os::unix::fs::PermissionsExt};

    use ed25519_dalek::{Signer, SigningKey};
    use tempfile::TempDir;

    use super::super::AutomationService;
    use crate::{
        automation::{
            attestation::{AuthenticatedCaller, MacosDevelopmentAttestor},
            authority::PreparedAuthority,
            contracts::{
                AutomationAuthMode, ClientRequestId, DetachedSignature, ExecutionHandle,
                IdentityLeaseRequest, IsolationClassification, LeaseId, LeaseStatus, PrincipalRef,
                RefusalCode, UtcTimestamp, WorkspaceRef,
            },
            lease::{ClockSample, MonotonicMoment},
            profile_readiness::ProviderReadinessEvidence,
            store::ServiceStartEvidence,
        },
        config::{AppPaths, MetadataStore},
        management::{ProfileDraft, add_binding, add_context, add_profile},
        model::{
            AutomationPolicy, AutomationRole, CodexAuth, CodexCredentialStore, Context,
            InstallationUid, MutableState, Name,
        },
        resolver::{ResolutionSource, resolve_profile},
    };

    struct Fixture {
        temporary: TempDir,
        paths: AppPaths,
        installation: InstallationUid,
        request: IdentityLeaseRequest,
    }

    impl Fixture {
        fn new() -> Self {
            let temporary =
                TempDir::new().unwrap_or_else(|error| panic!("service fixture tempdir: {error}"));
            let root = temporary
                .path()
                .canonicalize()
                .unwrap_or_else(|error| panic!("service fixture root: {error}"));
            let paths = AppPaths::for_root(root.join("ctxlane"));
            let metadata = MetadataStore::new(paths.clone());
            metadata
                .initialize()
                .unwrap_or_else(|error| panic!("service fixture metadata: {error}"));
            let receipt = add_profile(
                &metadata,
                ProfileDraft::Codex {
                    name: Name::parse("automation-production")
                        .unwrap_or_else(|error| panic!("service fixture profile name: {error}")),
                    auth: CodexAuth::ChatgptOauth,
                    secret_ref: None,
                    account_hint: None,
                    expected_workspace_id: None,
                    credential_store: CodexCredentialStore::File,
                    trusted_runners_only: false,
                    wif: None,
                },
            )
            .unwrap_or_else(|error| panic!("service fixture profile: {error}"));
            metadata
                .update_config(|config| {
                    let profile = config
                        .profiles
                        .get_mut(&receipt.id)
                        .ok_or(crate::Error::ConfigBusy)?;
                    let automation = profile.automation_mut();
                    *automation = AutomationPolicy {
                        eligible: true,
                        environments: ["local-development".to_owned()].into_iter().collect(),
                        roles: [AutomationRole::Implementer].into_iter().collect(),
                        caller_subjects: ["caller:local-controller".to_owned()]
                            .into_iter()
                            .collect(),
                        require_workload_identity: false,
                        ..AutomationPolicy::default()
                    };
                    Ok(())
                })
                .unwrap_or_else(|error| panic!("service fixture automation policy: {error}"));
            let installation = metadata
                .load_config()
                .unwrap_or_else(|error| panic!("service fixture config: {error}"))
                .installation_uid;
            let signing_key = SigningKey::from_bytes(&[7_u8; 32]);
            let mut public_key = String::new();
            for byte in signing_key.verifying_key().as_bytes() {
                write!(public_key, "{byte:02x}")
                    .unwrap_or_else(|error| panic!("service fixture public key: {error}"));
            }
            let authority_source = crate::automation::authority::tests::valid_macos_config()
                .replace(
                    "installation_01ARZ3NDEKTSV4RRFFQ69G5FAV",
                    installation.as_str(),
                )
                .replace(
                    "profile_01ARZ3NDEKTSV4RRFFQ69G5FAV",
                    receipt.profile_uid.as_str(),
                )
                .replace(
                    "3e7ac95170ac322c7cbd342e12e5e0af36f21375ed128c33372e73810d05bff9",
                    &public_key,
                );
            fs::write(paths.automation_authority_config(), authority_source)
                .unwrap_or_else(|error| panic!("service fixture authority: {error}"));
            fs::set_permissions(
                paths.automation_authority_config(),
                fs::Permissions::from_mode(0o600),
            )
            .unwrap_or_else(|error| panic!("service fixture authority permissions: {error}"));

            let mut request: IdentityLeaseRequest = serde_json::from_str(include_str!(
                "../../../schemas/examples/identity-lease-request.v1.json"
            ))
            .unwrap_or_else(|error| panic!("service fixture request: {error}"));
            let profile_ref = receipt.id.to_string();
            request.profile_ref = profile_ref
                .parse()
                .unwrap_or_else(|error| panic!("service fixture profile ref: {error}"));
            request.profile_uid = receipt.profile_uid.clone();
            request.environment = "local-development"
                .parse()
                .unwrap_or_else(|error| panic!("service fixture environment: {error}"));
            request.work_order_authorization.profile_ref = request.profile_ref.clone();
            request.work_order_authorization.profile_uid = receipt.profile_uid;
            request.work_order_authorization.environment = request.environment.clone();
            request.work_order_authorization.not_before = "2026-08-22T09:00:00Z"
                .parse()
                .unwrap_or_else(|error| panic!("service fixture not-before: {error}"));
            request.work_order_authorization.expires_at = "2026-08-23T14:00:00Z"
                .parse()
                .unwrap_or_else(|error| panic!("service fixture expiry: {error}"));
            let message = request
                .work_order_authorization
                .signature_message()
                .unwrap_or_else(|error| panic!("service fixture signature message: {error}"));
            request.work_order_authorization.signature =
                DetachedSignature::parse(encode_signature(&signing_key.sign(&message).to_bytes()))
                    .unwrap_or_else(|error| panic!("service fixture signature: {error}"));

            Self {
                temporary,
                paths,
                installation,
                request,
            }
        }

        fn authority(&self) -> PreparedAuthority {
            PreparedAuthority::load(&self.paths, &self.installation)
                .unwrap_or_else(|error| panic!("service fixture authority load: {error}"))
        }

        fn now() -> UtcTimestamp {
            "2026-08-22T10:00:00Z"
                .parse()
                .unwrap_or_else(|error| panic!("service fixture now: {error}"))
        }

        fn clock(service: &AutomationService) -> ClockSample {
            ClockSample::new(
                Self::now(),
                MonotonicMoment::from_nanoseconds(1),
                service.service_clock_generation(),
            )
        }
    }

    #[test]
    fn explicit_profile_resolution_ignores_ambient_metadata_and_service_state() {
        let fixture = Fixture::new();
        let metadata = MetadataStore::new(fixture.paths.clone());
        let ambient_profile = add_profile(
            &metadata,
            ProfileDraft::Codex {
                name: Name::parse("ambient")
                    .unwrap_or_else(|error| panic!("ambient profile name: {error}")),
                auth: CodexAuth::ChatgptOauth,
                secret_ref: None,
                account_hint: None,
                expected_workspace_id: None,
                credential_store: CodexCredentialStore::File,
                trusted_runners_only: false,
                wif: None,
            },
        )
        .unwrap_or_else(|error| panic!("ambient profile: {error}"));
        let ambient_context =
            Name::parse("ambient").unwrap_or_else(|error| panic!("ambient context name: {error}"));
        add_context(
            &metadata,
            ambient_context.clone(),
            Context {
                claude: None,
                codex: Some(ambient_profile.id.clone()),
            },
        )
        .unwrap_or_else(|error| panic!("ambient context: {error}"));
        let ambient_directory = fixture.temporary.path().join("ambient");
        fs::create_dir(&ambient_directory)
            .unwrap_or_else(|error| panic!("ambient directory: {error}"));
        add_binding(&metadata, &ambient_directory, ambient_context.clone())
            .unwrap_or_else(|error| panic!("ambient binding: {error}"));
        metadata
            .update_state(|_, state| {
                state.current_context = Some(ambient_context.clone());
                Ok(())
            })
            .unwrap_or_else(|error| panic!("ambient active context: {error}"));

        let selected_profile: crate::model::ProfileId = fixture
            .request
            .profile_ref
            .as_str()
            .parse()
            .unwrap_or_else(|error| panic!("selected profile: {error}"));
        let config = metadata
            .load_config_for_diagnostics()
            .unwrap_or_else(|error| panic!("diagnostic config: {error}"));
        let ambient_state = MutableState {
            version: crate::model::STATE_SCHEMA_VERSION,
            current_context: Some(ambient_context),
        };
        let ambient_resolution = resolve_profile(
            &config,
            &ambient_state,
            &ambient_directory,
            fixture.request.provider,
            None,
            Some(&selected_profile),
        )
        .unwrap_or_else(|error| panic!("explicit profile resolution: {error}"));
        assert_eq!(ambient_resolution.id, selected_profile);
        assert_eq!(ambient_resolution.source, ResolutionSource::ExplicitProfile);
        assert!(ambient_resolution.context.is_none());

        let mut ambient_irrelevant_config = config;
        ambient_irrelevant_config.bindings.clear();
        ambient_irrelevant_config.contexts.clear();
        ambient_irrelevant_config.default_context = None;
        let irrelevant_resolution = resolve_profile(
            &ambient_irrelevant_config,
            &MutableState::default(),
            &ambient_directory,
            fixture.request.provider,
            None,
            Some(&selected_profile),
        )
        .unwrap_or_else(|error| {
            panic!("explicit profile resolution without ambient metadata: {error}")
        });
        assert_eq!(irrelevant_resolution.id, selected_profile);
        assert_eq!(
            irrelevant_resolution.source,
            ResolutionSource::ExplicitProfile
        );
        assert!(irrelevant_resolution.context.is_none());

        fs::write(&fixture.paths.state_file, b"current_context = [")
            .unwrap_or_else(|error| panic!("corrupt mutable state fixture: {error}"));
        let authority = fixture.authority();
        let evidence = ServiceStartEvidence::new("01234567-89ab-4def-8123-456789abcdef")
            .unwrap_or_else(|error| panic!("service fixture boot evidence: {error:?}"));
        let _service = AutomationService::open(
            &fixture.paths,
            &fixture.installation,
            authority,
            &Fixture::now(),
            evidence,
        )
        .unwrap_or_else(|error| panic!("service must not load mutable state: {error:?}"));
    }

    fn encode_signature(bytes: &[u8; 64]) -> String {
        const ALPHABET: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut output = String::with_capacity(86);
        for chunk in bytes.chunks(3) {
            let value = (u32::from(chunk[0]) << 16)
                | (chunk.get(1).copied().map_or(0, u32::from) << 8)
                | chunk.get(2).copied().map_or(0, u32::from);
            output.push(char::from(ALPHABET[((value >> 18) & 63) as usize]));
            output.push(char::from(ALPHABET[((value >> 12) & 63) as usize]));
            if chunk.len() > 1 {
                output.push(char::from(ALPHABET[((value >> 6) & 63) as usize]));
            }
            if chunk.len() > 2 {
                output.push(char::from(ALPHABET[(value & 63) as usize]));
            }
        }
        output
    }

    fn open_active_mcp_service(
        fixture: &Fixture,
    ) -> (AuthenticatedCaller, AutomationService, LeaseId) {
        let (caller, service, lease_id, _) = open_active_mcp_service_with_response(fixture);
        (caller, service, lease_id)
    }

    fn open_active_mcp_service_with_response(
        fixture: &Fixture,
    ) -> (AuthenticatedCaller, AutomationService, LeaseId, Vec<u8>) {
        let authority = fixture.authority();
        let caller = MacosDevelopmentAttestor::new(true)
            .attest(&authority)
            .unwrap_or_else(|error| panic!("service fixture attestation: {error}"));
        let request = serde_json::json!({
            "jsonrpc": "2.0",
            "id": "mcp-active-lease",
            "method": "ctxlane_acquire_identity_lease",
            "params": serde_json::to_value(&fixture.request)
                .unwrap_or_else(|error| panic!("service fixture params: {error}")),
        });
        let payload = serde_json::to_vec(&request)
            .unwrap_or_else(|error| panic!("service fixture MCP frame: {error}"));
        let message = caller
            .authenticate_development_message(&authority, payload.into_boxed_slice())
            .unwrap_or_else(|error| panic!("service fixture MCP message: {error}"));
        let now = Fixture::now();
        let boot = ServiceStartEvidence::new("01234567-89ab-4def-8123-456789abcdef")
            .unwrap_or_else(|error| panic!("service fixture boot evidence: {error:?}"));
        let evidence = ProviderReadinessEvidence::ready(
            AutomationAuthMode::ChatgptOauth,
            "service-account:fake-provider"
                .parse::<PrincipalRef>()
                .unwrap_or_else(|error| panic!("principal: {error}")),
            "chatgpt-workspace:fake-workspace"
                .parse::<WorkspaceRef>()
                .unwrap_or_else(|error| panic!("workspace: {error}")),
            "exec_01ARZ3NDEKTSV4RRFFQ69G5FAV"
                .parse::<ExecutionHandle>()
                .unwrap_or_else(|error| panic!("execution handle: {error}")),
            IsolationClassification::CredentialIsolated,
        );
        let mut service = AutomationService::open_with_fixed_fake_provider_adapter(
            &fixture.paths,
            &fixture.installation,
            authority,
            &now,
            boot,
            fixture.request.profile_uid.clone(),
            fixture.request.profile_ref.clone(),
            evidence,
        )
        .unwrap_or_else(|error| panic!("service fixture open: {error:?}"));
        let clock = Fixture::clock(&service);
        let response_bytes = crate::automation::service::mcp::mcp_wire_from_authenticated_message(
            &mut service,
            &message,
            &clock,
        )
        .unwrap_or_else(|error| panic!("active MCP acquire: {error:?}"));
        let response: serde_json::Value = serde_json::from_slice(&response_bytes)
            .unwrap_or_else(|error| panic!("active MCP response: {error}"));
        assert_eq!(response["result"]["status"], "active");
        let lease_id = response["result"]["lease_id"]
            .as_str()
            .unwrap_or_else(|| panic!("active MCP response has no lease ID"))
            .parse()
            .unwrap_or_else(|error| panic!("active lease ID: {error}"));
        (caller, service, lease_id, response_bytes)
    }

    #[test]
    fn service_without_activation_resolver_durably_refuses_profile_not_ready() {
        let fixture = Fixture::new();
        let authority = fixture.authority();
        let caller = MacosDevelopmentAttestor::new(true)
            .attest(&authority)
            .unwrap_or_else(|error| panic!("service fixture attestation: {error}"));
        let payload = serde_json::to_vec(&fixture.request)
            .unwrap_or_else(|error| panic!("service fixture request encoding: {error}"));
        let message = caller
            .authenticate_development_message(&authority, payload.into_boxed_slice())
            .unwrap_or_else(|error| panic!("service fixture message: {error}"));
        let now = Fixture::now();
        let evidence = ServiceStartEvidence::new("01234567-89ab-4def-8123-456789abcdef")
            .unwrap_or_else(|error| panic!("service fixture boot evidence: {error:?}"));
        let mut service = AutomationService::open(
            &fixture.paths,
            &fixture.installation,
            authority,
            &now,
            evidence,
        )
        .unwrap_or_else(|error| panic!("service fixture open: {error:?}"));
        let first = service
            .acquire_from_authenticated_message(&message, &Fixture::clock(&service))
            .unwrap_or_else(|error| panic!("service fixture acquire: {error:?}"));
        assert_eq!(first.status, LeaseStatus::Refused);
        assert_eq!(first.refusal_code, Some(RefusalCode::ProfileNotReady));
        assert!(first.principal_ref.is_none());
        assert!(first.workspace_ref.is_none());
        assert!(first.auth_mode.is_none());
        assert!(first.expires_at.is_none());
        assert!(first.effective_policy_digest.is_none());

        let second = service
            .acquire_from_authenticated_message(&message, &Fixture::clock(&service))
            .unwrap_or_else(|error| panic!("service fixture replay: {error:?}"));
        assert_eq!(second, first);
    }

    #[test]
    fn authenticated_mcp_acquire_is_explicit_replayable_and_capability_free() {
        let fixture = Fixture::new();
        let authority = fixture.authority();
        let caller = MacosDevelopmentAttestor::new(true)
            .attest(&authority)
            .unwrap_or_else(|error| panic!("service fixture attestation: {error}"));
        let request = serde_json::json!({
            "jsonrpc": "2.0",
            "id": "mcp-lease-1",
            "method": "ctxlane_acquire_identity_lease",
            "params": serde_json::to_value(&fixture.request)
                .unwrap_or_else(|error| panic!("service fixture params: {error}")),
        });
        let payload = serde_json::to_vec(&request)
            .unwrap_or_else(|error| panic!("service fixture MCP frame: {error}"));
        let message = caller
            .authenticate_development_message(&authority, payload.into_boxed_slice())
            .unwrap_or_else(|error| panic!("service fixture MCP message: {error}"));
        let now = Fixture::now();
        let evidence = ServiceStartEvidence::new("01234567-89ab-4def-8123-456789abcdef")
            .unwrap_or_else(|error| panic!("service fixture boot evidence: {error:?}"));
        let mut service = AutomationService::open(
            &fixture.paths,
            &fixture.installation,
            authority,
            &now,
            evidence,
        )
        .unwrap_or_else(|error| panic!("service fixture open: {error:?}"));

        let first_clock = Fixture::clock(&service);
        let first = crate::automation::service::mcp::mcp_wire_from_authenticated_message(
            &mut service,
            &message,
            &first_clock,
        )
        .unwrap_or_else(|error| panic!("service fixture MCP acquire: {error:?}"));
        let first_json: serde_json::Value = serde_json::from_slice(&first)
            .unwrap_or_else(|error| panic!("service fixture MCP response: {error}"));
        assert_eq!(first_json["jsonrpc"], "2.0");
        assert_eq!(first_json["id"], "mcp-lease-1");
        assert_eq!(first_json["result"]["schema"], "ctxlane.lease-view/v1");
        assert_eq!(first_json["result"]["status"], "refused");
        assert!(first_json["result"].get("execution_handle").is_none());
        let serialized = serde_json::to_string(&first_json)
            .unwrap_or_else(|error| panic!("service fixture response serialization: {error}"));
        for forbidden in [
            "credential",
            "token",
            "keyring",
            "vendor_home",
            "CODEX_HOME",
        ] {
            assert!(
                !serialized.contains(forbidden),
                "MCP response leaked {forbidden}: {serialized}"
            );
        }

        let second_clock = Fixture::clock(&service);
        let second = crate::automation::service::mcp::mcp_wire_from_authenticated_message(
            &mut service,
            &message,
            &second_clock,
        )
        .unwrap_or_else(|error| panic!("service fixture MCP replay: {error:?}"));
        assert_eq!(second, first);
    }

    #[test]
    fn authenticated_mcp_acquire_with_fixed_adapter_returns_bound_non_secret_lease() {
        let fixture = Fixture::new();
        let authority = fixture.authority();
        let caller = MacosDevelopmentAttestor::new(true)
            .attest(&authority)
            .unwrap_or_else(|error| panic!("service fixture attestation: {error}"));
        let request = serde_json::json!({
            "jsonrpc": "2.0",
            "id": "mcp-active-lease-1",
            "method": "ctxlane_acquire_identity_lease",
            "params": serde_json::to_value(&fixture.request)
                .unwrap_or_else(|error| panic!("service fixture params: {error}")),
        });
        let payload = serde_json::to_vec(&request)
            .unwrap_or_else(|error| panic!("service fixture MCP frame: {error}"));
        let message = caller
            .authenticate_development_message(&authority, payload.into_boxed_slice())
            .unwrap_or_else(|error| panic!("service fixture MCP message: {error}"));
        let evidence = ProviderReadinessEvidence::ready(
            AutomationAuthMode::ChatgptOauth,
            "service-account:fake-provider"
                .parse::<PrincipalRef>()
                .unwrap_or_else(|error| panic!("principal: {error}")),
            "chatgpt-workspace:fake-workspace"
                .parse::<WorkspaceRef>()
                .unwrap_or_else(|error| panic!("workspace: {error}")),
            "exec_01ARZ3NDEKTSV4RRFFQ69G5FAV"
                .parse::<ExecutionHandle>()
                .unwrap_or_else(|error| panic!("execution handle: {error}")),
            IsolationClassification::CredentialIsolated,
        );
        let now = Fixture::now();
        let boot = ServiceStartEvidence::new("01234567-89ab-4def-8123-456789abcdef")
            .unwrap_or_else(|error| panic!("service fixture boot evidence: {error:?}"));
        let mut service = AutomationService::open_with_fixed_fake_provider_adapter(
            &fixture.paths,
            &fixture.installation,
            authority,
            &now,
            boot,
            fixture.request.profile_uid.clone(),
            fixture.request.profile_ref.clone(),
            evidence,
        )
        .unwrap_or_else(|error| panic!("service fixture open: {error:?}"));

        let readiness = service
            .evaluate_profile_readiness(
                message.subject(),
                message.host_identity(),
                &fixture.request.profile_uid,
                &fixture.request.profile_ref,
                &fixture.request.environment,
                fixture.request.role,
                crate::automation::contracts::ProbeTimeoutMilliseconds::from_value(5_000)
                    .unwrap_or_else(|error| panic!("probe timeout: {error}")),
                &now,
            )
            .unwrap_or_else(|error| panic!("fixed adapter readiness: {error:?}"));
        assert!(readiness.ready, "unexpected fake readiness: {readiness:?}");

        let first_clock = Fixture::clock(&service);
        let first = crate::automation::service::mcp::mcp_wire_from_authenticated_message(
            &mut service,
            &message,
            &first_clock,
        )
        .unwrap_or_else(|error| panic!("active MCP acquire: {error:?}"));
        let first_json: serde_json::Value = serde_json::from_slice(&first)
            .unwrap_or_else(|error| panic!("active MCP response: {error}"));
        assert_eq!(first_json["result"]["schema"], "ctxlane.lease-view/v1");
        assert_eq!(
            first_json["result"]["status"], "active",
            "unexpected active-lease response: {first_json}"
        );
        assert_eq!(
            first_json["result"]["profile_ref"],
            fixture.request.profile_ref.as_str()
        );
        assert_eq!(first_json["result"]["provider"], "codex");
        assert_eq!(first_json["result"]["role"], "implementer");
        assert!(first_json["result"].get("execution_handle").is_none());
        assert!(first_json["result"].get("fencing_generation").is_none());
        assert!(first_json["result"]["effective_policy_digest"].is_string());
        let serialized = String::from_utf8_lossy(&first);
        for forbidden in [
            "execution_handle",
            "credential_path",
            "token_contents",
            "keyring_path",
            "vendor_home_path",
            "CODEX_HOME=",
        ] {
            assert!(
                !serialized.contains(forbidden),
                "MCP response leaked {forbidden}: {serialized}"
            );
        }

        let replay_clock = Fixture::clock(&service);
        let replay = crate::automation::service::mcp::mcp_wire_from_authenticated_message(
            &mut service,
            &message,
            &replay_clock,
        )
        .unwrap_or_else(|error| panic!("active MCP replay: {error:?}"));
        assert_eq!(replay, first);
    }

    include!("macos_lifecycle_tests.rs");
}
