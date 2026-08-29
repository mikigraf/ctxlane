//! Sealed execution admission scaffold. Production wiring deferred.

use serde::Deserialize;
use std::fmt;

use super::contracts::{AgentRole, HostIdentity, LeaseId, ProfileUid, RunId, Sha256Digest};
use super::lease::ServiceClockGeneration;
use super::policy::EffectivePolicy;

// Private wire schema validator with strict field requirements.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExecutionRequestWire {
    schema: String,
    operation: String,
    request_id: String,
}

/// Crate-private structured execution request with sealed decoding and static redacted debug.
pub(crate) struct StructuredExecutionRequest {
    request_id: String,
}

impl StructuredExecutionRequest {
    /// Decode from bounded JSON with strict schema enforcement.
    /// Rejects: unknown fields, malformed/oversize payload, wrong schema/operation,
    /// `request_id` outside 1..64 bytes or containing non-ASCII-alnum characters.
    pub(crate) fn from_json(data: &[u8]) -> Result<Self, ExecutionGateError> {
        if data.len() > 1024 {
            return Err(ExecutionGateError::InvalidRequest);
        }

        super::json::validate_unique_document(data)
            .map_err(|_| ExecutionGateError::InvalidRequest)?;
        let wire: ExecutionRequestWire =
            serde_json::from_slice(data).map_err(|_| ExecutionGateError::InvalidRequest)?;

        if wire.schema != "ctxlane.execution-request/v1" {
            return Err(ExecutionGateError::InvalidRequest);
        }
        if wire.operation != "provider-harness" {
            return Err(ExecutionGateError::InvalidRequest);
        }

        // Request ID: 1..64 bytes, ASCII alphanumeric or . _ : -
        let request_id = &wire.request_id;
        if request_id.is_empty() || request_id.len() > 64 {
            return Err(ExecutionGateError::InvalidRequest);
        }
        if !request_id.bytes().all(|b| {
            matches!(
                b,
                b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'.' | b'_' | b':' | b'-'
            )
        }) {
            return Err(ExecutionGateError::InvalidRequest);
        }

        Ok(StructuredExecutionRequest {
            request_id: request_id.clone(),
        })
    }
}

impl fmt::Debug for StructuredExecutionRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "StructuredExecutionRequest([redacted])")
    }
}

/// Sealed authority binding capturing exact lease, generation, and policy state.
pub(crate) struct AuthorityBinding {
    lease_id: LeaseId,
    generation: ServiceClockGeneration,
    role: AgentRole,
    run_id: RunId,
    host_identity: HostIdentity,
    profile_uid: ProfileUid,
    policy_digest: Sha256Digest,
}

impl AuthorityBinding {
    /// Bind execution authority from lease and effective policy.
    /// Rejects zero generation. Captures exact lease id, generation, role,
    /// `run_id`, `host_identity`, `profile_uid`, and policy digest.
    pub(crate) fn from_policy(
        lease_id: &LeaseId,
        generation: ServiceClockGeneration,
        policy: &EffectivePolicy,
    ) -> Result<Self, ExecutionGateError> {
        Self::from_parts(
            lease_id.clone(),
            generation,
            policy.role,
            policy.run_id.clone(),
            policy.host_identity.clone(),
            policy.profile_uid.clone(),
            policy.digest(),
        )
    }

    fn from_parts(
        lease_id: LeaseId,
        generation: ServiceClockGeneration,
        role: AgentRole,
        run_id: RunId,
        host_identity: HostIdentity,
        profile_uid: ProfileUid,
        policy_digest: Sha256Digest,
    ) -> Result<Self, ExecutionGateError> {
        if generation.get() == 0 {
            return Err(ExecutionGateError::InvalidRequest);
        }

        Ok(AuthorityBinding {
            lease_id,
            generation,
            role,
            run_id,
            host_identity,
            profile_uid,
            policy_digest,
        })
    }

    #[cfg(test)]
    pub(crate) fn test_from_parts(
        lease_id: LeaseId,
        generation: ServiceClockGeneration,
        role: AgentRole,
        run_id: RunId,
        host_identity: HostIdentity,
        profile_uid: ProfileUid,
        policy_digest: Sha256Digest,
    ) -> Result<Self, ExecutionGateError> {
        Self::from_parts(
            lease_id,
            generation,
            role,
            run_id,
            host_identity,
            profile_uid,
            policy_digest,
        )
    }

    /// Build domain-separated SHA-256 journal digest from all binding and request fields.
    /// Uses ctxlane.execution-preparation/v1 domain, big-endian generation, and length-prefixed values.
    fn journal_digest(&self, request: &StructuredExecutionRequest) -> Sha256Digest {
        let mut payload = Vec::new();
        payload.extend_from_slice(b"ctxlane.execution-preparation/v1\0");

        // Input fields are bounded before this point; saturation is defensive if that
        // invariant ever changes and keeps digest construction infallible.
        let bounded_length = |value: usize| u32::try_from(value).unwrap_or(u32::MAX);

        // Helper appends both field name and field value with u32 big-endian lengths.
        let add_field = |p: &mut Vec<u8>, name: &str, value: &str| {
            let name_len = bounded_length(name.len()).to_be_bytes();
            p.extend_from_slice(&name_len);
            p.extend_from_slice(name.as_bytes());
            let value_len = bounded_length(value.len()).to_be_bytes();
            p.extend_from_slice(&value_len);
            p.extend_from_slice(value.as_bytes());
        };

        // Generation as named field with 8 big-endian bytes.
        let generation_bytes = self.generation.get().to_be_bytes();
        let gen_name_len = bounded_length(b"generation".len()).to_be_bytes();
        payload.extend_from_slice(&gen_name_len);
        payload.extend_from_slice(b"generation");
        let gen_value_len = bounded_length(generation_bytes.len()).to_be_bytes();
        payload.extend_from_slice(&gen_value_len);
        payload.extend_from_slice(&generation_bytes);

        add_field(&mut payload, "schema", "ctxlane.execution-request/v1");
        add_field(&mut payload, "operation", "provider-harness");
        add_field(&mut payload, "request_id", &request.request_id);
        add_field(&mut payload, "lease_id", self.lease_id.as_str());

        // Role as kebab-case per serde naming.
        let role_str = match self.role {
            AgentRole::Implementer => "implementer",
            AgentRole::LocalReviewer => "local-reviewer",
            AgentRole::PrReviewer => "pr-reviewer",
        };
        add_field(&mut payload, "role", role_str);

        add_field(&mut payload, "run_id", self.run_id.as_str());
        add_field(&mut payload, "host_identity", self.host_identity.as_str());
        add_field(&mut payload, "profile_uid", self.profile_uid.as_str());
        add_field(
            &mut payload,
            "policy_digest",
            &self.policy_digest.to_string(),
        );

        Sha256Digest::hash(payload)
    }
}

/// Execution admission errors, non-echoing and non-revealing.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub(crate) enum ExecutionGateError {
    /// Platform does not support execution admission.
    UnsupportedPlatform,
    /// Request failed validation or policy check failed.
    InvalidRequest,
    /// Journal adapter rejected execution.
    JournalDenied,
    /// Journal adapter unavailable.
    JournalUnavailable,
    /// Journal adapter detected prior execution (replay).
    JournalReplay,
}

/// Canonical journal preparation state: binding reference, `request_id` reference, and digest.
pub(crate) struct JournalPreparation<'a> {
    binding: &'a AuthorityBinding,
    request_id: &'a str,
    digest: &'a Sha256Digest,
}

/// Opaque launch permit issued only for successful journal outcomes.
#[derive(PartialEq, Eq)]
pub(crate) struct LaunchPermit {
    digest: Sha256Digest,
}

impl fmt::Debug for LaunchPermit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "LaunchPermit([redacted])")
    }
}

/// Sealed private adapter trait mirroring store `prepare_execution` shape.
/// Production implementation is store-owned and deferred; no fake SQL or mock implementation.
mod sealed {
    use super::JournalPreparation;

    pub trait Sealed {}

    pub(crate) trait JournalAdapter: Sealed {
        /// Prepare execution journal from preparation state.
        /// Returns `Prepared`, `AlreadyJournaled`, `Denied`, or `Unavailable`.
        fn prepare_execution(&mut self, prep: &JournalPreparation<'_>) -> JournalOutcome;
    }

    #[derive(Debug, Clone, Copy, Eq, PartialEq)]
    pub(crate) enum JournalOutcome {
        Prepared,
        AlreadyJournaled,
        Denied,
        Unavailable,
    }
}

pub(crate) use sealed::{JournalAdapter, JournalOutcome};

/// Platform qualification state: Linux-only in production.
#[derive(Clone, Copy)]
pub(crate) struct PlatformQualification(bool);

/// Gate order: platform qualification first, then adapter call.
/// Produces opaque `LaunchPermit` only for `Prepared`.
/// `AlreadyJournaled` returns `JournalReplay`; `Denied` and `Unavailable` unchanged.
pub(crate) fn qualify_and_gate(
    binding: &AuthorityBinding,
    request: &StructuredExecutionRequest,
    qualification: PlatformQualification,
    adapter: &mut dyn JournalAdapter,
) -> Result<LaunchPermit, ExecutionGateError> {
    // Platform qualification check first.
    if !qualification.0 {
        return Err(ExecutionGateError::UnsupportedPlatform);
    }

    // Build journal preparation state from references.
    let digest = binding.journal_digest(request);
    let prep = JournalPreparation {
        binding,
        request_id: request.request_id.as_str(),
        digest: &digest,
    };

    // Adapter call, once only.
    let outcome = adapter.prepare_execution(&prep);
    match outcome {
        JournalOutcome::Prepared => Ok(LaunchPermit { digest }),
        JournalOutcome::AlreadyJournaled => Err(ExecutionGateError::JournalReplay),
        JournalOutcome::Denied => Err(ExecutionGateError::JournalDenied),
        JournalOutcome::Unavailable => Err(ExecutionGateError::JournalUnavailable),
    }
}

/// Platform qualification: Linux-only in production.
pub(crate) fn qualify_platform() -> PlatformQualification {
    PlatformQualification(cfg!(target_os = "linux"))
}

#[cfg(test)]
fn test_qualification_supported() -> PlatformQualification {
    PlatformQualification(true)
}

#[cfg(test)]
fn test_qualification_unsupported() -> PlatformQualification {
    PlatformQualification(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fmt::Debug;
    use std::str::FromStr;

    fn parsed<T: FromStr + Debug>(s: &str) -> T {
        T::from_str(s).unwrap_or_else(|_| panic!("failed to parse: {s:?}"))
    }

    fn fixture_json(request_id: &str) -> Vec<u8> {
        format!(
            r#"{{"schema":"ctxlane.execution-request/v1","operation":"provider-harness","request_id":"{request_id}"}}"#
        )
        .into_bytes()
    }

    fn parse_request(request_id: &str) -> StructuredExecutionRequest {
        StructuredExecutionRequest::from_json(&fixture_json(request_id))
            .unwrap_or_else(|_| panic!("failed to parse request_id: {request_id}"))
    }

    fn fixture_binding(gen_val: u64) -> AuthorityBinding {
        let generation = ServiceClockGeneration::from_value(gen_val);
        AuthorityBinding::test_from_parts(
            parsed::<LeaseId>("lease_01ARZ3NDEKTSV4RRFFQ69G5FB0"),
            generation,
            AgentRole::LocalReviewer,
            parsed::<RunId>("run_01ARZ3NDEKTSV4RRFFQ69G5FAV"),
            parsed::<HostIdentity>("host:runner-01"),
            parsed::<ProfileUid>("profile_01ARZ3NDEKTSV4RRFFQ69G5FAV"),
            Sha256Digest::hash(b"policy"),
        )
        .unwrap_or_else(|_| panic!("failed to create binding"))
    }

    struct FakeAdapter {
        calls: Vec<(String, Sha256Digest, u64)>,
        outcome: JournalOutcome,
    }

    impl sealed::Sealed for FakeAdapter {}

    impl JournalAdapter for FakeAdapter {
        fn prepare_execution(&mut self, prep: &JournalPreparation) -> JournalOutcome {
            self.calls.push((
                prep.request_id.to_string(),
                *prep.digest,
                prep.binding.generation.get(),
            ));
            self.outcome
        }
    }

    #[test]
    fn hostile_unknown_fields() {
        let hostile: &[&[u8]] = &[
            br#"{"schema":"ctxlane.execution-request/v1","operation":"provider-harness","request_id":"x","executable":"/bin/sh"}"#,
            br#"{"schema":"ctxlane.execution-request/v1","operation":"provider-harness","request_id":"x","path":"/tmp"}"#,
            br#"{"schema":"ctxlane.execution-request/v1","operation":"provider-harness","request_id":"x","shell":"bash"}"#,
            br#"{"schema":"ctxlane.execution-request/v1","operation":"provider-harness","request_id":"x","command":"pwd"}"#,
            br#"{"schema":"ctxlane.execution-request/v1","operation":"provider-harness","request_id":"x","argv":["a"]}"#,
            br#"{"schema":"ctxlane.execution-request/v1","operation":"provider-harness","request_id":"x","args":["a"]}"#,
            br#"{"schema":"ctxlane.execution-request/v1","operation":"provider-harness","request_id":"x","env":{"A":"B"}}"#,
            br#"{"schema":"ctxlane.execution-request/v1","operation":"provider-harness","request_id":"x","environment":{"A":"B"}}"#,
            br#"{"schema":"ctxlane.execution-request/v1","operation":"provider-harness","request_id":"x","credential":"secret"}"#,
            br#"{"schema":"ctxlane.execution-request/v1","operation":"provider-harness","request_id":"x","token":"abc"}"#,
            br#"{"schema":"ctxlane.execution-request/v1","operation":"provider-harness","request_id":"x","keyring":"secret"}"#,
            br#"{"schema":"ctxlane.execution-request/v1","operation":"provider-harness","request_id":"x","vendor_home":"/home"}"#,
            br#"{"schema":"ctxlane.execution-request/v1","operation":"provider-harness","request_id":"x","provider_home":"/home"}"#,
            br#"{"schema":"ctxlane.execution-request/v1","operation":"provider-harness","request_id":"x","metadata":{"argv":["bin/sh"]}}"#,
            br#"{"schema":"ctxlane.execution-request/v1","operation":"provider-harness","request_id":"x","metadata":{"env":{"PATH":"/bin"}}}"#,
        ];
        for json in hostile {
            assert!(StructuredExecutionRequest::from_json(json).is_err());
        }
    }

    #[test]
    fn malformed_json() {
        assert!(StructuredExecutionRequest::from_json(br#"{"schema":""#).is_err());
    }

    #[test]
    fn duplicate_schema() {
        assert!(StructuredExecutionRequest::from_json(
            br#"{"schema":"ctxlane.execution-request/v1","operation":"provider-harness","request_id":"x","request_id":"x"}"#
        )
        .is_err());
    }

    #[test]
    fn over_1024_bytes() {
        let id = "x".repeat(1100);
        let json = format!(
            r#"{{"schema":"ctxlane.execution-request/v1","operation":"provider-harness","request_id":"{id}"}}"#
        );
        assert!(StructuredExecutionRequest::from_json(json.as_bytes()).is_err());
    }

    #[test]
    fn wrong_schema() {
        assert!(StructuredExecutionRequest::from_json(
            br#"{"schema":"ctxlane.execution-request/v2","operation":"provider-harness","request_id":"x"}"#
        )
        .is_err());
    }

    #[test]
    fn wrong_operation() {
        assert!(StructuredExecutionRequest::from_json(
            br#"{"schema":"ctxlane.execution-request/v1","operation":"unknown","request_id":"x"}"#
        )
        .is_err());
    }

    #[test]
    fn empty_request_id() {
        assert!(StructuredExecutionRequest::from_json(
            br#"{"schema":"ctxlane.execution-request/v1","operation":"provider-harness","request_id":""}"#
        )
        .is_err());
    }

    #[test]
    fn over_64_request_id() {
        let id = "x".repeat(65);
        let json = format!(
            r#"{{"schema":"ctxlane.execution-request/v1","operation":"provider-harness","request_id":"{id}"}}"#
        );
        assert!(StructuredExecutionRequest::from_json(json.as_bytes()).is_err());
    }

    #[test]
    fn slash_request_id() {
        assert!(StructuredExecutionRequest::from_json(
            br#"{"schema":"ctxlane.execution-request/v1","operation":"provider-harness","request_id":"a/b"}"#
        )
        .is_err());
    }

    #[test]
    fn backslash_request_id() {
        assert!(StructuredExecutionRequest::from_json(
            br#"{"schema":"ctxlane.execution-request/v1","operation":"provider-harness","request_id":"a\b"}"#
        )
        .is_err());
    }

    #[test]
    fn whitespace_request_id() {
        assert!(StructuredExecutionRequest::from_json(
            br#"{"schema":"ctxlane.execution-request/v1","operation":"provider-harness","request_id":"a b"}"#
        )
        .is_err());
    }

    #[test]
    fn control_char_request_id() {
        assert!(StructuredExecutionRequest::from_json(
            "{\"schema\":\"ctxlane.execution-request/v1\",\"operation\":\"provider-harness\",\"request_id\":\"a\\u0000b\"}"
                .as_bytes()
        )
        .is_err());
    }

    #[test]
    fn non_ascii_request_id() {
        assert!(
            StructuredExecutionRequest::from_json(
                "{\
                    \"schema\":\"ctxlane.execution-request/v1\",\
                    \"operation\":\"provider-harness\",\
                    \"request_id\":\"café\"\
                }"
                .as_bytes()
            )
            .is_err()
        );
    }

    #[test]
    fn invalid_punctuation_request_id() {
        assert!(StructuredExecutionRequest::from_json(
            br#"{"schema":"ctxlane.execution-request/v1","operation":"provider-harness","request_id":"a@b"}"#
        )
        .is_err());
        assert!(StructuredExecutionRequest::from_json(
            br#"{"schema":"ctxlane.execution-request/v1","operation":"provider-harness","request_id":"a#b"}"#
        )
        .is_err());
    }

    #[test]
    fn valid_request() {
        assert!(StructuredExecutionRequest::from_json(&fixture_json("valid-req-1")).is_ok());
    }

    #[test]
    fn binding_preserves_fields() {
        let binding = fixture_binding(5);
        assert_eq!(
            binding.lease_id.as_str(),
            "lease_01ARZ3NDEKTSV4RRFFQ69G5FB0"
        );
        assert_eq!(binding.generation.get(), 5);
        assert_eq!(binding.role, AgentRole::LocalReviewer);
        assert_eq!(binding.run_id.as_str(), "run_01ARZ3NDEKTSV4RRFFQ69G5FAV");
        assert_eq!(binding.host_identity.as_str(), "host:runner-01");
        assert_eq!(
            binding.profile_uid.as_str(),
            "profile_01ARZ3NDEKTSV4RRFFQ69G5FAV"
        );
        assert_eq!(binding.policy_digest, Sha256Digest::hash(b"policy"));
    }

    #[test]
    fn binding_zero_generation_rejected() {
        assert!(
            AuthorityBinding::test_from_parts(
                parsed::<LeaseId>("lease_01ARZ3NDEKTSV4RRFFQ69G5FB0"),
                ServiceClockGeneration::from_value(0),
                AgentRole::LocalReviewer,
                parsed::<RunId>("run_01ARZ3NDEKTSV4RRFFQ69G5FAV"),
                parsed::<HostIdentity>("host:runner-01"),
                parsed::<ProfileUid>("profile_01ARZ3NDEKTSV4RRFFQ69G5FAV"),
                Sha256Digest::hash(b"policy"),
            )
            .is_err()
        );
    }

    #[test]
    fn request_debug_redacted() {
        let req = parse_request("secret-id");
        assert_eq!(format!("{req:?}"), "StructuredExecutionRequest([redacted])");
        assert!(!format!("{req:?}").contains("secret"));
    }

    #[test]
    fn permit_debug_redacted() {
        let permit = LaunchPermit {
            digest: Sha256Digest::hash(b"x"),
        };
        let debug = format!("{permit:?}");
        assert_eq!(debug, "LaunchPermit([redacted])");
        // No exact static Debug strings leaked
        assert!(!debug.contains("lease_01ARZ3NDEKTSV4RRFFQ69G5FB0"));
        assert!(!debug.contains("run_01ARZ3NDEKTSV4RRFFQ69G5FAV"));
        assert!(!debug.contains("host:runner-01"));
        assert!(!debug.contains("profile_01ARZ3NDEKTSV4RRFFQ69G5FAV"));
        // No hostile marker
        assert!(!debug.contains("/bin/sh"));
    }

    #[test]
    fn unsupported_platform_before_adapter() {
        let binding = fixture_binding(1);
        let request = parse_request("req-1");
        let mut adapter = FakeAdapter {
            calls: Vec::new(),
            outcome: JournalOutcome::Prepared,
        };
        let result = qualify_and_gate(
            &binding,
            &request,
            test_qualification_unsupported(),
            &mut adapter,
        );
        assert!(matches!(
            result,
            Err(ExecutionGateError::UnsupportedPlatform)
        ));
        assert_eq!(adapter.calls.len(), 0);
    }

    #[test]
    fn prepared_returns_permit() {
        let binding = fixture_binding(1);
        let request = parse_request("req-p1");
        let expected_digest = binding.journal_digest(&request);
        let mut adapter = FakeAdapter {
            calls: Vec::new(),
            outcome: JournalOutcome::Prepared,
        };
        let result = qualify_and_gate(
            &binding,
            &request,
            test_qualification_supported(),
            &mut adapter,
        );
        let Ok(permit) = result else {
            panic!("expected Ok permit")
        };
        assert_eq!(permit.digest, expected_digest);
        assert_eq!(adapter.calls.len(), 1);
        assert_eq!(adapter.calls[0], ("req-p1".to_string(), expected_digest, 1));
    }

    #[test]
    fn already_journaled_no_permit() {
        let binding = fixture_binding(2);
        let request = parse_request("req-p2");
        let expected_digest = binding.journal_digest(&request);
        let mut adapter = FakeAdapter {
            calls: Vec::new(),
            outcome: JournalOutcome::AlreadyJournaled,
        };
        let result = qualify_and_gate(
            &binding,
            &request,
            test_qualification_supported(),
            &mut adapter,
        );
        assert!(matches!(result, Err(ExecutionGateError::JournalReplay)));
        assert_eq!(adapter.calls.len(), 1);
        assert_eq!(adapter.calls[0], ("req-p2".to_string(), expected_digest, 2));
    }

    #[test]
    fn denied_no_permit() {
        let binding = fixture_binding(3);
        let request = parse_request("req-d1");
        let expected_digest = binding.journal_digest(&request);
        let mut adapter = FakeAdapter {
            calls: Vec::new(),
            outcome: JournalOutcome::Denied,
        };
        let result = qualify_and_gate(
            &binding,
            &request,
            test_qualification_supported(),
            &mut adapter,
        );
        assert!(matches!(result, Err(ExecutionGateError::JournalDenied)));
        assert_eq!(adapter.calls.len(), 1);
        assert_eq!(adapter.calls[0], ("req-d1".to_string(), expected_digest, 3));
    }

    #[test]
    fn unavailable_no_permit() {
        let binding = fixture_binding(4);
        let request = parse_request("req-u1");
        let expected_digest = binding.journal_digest(&request);
        let mut adapter = FakeAdapter {
            calls: Vec::new(),
            outcome: JournalOutcome::Unavailable,
        };
        let result = qualify_and_gate(
            &binding,
            &request,
            test_qualification_supported(),
            &mut adapter,
        );
        assert!(matches!(
            result,
            Err(ExecutionGateError::JournalUnavailable)
        ));
        assert_eq!(adapter.calls.len(), 1);
        assert_eq!(adapter.calls[0], ("req-u1".to_string(), expected_digest, 4));
    }
}
