use super::*;
use crate::automation::contracts::{AutomationErrorCode, AutomationErrorSchema};

const FORBIDDEN_SUBSTRINGS: [&str; 8] = [
    "password",
    "secret",
    "token",
    "argv",
    "/home",
    "sqlite",
    "pid",
    "executable",
];

#[allow(clippy::needless_pass_by_value)]
fn request_json(id: Value, method: &str, params: Value) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": method,
        "params": params,
    }))
    .unwrap_or_else(|_| panic!("fixture must encode"))
}

fn decode_error(output: &[u8]) -> McpErrorResponse {
    serde_json::from_slice(output).unwrap_or_else(|_| panic!("must decode error response"))
}

#[test]
fn registry_is_exactly_the_nine_prd_tools_and_each_parses_and_resolves() {
    let expected = [
        "ctxlane_list_profiles",
        "ctxlane_check_profile",
        "ctxlane_resolve_profile",
        "ctxlane_acquire_identity_lease",
        "ctxlane_renew_identity_lease",
        "ctxlane_get_identity_lease",
        "ctxlane_revoke_identity_lease",
        "ctxlane_close_identity_lease",
        "ctxlane_health",
    ];
    let mut names: Vec<_> = MCP_TOOLS.iter().map(|(n, _)| *n).collect();
    names.sort_unstable();
    let mut exp = expected.to_vec();
    exp.sort_unstable();
    assert_eq!(names, exp);
    for (name, op) in MCP_TOOLS {
        assert_eq!(resolve_tool(name), Ok(op));
    }
    assert_eq!(resolve_tool("x"), Err(McpProtocolError::MethodNotFound));
}

#[test]
fn parse_request_rejects_malformed_truncated_trailing_and_oversized_input() {
    let oversized = vec![b'X'; MAX_RECORD_BYTES + 1];
    let cases: [&[u8]; 4] = [
        b"{ invalid json",
        b"{\"jsonrpc\":\"2.0\"",
        br#"{"jsonrpc":"2.0","id":"req-1","method":"ctxlane_list_profiles","params":{}} {"x":1}"#,
        &oversized,
    ];
    for payload in cases {
        assert_eq!(
            parse_request(payload),
            Err(McpProtocolError::ParseError),
            "{}-byte payload must be a parse error",
            payload.len()
        );
    }
}

#[test]
fn parse_request_rejects_duplicate_keys_at_every_depth() {
    let cases: [&[u8]; 5] = [
        // Top-level envelope duplicate.
        br#"{"jsonrpc":"2.0","id":"req-1","method":"ctxlane_list_profiles","params":{},"jsonrpc":"2.0"}"#,
        // Duplicate inside params.
        br#"{"jsonrpc":"2.0","id":"req-1","method":"ctxlane_acquire_identity_lease","params":{"k":1,"k":2}}"#,
        // Duplicate in a nested object.
        br#"{"jsonrpc":"2.0","id":"req-1","method":"ctxlane_acquire_identity_lease","params":{"outer":{"inner":1,"inner":2}}}"#,
        // Escape-equivalent duplicate: "a" decodes to "a".
        br#"{"jsonrpc":"2.0","id":"req-1","method":"ctxlane_acquire_identity_lease","params":{"a":1,"a":2}}"#,
        // Duplicate inside an object nested in an array.
        br#"{"jsonrpc":"2.0","id":"req-1","method":"ctxlane_acquire_identity_lease","params":{"list":[{"k":1,"k":2}]}}"#,
    ];
    for payload in cases {
        assert_eq!(
            parse_request(payload),
            Err(McpProtocolError::InvalidRequest),
            "payload {:?} must be rejected for duplicate keys",
            String::from_utf8_lossy(payload)
        );
    }
}

#[test]
fn check_document_accepts_repeated_key_names_in_separate_objects() {
    let payload = br#"{"jsonrpc":"2.0","id":"req-1","method":"ctxlane_list_profiles","params":{"a":{"k":1},"b":{"k":2},"list":[{"k":1},{"k":2}]}}"#;
    assert!(check_document(payload).is_ok());
}

#[test]
fn request_id_validation_128_129_bytes_and_types() {
    for id in [
        Value::Null,
        serde_json::json!(42.5),
        serde_json::json!(true),
    ] {
        assert_eq!(
            parse_request(&request_json(
                id,
                "ctxlane_list_profiles",
                serde_json::json!({})
            )),
            Err(McpProtocolError::InvalidRequest)
        );
    }
    let ok = parse_request(&request_json(
        serde_json::json!(42),
        "ctxlane_list_profiles",
        serde_json::json!({}),
    ));
    assert!(ok.is_ok());

    let cases = [
        ("x".repeat(128), true),
        ("x".repeat(129), false),
        ("é".repeat(64), true),
        ("é".repeat(64) + "x", false),
    ];
    for (id, accept) in cases {
        let ok = parse_request(&request_json(
            serde_json::json!(id),
            "ctxlane_list_profiles",
            serde_json::json!({}),
        ));
        assert_eq!(ok.is_ok(), accept);
    }
}

#[test]
fn params_validation_empty_only_and_unpublished_reject() {
    let empty_only = ["ctxlane_list_profiles", "ctxlane_health"];
    for m in empty_only {
        parse_request(&request_json(
            serde_json::json!("1"),
            m,
            serde_json::json!({}),
        ))
        .unwrap_or_else(|_| panic!("{m} must accept empty"));
        assert_eq!(
            parse_request(&request_json(
                serde_json::json!("1"),
                m,
                serde_json::json!({"x": 1})
            )),
            Err(McpProtocolError::InvalidRequest)
        );
    }
    let unpublished = [
        "ctxlane_check_profile",
        "ctxlane_resolve_profile",
        "ctxlane_renew_identity_lease",
        "ctxlane_get_identity_lease",
        "ctxlane_revoke_identity_lease",
        "ctxlane_close_identity_lease",
    ];
    for m in unpublished {
        assert_eq!(
            parse_request(&request_json(
                serde_json::json!("1"),
                m,
                serde_json::json!({})
            )),
            Err(McpProtocolError::InvalidRequest)
        );
    }
}

#[test]
fn params_validation_acquire() {
    let m = "ctxlane_acquire_identity_lease";
    assert_eq!(
        parse_request(&request_json(
            serde_json::json!("1"),
            m,
            serde_json::json!({})
        )),
        Err(McpProtocolError::InvalidRequest)
    );
    assert_eq!(
        parse_request(&request_json(
            serde_json::json!("1"),
            m,
            serde_json::json!({"unknown": 1})
        )),
        Err(McpProtocolError::InvalidRequest)
    );
    let valid_example: Value = serde_json::from_str(include_str!(
        "../../../schemas/examples/identity-lease-request.v1.json"
    ))
    .unwrap_or_else(|_| panic!("example schema must parse"));
    let valid_params = valid_example
        .as_object()
        .cloned()
        .unwrap_or_else(|| panic!("example request must be an object"));
    parse_request(&request_json(
        serde_json::json!("1"),
        m,
        valid_params.into(),
    ))
    .unwrap_or_else(|_| panic!("valid params must parse"));
}

#[test]
fn redacted_error_serialization_exposes_only_stable_fields() {
    let automation_error = AutomationError {
        schema: AutomationErrorSchema,
        operation: AutomationOperation::LeaseAcquire,
        code: AutomationErrorCode::IdempotencyConflict,
        client_request_id: None,
        lease_id: None,
    };
    let response = McpErrorResponse::redacted(
        Some(McpRequestId::String("req-1".to_string())),
        automation_error,
    );
    let encoded = serde_json::to_value(&response).unwrap_or_else(|_| panic!("must encode"));
    assert_eq!(
        encoded,
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": "req-1",
            "error": {
                "code": -32000,
                "message": "automation request refused",
                "data": {
                    "schema": "ctxlane.automation-error/v1",
                    "operation": "lease-acquire",
                    "code": "idempotency-conflict",
                    "client_request_id": null,
                    "lease_id": null,
                },
            },
        })
    );
    let rendered = encoded.to_string().to_ascii_lowercase();
    for forbidden in FORBIDDEN_SUBSTRINGS {
        assert!(
            !rendered.contains(forbidden),
            "redacted error must not contain {forbidden:?}, got {rendered}"
        );
    }
}

#[test]
fn redacted_error_fails_closed_on_invalid_operation_code_binding() {
    let malformed = AutomationError {
        schema: AutomationErrorSchema,
        operation: AutomationOperation::LeaseInspect,
        code: AutomationErrorCode::IdempotencyConflict,
        client_request_id: None,
        lease_id: None,
    };
    let response =
        McpErrorResponse::redacted(Some(McpRequestId::String("req-1".to_string())), malformed);
    let encoded = serde_json::to_value(&response).unwrap_or_else(|_| panic!("must encode"));
    assert_eq!(
        encoded["error"]["data"]["operation"],
        serde_json::json!("lease-inspect")
    );
    assert_eq!(
        encoded["error"]["data"]["code"],
        serde_json::json!("internal-error")
    );
    assert_eq!(encoded["error"]["data"]["lease_id"], Value::Null);
    assert_eq!(encoded["error"]["data"]["client_request_id"], Value::Null);
}

#[test]
fn handle_one_record_answers_null_id_for_untrustworthy_input() {
    let oversized = vec![b'X'; MAX_RECORD_BYTES + 1];
    let malformed = b"{ broken json".to_vec();
    let duplicate = br#"{"jsonrpc":"2.0","id":"req-1","method":"ctxlane_list_profiles","params":{},"id":"req-2"}"#.to_vec();
    let null_id = request_json(Value::Null, "ctxlane_list_profiles", serde_json::json!({}));
    let cases = [
        (oversized, -32700),
        (malformed, -32700),
        (duplicate, -32600),
        (null_id, -32600),
    ];
    for (input, code) in cases {
        let response = decode_error(&handle_one_record(&input));
        assert_eq!(response.id, None, "expected null id for code {code}");
        assert_eq!(response.error.code, code);
        assert!(response.error.data.is_none());
    }
}

#[test]
fn handle_one_record_preserves_valid_id_on_envelope_and_method_errors() {
    let string_id = || Some(McpRequestId::String("req-1".to_string()));
    let cases: [(&[u8], Option<McpRequestId>, i64); 4] = [
        (
            // Unknown top-level envelope field.
            br#"{"jsonrpc":"2.0","id":"req-1","method":"ctxlane_list_profiles","params":{},"extra":1}"#,
            string_id(),
            -32600,
        ),
        (
            // Wrong jsonrpc version tag, numeric id.
            br#"{"jsonrpc":"1.0","id":7,"method":"ctxlane_list_profiles","params":{}}"#,
            Some(McpRequestId::Number(7)),
            -32600,
        ),
        (
            // Non-object params.
            br#"{"jsonrpc":"2.0","id":"req-1","method":"ctxlane_list_profiles","params":[1]}"#,
            string_id(),
            -32600,
        ),
        (
            // Unknown method maps to MethodNotFound with the id kept.
            br#"{"jsonrpc":"2.0","id":"req-1","method":"profile.delete","params":{}}"#,
            string_id(),
            -32601,
        ),
    ];
    for (input, id, code) in cases {
        let response = decode_error(&handle_one_record(input));
        assert_eq!(response.id, id, "unexpected id for code {code}");
        assert_eq!(response.error.code, code);
        assert!(response.error.data.is_none());
    }
}

#[test]
fn handle_one_record_stays_inert_and_never_echoes_results() {
    let payload = request_json(
        serde_json::json!("req-42"),
        "ctxlane_list_profiles",
        serde_json::json!({}),
    );

    let output = handle_one_record(&payload);
    let rendered = String::from_utf8_lossy(&output).to_lowercase();
    for forbidden in FORBIDDEN_SUBSTRINGS {
        assert!(
            !rendered.contains(forbidden),
            "response must not contain {forbidden:?}"
        );
    }

    let response = decode_error(&output);
    assert_eq!(
        response.id,
        Some(McpRequestId::String("req-42".to_string()))
    );
    assert_eq!(response.error.code, -32700);
    assert_eq!(response.error.message, "parse error");
    assert!(response.error.data.is_none());
}

#[test]
fn typed_success_responses_contain_no_forbidden_content() {
    use crate::model::{AutomationConcurrencyMode, AutomationProfileView, AutomationRole};
    use std::collections::BTreeSet;

    let profile = AutomationProfileView {
        profile_uid: "profile_01ARZ3NDEKTSV4RRFFQ69G5FAV"
            .parse()
            .unwrap_or_else(|e| panic!("uid: {e}")),
        profile_ref: "claude:test".parse().unwrap_or_else(|e| panic!("ref: {e}")),
        provider: crate::model::Provider::Claude,
        auth_mode: "wif".to_string(),
        eligible: true,
        environment_count: 1,
        roles: BTreeSet::from([AutomationRole::Implementer]),
        caller_subject_count: 1,
        lease_ttl_seconds: 900,
        max_session_seconds: 14400,
        max_concurrent_leases: 1,
        concurrency_mode: AutomationConcurrencyMode::Exclusive,
        shared_state_isolation_requirement: None,
        require_workload_identity: true,
        authentication_exception_acknowledged: false,
        isolation_exception_acknowledged: false,
    };

    let response =
        McpSuccessResponse::profile_list(McpRequestId::String("req-1".to_string()), vec![profile]);
    let encoded = serde_json::to_string(&response).unwrap_or_else(|e| panic!("encode: {e}"));
    let rendered = encoded.to_ascii_lowercase();
    for forbidden in FORBIDDEN_SUBSTRINGS {
        assert!(
            !rendered.contains(forbidden),
            "profile list must not contain {forbidden:?}"
        );
    }
    assert!(!rendered.contains("execution_handle"));
    assert!(rendered.contains("\"schema\":\"ctxlane.profile-list/v1\""));

    let health = ServiceHealthResult::from_authenticated_service(
        crate::automation::store::ReadyStoreHealth {
            store_available: true,
            recovery_complete: true,
        },
    );
    let response = McpSuccessResponse::service_health(McpRequestId::Number(42), health);
    let encoded = serde_json::to_string(&response).unwrap_or_else(|e| panic!("encode: {e}"));
    let rendered = encoded.to_ascii_lowercase();
    for forbidden in FORBIDDEN_SUBSTRINGS {
        assert!(
            !rendered.contains(forbidden),
            "service health must not contain {forbidden:?}"
        );
    }
    assert!(!rendered.contains("execution_handle"));
    assert!(rendered.contains("\"schema\":\"ctxlane.service-health/v1\""));
    assert!(rendered.contains("\"ready\":false"));
}

#[test]
fn service_health_does_not_claim_unproven_production_gates() {
    let health = ServiceHealthResult::from_authenticated_service(
        crate::automation::store::ReadyStoreHealth {
            store_available: true,
            recovery_complete: true,
        },
    );

    assert!(health.process_liveness);
    assert!(health.store_available);
    assert!(health.recovery_complete);
    assert!(health.controller_channel_ready);
    assert!(health.policy_trust_root_valid);
    assert!(!health.profile_readiness);
    assert!(!health.harness_ready);
    assert!(!health.capacity_available);
    assert!(!health.audit_export_healthy);
    assert!(!health.ready);
}

#[test]
fn service_health_propagates_store_unavailability_and_recovery_debt() {
    let health = ServiceHealthResult::from_authenticated_service(
        crate::automation::store::ReadyStoreHealth {
            store_available: false,
            recovery_complete: false,
        },
    );

    assert!(!health.store_available);
    assert!(!health.recovery_complete);
    assert!(!health.ready);
}

#[test]
fn mcp_candidate_discriminator_recognizes_bounded_jsonrpc_objects() {
    let valid_request =
        br#"{"jsonrpc":"2.0","id":"req-1","method":"ctxlane_list_profiles","params":{}}"#;
    assert!(is_mcp_candidate(valid_request));

    let method_only = br#"{"method":"ctxlane_health","params":{}}"#;
    assert!(is_mcp_candidate(method_only));

    let jsonrpc_only = br#"{"jsonrpc":"2.0","id":1,"result":{}}"#;
    assert!(is_mcp_candidate(jsonrpc_only));

    let malformed = b"{ broken json";
    assert!(!is_mcp_candidate(malformed));

    let oversized = vec![b'X'; MAX_RECORD_BYTES + 1];
    assert!(!is_mcp_candidate(&oversized));

    let duplicate_keys = br#"{"jsonrpc":"2.0","id":"req-1","id":"req-2"}"#;
    assert!(!is_mcp_candidate(duplicate_keys));

    let not_object = br#"["jsonrpc","2.0"]"#;
    assert!(!is_mcp_candidate(not_object));

    let no_marker = br#"{"foo":"bar","baz":123}"#;
    assert!(!is_mcp_candidate(no_marker));
}

#[test]
fn malformed_mcp_frames_do_not_look_like_legacy_lease_requests() {
    assert!(is_mcp_frame(br#"{"jsonrpc":"2.0","id":1,"#));
    assert!(is_mcp_frame(
        br#"{"method":"ctxlane_health","method":"ctxlane_health"}"#
    ));
    let mut oversized =
        br#"{"jsonrpc":"2.0","id":1,"method":"ctxlane_health","params":{"padding":""#.to_vec();
    oversized.resize(MAX_RECORD_BYTES + 1, b'x');
    assert!(is_mcp_frame(&oversized));
    assert!(!is_mcp_frame(
        br#"{"schema":"ctxlane.identity-lease-request/v1"}"#
    ));
}
