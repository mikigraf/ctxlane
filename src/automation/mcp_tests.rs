//! Extended tests for the MCP wire protocol module.
//!
//! These tests cover boundary cases, security properties, and integration behavior
//! of the JSON-RPC 2.0 request/response handling.

#[cfg(test)]
mod tests {
    use crate::automation::contracts::IdentityLeaseResponse;
    use crate::automation::mcp::{
        McpErrorResponse, McpProtocolError, McpRequestId, McpSuccessResponse, handle_one_record,
        parse_request,
    };
    use serde_json::Value;

    const FORBIDDEN_SUBSTRINGS: [&str; 9] = [
        "password",
        "secret",
        "token",
        "argv",
        "/home",
        "sqlite",
        "pid",
        "env",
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

    #[test]
    fn parse_request_rejects_fractional_request_id() {
        let payload = serde_json::to_vec(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": 42.5,
            "method": "ctxlane_list_profiles",
            "params": {},
        }))
        .unwrap_or_else(|_| panic!("must encode"));
        assert_eq!(
            parse_request(&payload),
            Err(McpProtocolError::InvalidRequest)
        );
    }

    #[test]
    fn parse_request_rejects_boolean_request_id() {
        let payload = serde_json::to_vec(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": true,
            "method": "ctxlane_list_profiles",
            "params": {},
        }))
        .unwrap_or_else(|_| panic!("must encode"));
        assert_eq!(
            parse_request(&payload),
            Err(McpProtocolError::InvalidRequest)
        );
    }

    #[test]
    fn parse_request_rejects_oversized_request_id() {
        let payload =
            br#"{"jsonrpc":"2.0","id":9223372036854775808,"method":"ctxlane_list_profiles","params":{}}"#;
        assert_eq!(
            parse_request(payload),
            Err(McpProtocolError::InvalidRequest)
        );
    }

    #[test]
    fn parse_request_rejects_oversized_input() {
        let oversized = vec![b'X'; 65537];
        assert_eq!(parse_request(&oversized), Err(McpProtocolError::ParseError));
    }

    #[test]
    fn parse_request_rejects_duplicate_top_level_keys() {
        // Manually construct JSON with duplicate "jsonrpc" keys
        let payload = br#"{"jsonrpc":"2.0","id":"req-1","method":"ctxlane_list_profiles","params":{},"jsonrpc":"2.1"}"#;
        assert_eq!(
            parse_request(payload),
            Err(McpProtocolError::InvalidRequest)
        );
    }

    #[test]
    fn parse_request_rejects_duplicate_keys_in_params() {
        let payload = br#"{"jsonrpc":"2.0","id":"req-1","method":"ctxlane_acquire_identity_lease","params":{"key":"val1","key":"val2"}}"#;
        assert_eq!(
            parse_request(payload),
            Err(McpProtocolError::InvalidRequest)
        );
    }

    #[test]
    fn parse_request_rejects_duplicate_keys_in_nested_objects() {
        let payload = br#"{"jsonrpc":"2.0","id":"req-1","method":"ctxlane_acquire_identity_lease","params":{"outer":{"inner":"val1","inner":"val2"}}}"#;
        assert_eq!(
            parse_request(payload),
            Err(McpProtocolError::InvalidRequest)
        );
    }

    #[test]
    fn parse_request_rejects_string_id_exceeding_128_bytes() {
        let long_id = "x".repeat(129);
        let payload = serde_json::to_vec(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": long_id,
            "method": "ctxlane_list_profiles",
            "params": {},
        }))
        .unwrap_or_else(|_| panic!("must encode"));
        assert_eq!(
            parse_request(&payload),
            Err(McpProtocolError::InvalidRequest)
        );
    }

    #[test]
    fn parse_request_accepts_string_id_exactly_128_bytes() {
        let id_128 = "x".repeat(128);
        let payload = serde_json::to_vec(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": id_128,
            "method": "ctxlane_list_profiles",
            "params": {},
        }))
        .unwrap_or_else(|_| panic!("must encode"));
        let parsed = parse_request(&payload).unwrap_or_else(|_| panic!("must parse"));
        assert!(matches!(parsed.id, McpRequestId::String(_)));
    }

    #[test]
    fn protocol_error_response_can_carry_null_id() {
        let response = McpErrorResponse::protocol(None, McpProtocolError::ParseError);
        let encoded = serde_json::to_value(&response).unwrap_or_else(|_| panic!("must encode"));
        assert_eq!(
            encoded,
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": null,
                "error": {"code": -32700, "message": "parse error"},
            })
        );
    }

    #[test]
    fn handle_one_record_rejects_input_exceeding_64kib() {
        let oversized = vec![b'X'; 65 * 1024];

        let output = handle_one_record(&oversized);
        let response: McpErrorResponse = serde_json::from_slice(&output)
            .unwrap_or_else(|_| panic!("must decode error response"));

        assert_eq!(response.error.code, -32700);
        assert_eq!(response.error.message, "parse error");
    }

    #[test]
    fn handle_one_record_never_echoes_caller_supplied_results() {
        let payload = request_json(
            serde_json::json!("req-42"),
            "ctxlane_list_profiles",
            serde_json::json!({}),
        );

        let output = handle_one_record(&payload);
        let response: McpErrorResponse = serde_json::from_slice(&output)
            .unwrap_or_else(|_| panic!("must decode error response"));

        assert_eq!(
            response.id,
            Some(McpRequestId::String("req-42".to_string()))
        );
        assert_eq!(response.error.code, -32700);
        assert_eq!(response.error.message, "parse error");
        assert!(response.error.data.is_none());

        let rendered = String::from_utf8_lossy(&output).to_lowercase();
        for forbidden in FORBIDDEN_SUBSTRINGS {
            assert!(
                !rendered.contains(forbidden),
                "response must not contain {forbidden:?}"
            );
        }
    }

    #[test]
    fn mcp_lease_projection_never_serializes_execution_handle() {
        let response: IdentityLeaseResponse = serde_json::from_str(include_str!(
            "../../schemas/examples/identity-lease-active.v1.json"
        ))
        .unwrap_or_else(|error| panic!("lease fixture: {error}"));
        let wire = serde_json::to_value(McpSuccessResponse::lease(
            McpRequestId::String("request-1".to_owned()),
            &response,
        ))
        .unwrap_or_else(|error| panic!("MCP lease response: {error}"));
        assert!(wire["result"].get("execution_handle").is_none());
        assert!(wire["result"].get("fencing_generation").is_none());
        assert_eq!(wire["result"]["lease_id"], response.lease_id.as_str());
    }

    #[test]
    fn handle_one_record_preserves_numeric_request_id_in_error() {
        let payload = request_json(
            serde_json::json!(99),
            "ctxlane_list_profiles",
            serde_json::json!({}),
        );

        let output = handle_one_record(&payload);
        let response: McpErrorResponse = serde_json::from_slice(&output)
            .unwrap_or_else(|_| panic!("must decode error response"));

        assert_eq!(response.id, Some(McpRequestId::Number(99)));
        assert_eq!(response.error.code, -32700);
        assert!(response.error.data.is_none());
    }

    #[test]
    fn handle_one_record_uses_null_id_for_oversized_input() {
        let oversized = vec![b'X'; 65 * 1024];
        let output = handle_one_record(&oversized);
        let response: McpErrorResponse = serde_json::from_slice(&output)
            .unwrap_or_else(|_| panic!("must decode error response"));

        assert_eq!(response.id, None);
        assert_eq!(response.error.code, -32700);
    }

    #[test]
    fn handle_one_record_uses_null_id_for_malformed_json() {
        let malformed = b"{ broken json";
        let output = handle_one_record(malformed);
        let response: McpErrorResponse = serde_json::from_slice(&output)
            .unwrap_or_else(|_| panic!("must decode error response"));

        assert_eq!(response.id, None);
        assert_eq!(response.error.code, -32700);
    }

    #[test]
    fn handle_one_record_uses_null_id_for_duplicate_keys() {
        let payload = br#"{"jsonrpc":"2.0","id":"req-1","method":"ctxlane_list_profiles","params":{},"id":"req-2"}"#;
        let output = handle_one_record(payload);
        let response: McpErrorResponse = serde_json::from_slice(&output)
            .unwrap_or_else(|_| panic!("must decode error response"));

        assert_eq!(response.id, None);
        assert_eq!(response.error.code, -32600);
    }

    #[test]
    fn structural_validation_rejects_nesting_depth_exceeding_maximum() {
        // Build a deeply nested document exceeding the 64-depth limit.
        // This tests the structural validator directly, not the typed MCP parser.
        let mut deep_object = String::from("1");
        for _ in 0..=64 {
            deep_object = format!(r#"{{"a":{deep_object}}}"#);
        }
        assert!(crate::automation::json::validate_unique_document(deep_object.as_bytes()).is_err());
    }

    #[test]
    fn structural_validation_accepts_nesting_depth_at_maximum() {
        // Build a deeply nested document exactly at the 64-depth limit.
        // This tests the structural validator directly, not the typed MCP parser.
        let mut deep_object = String::from("1");
        for _ in 0..64 {
            deep_object = format!(r#"{{"a":{deep_object}}}"#);
        }
        assert!(crate::automation::json::validate_unique_document(deep_object.as_bytes()).is_ok());
    }

    #[test]
    fn parse_request_retains_exact_input_octets() {
        let payload = request_json(
            serde_json::json!("req-42"),
            "ctxlane_list_profiles",
            serde_json::json!({}),
        );
        let request = parse_request(&payload).unwrap_or_else(|_| panic!("must parse"));
        assert_eq!(request.authenticated_payload(), &payload[..]);
    }

    #[test]
    fn authenticated_payload_returns_exact_bounded_input() {
        // Verify that even with unicode and specific formatting, the exact
        // input octets are preserved byte-for-byte.
        let Ok(payload) = serde_json::to_vec(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": "req-é",
            "method": "ctxlane_list_profiles",
            "params": {},
        })) else {
            panic!("fixture must encode");
        };
        let Ok(request) = parse_request(&payload) else {
            panic!("must parse");
        };
        assert_eq!(request.authenticated_payload(), &payload[..]);
    }
}
