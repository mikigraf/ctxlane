use super::*;

const TEST_LEASE: &str = "lease_01ARZ3NDEKTSV4RRFFQ69G5FAV";
const OTHER_LEASE: &str = "lease_01ARZ3NDEKTSV4RRFFQ69G5FAW";
const TEST_REQUEST_ID: &str = "exec-lease_01ARZ3NDEKTSV4RRFFQ69G5FAV";
const OTHER_REQUEST_ID: &str = "exec-lease_01ARZ3NDEKTSV4RRFFQ69G5FAW";

fn lease_id(value: &str) -> LeaseId {
    value.parse().unwrap_or_else(|_| panic!("lease"))
}

fn correlation_id(value: &str) -> ClientRequestId {
    ClientRequestId::parse(value.to_owned()).unwrap_or_else(|_| panic!("correlation id"))
}

#[test]
fn fatal_execution_store_errors_preserve_the_original_classification() {
    for error in [
        crate::automation::store::StoreError::DatabaseUnavailable,
        crate::automation::store::StoreError::UnsafeStorage,
        crate::automation::store::StoreError::IntegrityCheckFailed,
        crate::automation::store::StoreError::SpawnUnavailable,
        crate::automation::store::StoreError::ObservationUnavailable,
    ] {
        assert_eq!(execution_store_error(error), ServiceError::Store(error));
    }
    assert_eq!(
        execution_store_error(crate::automation::store::StoreError::ConcurrentMutation),
        ServiceError::InvalidRequest
    );
}

#[test]
fn expired_started_cleanup_retains_only_unresolved_live_custody() {
    use crate::automation::store::{FixedHarnessFinalization, StoreError};

    assert_eq!(
        expired_started_cleanup_decision(FixedHarnessFinalization::Finished),
        ExpiredStartedCleanupDecision::Finished
    );
    assert_eq!(
        expired_started_cleanup_decision(FixedHarnessFinalization::RecoverySealed(
            StoreError::RecoveryRequired,
        )),
        ExpiredStartedCleanupDecision::RecoverySealed(StoreError::RecoveryRequired)
    );
    assert_eq!(
        expired_started_cleanup_decision(FixedHarnessFinalization::RetryUnresolved(
            StoreError::TerminationUnavailable,
        )),
        ExpiredStartedCleanupDecision::RetainUnresolved(StoreError::TerminationUnavailable)
    );
}

fn encoded_result(request_id: &str, already_journaled: bool) -> Vec<u8> {
    serde_json::to_vec(&execution_result_wire(request_id, already_journaled))
        .unwrap_or_else(|_| panic!("result"))
}

fn encoded_refusal(
    operation: AutomationOperation,
    client_request_id: Option<ClientRequestId>,
) -> Vec<u8> {
    let error = AutomationError {
        schema: AutomationErrorSchema,
        operation,
        code: AutomationErrorCode::LeaseExpired,
        client_request_id,
        lease_id: Some(lease_id(TEST_LEASE)),
    };
    serde_json::to_vec(&error).unwrap_or_else(|_| panic!("refusal"))
}

#[test]
fn execution_result_is_redacted_and_has_no_launch_surface() {
    let output = serde_json::to_string(&execution_result_wire(TEST_REQUEST_ID, false))
        .unwrap_or_else(|_| panic!("result"));
    assert!(output.contains(EXECUTION_RESULT_HARNESS));
    assert!(!output.contains("/bin/sleep"));
    assert!(!output.contains("argv"));
    assert!(!output.contains("credential"));
    assert!(!output.contains("secret"));
    // The correlation id the caller itself supplied is the only
    // lease-derived token echoed back, and it appears nowhere else.
    assert_eq!(output.matches("lease_").count(), 1);
    assert!(output.contains(&format!("\"request_id\":\"{TEST_REQUEST_ID}\"")));
}

#[test]
fn execution_result_echoes_the_caller_request_id_for_every_status() {
    let payload =
        encode_request(&lease_id(TEST_LEASE), 1, &[]).unwrap_or_else(|_| panic!("request"));
    let expected = request_id_from_payload(&payload).unwrap_or_else(|_| panic!("correlation id"));
    assert_eq!(expected, TEST_REQUEST_ID);
    for already_journaled in [false, true] {
        let result = execution_result_wire(&expected, already_journaled);
        assert_eq!(result.request_id, TEST_REQUEST_ID);
        assert_eq!(result.validate(&expected), Ok(()));
    }
    assert_eq!(
        execution_result_wire(&expected, true).status,
        EXECUTION_STATUS_ALREADY_JOURNALED
    );
}

#[test]
fn execution_response_accepts_the_matching_request_id() {
    for already_journaled in [false, true] {
        let response = encoded_result(TEST_REQUEST_ID, already_journaled);
        assert_eq!(
            ensure_correlated_response(TEST_REQUEST_ID, &response),
            Ok(())
        );
    }
}

#[test]
fn execution_response_refuses_a_mismatched_request_id() {
    let response = encoded_result(OTHER_REQUEST_ID, false);
    assert_eq!(
        ensure_correlated_response(TEST_REQUEST_ID, &response),
        Err(ServiceError::StoreFailed)
    );
}

#[test]
fn execution_response_refuses_a_prefix_or_case_variant_of_the_request_id() {
    let upper_case = TEST_REQUEST_ID.to_ascii_uppercase();
    for candidate in [
        "exec-lease_01ARZ3NDEKTSV4RRFFQ69G5FA",
        "exec-lease_01ARZ3NDEKTSV4RRFFQ69G5FAV0",
        upper_case.as_str(),
    ] {
        let response = encoded_result(candidate, false);
        assert_eq!(
            ensure_correlated_response(TEST_REQUEST_ID, &response),
            Err(ServiceError::StoreFailed),
            "correlated on {candidate}"
        );
    }
}

#[test]
fn execution_response_refuses_a_missing_request_id() {
    let response = serde_json::json!({
        "schema": EXECUTION_RESULT_SCHEMA,
        "operation": EXECUTION_RESULT_OPERATION,
        "status": EXECUTION_STATUS_STARTED,
        "harness": EXECUTION_RESULT_HARNESS,
        "production_qualified": false,
    })
    .to_string();
    assert_eq!(
        ensure_correlated_response(TEST_REQUEST_ID, response.as_bytes()),
        Err(ServiceError::StoreFailed)
    );
}

#[test]
fn execution_response_refuses_a_duplicated_request_id() {
    let response = format!(
        "{{\"schema\":\"{EXECUTION_RESULT_SCHEMA}\",\
             \"operation\":\"{EXECUTION_RESULT_OPERATION}\",\
             \"status\":\"{EXECUTION_STATUS_STARTED}\",\
             \"request_id\":\"{OTHER_REQUEST_ID}\",\
             \"request_id\":\"{TEST_REQUEST_ID}\",\
             \"harness\":\"{EXECUTION_RESULT_HARNESS}\",\
             \"production_qualified\":false}}"
    );
    assert_eq!(
        ensure_correlated_response(TEST_REQUEST_ID, response.as_bytes()),
        Err(ServiceError::StoreFailed)
    );
}

#[test]
fn execution_response_refuses_unmodelled_fields() {
    let response = serde_json::json!({
        "schema": EXECUTION_RESULT_SCHEMA,
        "operation": EXECUTION_RESULT_OPERATION,
        "status": EXECUTION_STATUS_STARTED,
        "request_id": TEST_REQUEST_ID,
        "harness": EXECUTION_RESULT_HARNESS,
        "production_qualified": false,
        "argv": ["/bin/sleep", "1"],
    })
    .to_string();
    assert_eq!(
        ensure_correlated_response(TEST_REQUEST_ID, response.as_bytes()),
        Err(ServiceError::StoreFailed)
    );
}

#[test]
fn execution_response_refuses_an_unqualified_or_foreign_harness() {
    for (harness, production_qualified) in [
        ("some-real-provider", false),
        (EXECUTION_RESULT_HARNESS, true),
    ] {
        let response = serde_json::json!({
            "schema": EXECUTION_RESULT_SCHEMA,
            "operation": EXECUTION_RESULT_OPERATION,
            "status": EXECUTION_STATUS_STARTED,
            "request_id": TEST_REQUEST_ID,
            "harness": harness,
            "production_qualified": production_qualified,
        })
        .to_string();
        assert_eq!(
            ensure_correlated_response(TEST_REQUEST_ID, response.as_bytes()),
            Err(ServiceError::StoreFailed),
            "correlated on {harness}"
        );
    }
}

#[test]
fn execution_response_refuses_a_foreign_schema_or_status() {
    for (schema, status) in [
        ("ctxlane.execution-result/v2", EXECUTION_STATUS_STARTED),
        (EXECUTION_RESULT_SCHEMA, "launched"),
    ] {
        let response = serde_json::json!({
            "schema": schema,
            "operation": EXECUTION_RESULT_OPERATION,
            "status": status,
            "request_id": TEST_REQUEST_ID,
            "harness": EXECUTION_RESULT_HARNESS,
            "production_qualified": false,
        })
        .to_string();
        assert_eq!(
            ensure_correlated_response(TEST_REQUEST_ID, response.as_bytes()),
            Err(ServiceError::StoreFailed),
            "correlated on {schema} {status}"
        );
    }
}

#[test]
fn execution_response_accepts_a_refusal_bound_to_this_request() {
    let response = encoded_refusal(
        AutomationOperation::ExecutionStart,
        Some(correlation_id(TEST_REQUEST_ID)),
    );
    assert_eq!(
        ensure_correlated_response(TEST_REQUEST_ID, &response),
        Ok(())
    );
}

#[test]
fn execution_response_refuses_an_uncorrelated_refusal() {
    for (operation, client_request_id) in [
        (AutomationOperation::ExecutionStart, None),
        (
            AutomationOperation::ExecutionStart,
            Some(correlation_id(OTHER_REQUEST_ID)),
        ),
        (
            AutomationOperation::LeaseClose,
            Some(correlation_id(TEST_REQUEST_ID)),
        ),
    ] {
        let response = encoded_refusal(operation, client_request_id);
        assert_eq!(
            ensure_correlated_response(TEST_REQUEST_ID, &response),
            Err(ServiceError::StoreFailed),
            "correlated on {operation:?}"
        );
    }
}

#[test]
fn execution_response_refuses_an_unknown_frame() {
    for response in ["{}", "[]", "null", "{\"schema\":\"ctxlane.mcp/v1\"}", "{"] {
        assert_eq!(
            ensure_correlated_response(TEST_REQUEST_ID, response.as_bytes()),
            Err(ServiceError::StoreFailed),
            "correlated on {response}"
        );
    }
}

#[test]
fn execution_request_ids_are_always_representable_correlation_ids() {
    let payload =
        encode_request(&lease_id(OTHER_LEASE), 1, &[]).unwrap_or_else(|_| panic!("request"));
    let request: ExecutionAdmissionRequest =
        serde_json::from_slice(&payload).unwrap_or_else(|_| panic!("request"));
    assert_eq!(
        request.correlation_id(),
        Ok(correlation_id(OTHER_REQUEST_ID))
    );

    // Every byte an accepted request id may contain is also a valid client
    // request id byte, and a leading non-alphanumeric byte is refused
    // outright, so a refusal can always name the request it answers.
    for candidate in ["a", "A0", "0.a", "a_b", "a:b", "a-b", &"a".repeat(64)] {
        assert!(valid_request_id(candidate), "rejected {candidate}");
        assert!(ClientRequestId::parse(candidate.to_owned()).is_ok());
    }
    for candidate in ["", "-a", ".a", ":a", "a b", "a/b", "a+b", &"a".repeat(65)] {
        assert!(!valid_request_id(candidate), "accepted {candidate}");
    }
}

#[test]
fn execution_status_refuses_stale_terminal_and_non_active_leases() {
    assert_eq!(execution_lease_refusal(LeaseStatus::Active), None);
    assert_eq!(
        execution_lease_refusal(LeaseStatus::Expired),
        Some(AutomationErrorCode::LeaseExpired)
    );
    assert_eq!(
        execution_lease_refusal(LeaseStatus::Revoked),
        Some(AutomationErrorCode::LeaseRevoked)
    );
    assert_eq!(
        execution_lease_refusal(LeaseStatus::Refused),
        Some(AutomationErrorCode::LeaseNotActive)
    );
}

#[test]
fn execution_request_rejects_arbitrary_harness_controls() {
    let bytes = encode_request(&lease_id(TEST_LEASE), 1, &[OsString::from("--command")]);
    assert!(matches!(bytes, Err(ServiceError::InvalidRequest)));
}

#[test]
fn execution_request_accepts_only_fixed_session_selector() {
    let bytes = encode_request(
        &lease_id(TEST_LEASE),
        1,
        &[OsString::from("--session"), OsString::from("fixed")],
    )
    .unwrap_or_else(|_| panic!("fixed request"));
    let request: ExecutionAdmissionRequest =
        serde_json::from_slice(&bytes).unwrap_or_else(|_| panic!("request"));
    assert_eq!(request.operation, EXECUTION_OPERATION);
    assert!(request.validate().is_ok());
}

#[test]
fn published_execution_request_and_results_match_the_private_rust_wires() {
    let request: ExecutionAdmissionRequest = serde_json::from_str(include_str!(
        "../../../schemas/examples/execution-request.v1.json"
    ))
    .unwrap_or_else(|error| panic!("published execution request: {error}"));
    request
        .validate()
        .unwrap_or_else(|error| panic!("published execution request validation: {error:?}"));
    let expected_request_id = request.request_id.clone();

    for fixture in [
        include_str!("../../../schemas/examples/execution-result.v1.json"),
        include_str!("../../../schemas/examples/execution-result-already-journaled.v1.json"),
    ] {
        let result: ExecutionAdmissionResult = serde_json::from_str(fixture)
            .unwrap_or_else(|error| panic!("published execution result: {error}"));
        result
            .validate(&expected_request_id)
            .unwrap_or_else(|error| panic!("published execution result validation: {error:?}"));
    }
}
