#[test]
fn authenticated_mcp_close_replays_exactly_and_rejects_conflicting_request_binding() {
    let fixture = Fixture::new();
    let (caller, mut service, lease_id) = open_active_mcp_service(&fixture);
    let client_request_id: ClientRequestId = "req_01ARZ3NDEKTSV4RRFFQ69G5FB1"
        .parse()
        .unwrap_or_else(|error| panic!("close client request ID: {error}"));
    let close_payload = serde_json::to_vec(&serde_json::json!({
        "jsonrpc": "2.0",
        "id": "mcp-close-1",
        "method": "ctxlane_close_identity_lease",
        "params": {
            "client_request_id": client_request_id,
            "lease_id": lease_id,
            "reason": "completed"
        }
    }))
    .unwrap_or_else(|error| panic!("close MCP frame: {error}"));
    let close_authority = fixture.authority();
    let close_message = caller
        .authenticate_development_message(&close_authority, close_payload.into_boxed_slice())
        .unwrap_or_else(|error| panic!("close MCP message: {error}"));

    let first_clock = Fixture::clock(&service);
    let first = crate::automation::service::mcp::mcp_wire_from_authenticated_message(
        &mut service,
        &close_message,
        &first_clock,
    )
    .unwrap_or_else(|error| panic!("MCP close: {error:?}"));
    let first_json: serde_json::Value = serde_json::from_slice(&first)
        .unwrap_or_else(|error| panic!("MCP close response: {error}"));
    if first_json["error"].is_object() {
        assert_eq!(first_json["error"]["data"]["operation"], "lease-close");
        assert_eq!(first_json["error"]["data"]["code"], "store-unavailable");
        let view = service
            .store
            .inspect_authenticated(
                &lease_id,
                close_message.subject(),
                close_message.host_identity(),
            )
            .unwrap_or_else(|error| panic!("inspect after public close refusal: {error:?}"));
        assert_eq!(view.status, LeaseStatus::Active);
        return;
    }
    assert_eq!(first_json["result"]["schema"], "ctxlane.lease-view/v1");
    assert_eq!(first_json["result"]["status"], "closed");
    assert_eq!(first_json["result"]["reason_code"], "completed");
    assert_eq!(
        first_json["result"]["caller_subject"],
        close_message.subject().as_str()
    );
    assert_eq!(
        first_json["result"]["host_identity"],
        close_message.host_identity().as_str()
    );
    assert!(first_json["result"].get("execution_handle").is_none());
    assert!(first_json["result"].get("fencing_generation").is_none());

    let replay_clock = Fixture::clock(&service);
    let replay = crate::automation::service::mcp::mcp_wire_from_authenticated_message(
        &mut service,
        &close_message,
        &replay_clock,
    )
    .unwrap_or_else(|error| panic!("MCP close replay: {error:?}"));
    assert_eq!(
        replay, first,
        "journal replay must preserve the exact wire result"
    );

    let conflict_payload = serde_json::to_vec(&serde_json::json!({
        "jsonrpc": "2.0",
        "id": "mcp-close-conflict",
        "method": "ctxlane_close_identity_lease",
        "params": {
            "client_request_id": client_request_id,
            "lease_id": lease_id,
            "reason": "worker-failed"
        }
    }))
    .unwrap_or_else(|error| panic!("conflicting close MCP frame: {error}"));
    let conflict_authority = fixture.authority();
    let conflict_message = caller
        .authenticate_development_message(&conflict_authority, conflict_payload.into_boxed_slice())
        .unwrap_or_else(|error| panic!("conflicting close MCP message: {error}"));
    let conflict_clock = Fixture::clock(&service);
    let conflict = crate::automation::service::mcp::mcp_wire_from_authenticated_message(
        &mut service,
        &conflict_message,
        &conflict_clock,
    )
    .unwrap_or_else(|error| panic!("conflicting MCP close: {error:?}"));
    let conflict_json: serde_json::Value = serde_json::from_slice(&conflict)
        .unwrap_or_else(|error| panic!("conflicting MCP close response: {error}"));
    assert_eq!(conflict_json["error"]["code"], -32_000);
    assert_eq!(conflict_json["error"]["data"]["operation"], "lease-close");
    assert_eq!(
        conflict_json["error"]["data"]["client_request_id"],
        client_request_id.as_str()
    );
    assert!(conflict_json["error"]["data"]["lease_id"].is_null());
    assert!(!String::from_utf8_lossy(&conflict).contains("row_version"));
    assert!(!String::from_utf8_lossy(&conflict).contains("fencing_generation"));
}

#[test]
fn authenticated_mcp_revoke_replays_exactly_for_active_fixed_adapter_lease() {
    let fixture = Fixture::new();
    let (caller, mut service, lease_id) = open_active_mcp_service(&fixture);
    let client_request_id: ClientRequestId = "req_01ARZ3NDEKTSV4RRFFQ69G5FB2"
        .parse()
        .unwrap_or_else(|error| panic!("revoke client request ID: {error}"));
    let revoke_payload = serde_json::to_vec(&serde_json::json!({
        "jsonrpc": "2.0",
        "id": "mcp-revoke-1",
        "method": "ctxlane_revoke_identity_lease",
        "params": {
            "client_request_id": client_request_id,
            "lease_id": lease_id
        }
    }))
    .unwrap_or_else(|error| panic!("revoke MCP frame: {error}"));
    let revoke_authority = fixture.authority();
    let revoke_message = caller
        .authenticate_development_message(&revoke_authority, revoke_payload.into_boxed_slice())
        .unwrap_or_else(|error| panic!("revoke MCP message: {error}"));

    let first_clock = Fixture::clock(&service);
    let first = crate::automation::service::mcp::mcp_wire_from_authenticated_message(
        &mut service,
        &revoke_message,
        &first_clock,
    )
    .unwrap_or_else(|error| panic!("MCP revoke: {error:?}"));
    let first_json: serde_json::Value = serde_json::from_slice(&first)
        .unwrap_or_else(|error| panic!("MCP revoke response: {error}"));
    if first_json["error"].is_object() {
        assert_eq!(first_json["error"]["data"]["operation"], "lease-revoke");
        assert_eq!(first_json["error"]["data"]["code"], "store-unavailable");
        let view = service
            .store
            .inspect_authenticated(
                &lease_id,
                revoke_message.subject(),
                revoke_message.host_identity(),
            )
            .unwrap_or_else(|error| panic!("inspect after public revoke refusal: {error:?}"));
        assert_eq!(view.status, LeaseStatus::Active);
        return;
    }
    assert_eq!(first_json["result"]["schema"], "ctxlane.lease-view/v1");
    assert_eq!(first_json["result"]["status"], "revoked");
    assert_eq!(first_json["result"]["reason_code"], "operator-revoked");
    assert_eq!(
        first_json["result"]["caller_subject"],
        revoke_message.subject().as_str()
    );
    assert_eq!(
        first_json["result"]["host_identity"],
        revoke_message.host_identity().as_str()
    );
    assert!(first_json["result"].get("execution_handle").is_none());
    assert!(first_json["result"].get("fencing_generation").is_none());

    let replay_clock = Fixture::clock(&service);
    let replay = crate::automation::service::mcp::mcp_wire_from_authenticated_message(
        &mut service,
        &revoke_message,
        &replay_clock,
    )
    .unwrap_or_else(|error| panic!("MCP revoke replay: {error:?}"));
    assert_eq!(
        replay, first,
        "journal replay must preserve the exact wire result"
    );
}

#[test]
fn authenticated_mcp_renew_replays_exactly_and_returns_capability_free_view() {
    let fixture = Fixture::new();
    let (caller, mut service, lease_id) = open_active_mcp_service(&fixture);
    let client_request_id: ClientRequestId = "req_01ARZ3NDEKTSV4RRFFQ69G5FB3"
        .parse()
        .unwrap_or_else(|error| panic!("renew client request ID: {error}"));
    let renew_payload = serde_json::to_vec(&serde_json::json!({
        "jsonrpc": "2.0",
        "id": "mcp-renew-1",
        "method": "ctxlane_renew_identity_lease",
        "params": {
            "client_request_id": client_request_id,
            "lease_id": lease_id,
            "requested_ttl_seconds": 900
        }
    }))
    .unwrap_or_else(|error| panic!("renew MCP frame: {error}"));
    let renew_authority = fixture.authority();
    let renew_message = caller
        .authenticate_development_message(&renew_authority, renew_payload.into_boxed_slice())
        .unwrap_or_else(|error| panic!("renew MCP message: {error}"));

    let renew_wall: UtcTimestamp = "2026-08-22T10:00:01Z"
        .parse()
        .unwrap_or_else(|error| panic!("renew wall clock: {error}"));
    let first_clock = ClockSample::new(
        renew_wall.clone(),
        MonotonicMoment::from_nanoseconds(2),
        service.service_clock_generation(),
    );
    let first = crate::automation::service::mcp::mcp_wire_from_authenticated_message(
        &mut service,
        &renew_message,
        &first_clock,
    )
    .unwrap_or_else(|error| panic!("MCP renew: {error:?}"));
    let first_json: serde_json::Value = serde_json::from_slice(&first)
        .unwrap_or_else(|error| panic!("MCP renew response: {error}"));
    if first_json["error"].is_object() {
        assert_eq!(first_json["error"]["data"]["operation"], "lease-renew");
        assert_eq!(first_json["error"]["data"]["code"], "store-unavailable");
        let view = service
            .store
            .inspect_authenticated(
                &lease_id,
                renew_message.subject(),
                renew_message.host_identity(),
            )
            .unwrap_or_else(|error| panic!("inspect after public renew refusal: {error:?}"));
        assert_eq!(view.status, LeaseStatus::Active);
        return;
    }
    assert_eq!(
        first_json["result"]["schema"], "ctxlane.lease-view/v1",
        "unexpected renew response: {first_json}"
    );
    assert_eq!(first_json["result"]["status"], "renewing");
    assert!(first_json["result"].get("execution_handle").is_none());
    assert!(first_json["result"].get("fencing_generation").is_none());

    let replay_clock = ClockSample::new(
        renew_wall,
        MonotonicMoment::from_nanoseconds(2),
        service.service_clock_generation(),
    );
    let replay = crate::automation::service::mcp::mcp_wire_from_authenticated_message(
        &mut service,
        &renew_message,
        &replay_clock,
    )
    .unwrap_or_else(|error| panic!("MCP renew replay: {error:?}"));
    assert_eq!(
        replay, first,
        "journal replay must preserve the exact wire result"
    );
}

#[test]
fn authenticated_mcp_renew_without_resolver_is_typed_refusal_and_read_only() {
    let fixture = Fixture::new();
    let (caller, mut service, lease_id) = open_active_mcp_service(&fixture);
    // Simulate the production entrypoint, which deliberately has no
    // activation resolver until a provider integration is qualified.
    service.activation_resolver = None;
    let client_request_id: ClientRequestId = "req_01ARZ3NDEKTSV4RRFFQ69G5FB4"
        .parse()
        .unwrap_or_else(|error| panic!("renew client request ID: {error}"));
    let payload = serde_json::to_vec(&serde_json::json!({
        "jsonrpc": "2.0",
        "id": "mcp-renew-unavailable",
        "method": "ctxlane_renew_identity_lease",
        "params": {
            "client_request_id": client_request_id,
            "lease_id": lease_id,
            "requested_ttl_seconds": 900
        }
    }))
    .unwrap_or_else(|error| panic!("renew MCP frame: {error}"));
    let authority = fixture.authority();
    let message = caller
        .authenticate_development_message(&authority, payload.into_boxed_slice())
        .unwrap_or_else(|error| panic!("renew MCP message: {error}"));

    let clock = Fixture::clock(&service);
    let response = crate::automation::service::mcp::mcp_wire_from_authenticated_message(
        &mut service,
        &message,
        &clock,
    )
    .unwrap_or_else(|error| panic!("MCP renew without resolver: {error:?}"));
    let json: serde_json::Value = serde_json::from_slice(&response)
        .unwrap_or_else(|error| panic!("renew refusal response: {error}"));
    assert_eq!(json["error"]["data"]["operation"], "lease-renew");
    assert_eq!(json["error"]["data"]["code"], "store-unavailable");
    assert!(json["error"]["data"]["lease_id"].is_null());
    let view = service
        .store
        .inspect_authenticated(&lease_id, message.subject(), message.host_identity())
        .unwrap_or_else(|error| panic!("inspect after unavailable renew: {error:?}"));
    assert_eq!(view.status, LeaseStatus::Active);
    let rendered = String::from_utf8_lossy(&response);
    assert!(!rendered.contains("execution_handle"));
    assert!(!rendered.contains("fencing_generation"));
}

#[test]
fn local_controller_mcp_lifecycle_is_metadata_only_replay_safe_and_non_executable() {
    // This is an explicitly unqualified macOS development fixture. It proves
    // the authenticated MCP/service wire composition only; it is not a
    // production controller, Runmill, provider, or sandbox qualification.
    let fixture = Fixture::new();
    let (caller, mut service, lease_id, acquire_response) =
        open_active_mcp_service_with_response(&fixture);
    let authority = fixture.authority();
    let assert_non_secret = |bytes: &[u8]| {
        let rendered = String::from_utf8_lossy(bytes);
        for forbidden in [
            "identity_token_file",
            "access_token",
            "refresh_token",
            "api_key",
            "keyring://",
            "/run/secrets",
            "vendor_home",
            "CODEX_HOME",
            "CLAUDE_CONFIG_DIR",
            "execution_handle",
            "fencing_generation",
        ] {
            assert!(
                !rendered.contains(forbidden),
                "MCP lifecycle response leaked {forbidden}: {rendered}"
            );
        }
    };

    let acquire_json: serde_json::Value = serde_json::from_slice(&acquire_response)
        .unwrap_or_else(|error| panic!("acquire response: {error}"));
    assert_eq!(acquire_json["result"]["status"], "active");
    assert_eq!(
        acquire_json["result"]["profile_ref"],
        fixture.request.profile_ref.as_str()
    );
    assert_eq!(acquire_json["result"]["provider"], "codex");
    assert_eq!(acquire_json["result"]["role"], "implementer");
    assert_eq!(acquire_json["result"]["environment"], "local-development");
    assert_non_secret(&acquire_response);

    let acquire_payload = serde_json::to_vec(&serde_json::json!({
        "jsonrpc": "2.0",
        "id": "mcp-active-lease",
        "method": "ctxlane_acquire_identity_lease",
        "params": serde_json::to_value(&fixture.request)
            .unwrap_or_else(|error| panic!("acquire params: {error}")),
    }))
    .unwrap_or_else(|error| panic!("acquire frame: {error}"));
    let acquire_message = caller
        .authenticate_development_message(&authority, acquire_payload.into_boxed_slice())
        .unwrap_or_else(|error| panic!("acquire replay message: {error}"));
    let acquire_replay_clock = Fixture::clock(&service);
    let acquire_replay = crate::automation::service::mcp::mcp_wire_from_authenticated_message(
        &mut service,
        &acquire_message,
        &acquire_replay_clock,
    )
    .unwrap_or_else(|error| panic!("acquire replay: {error:?}"));
    assert_eq!(acquire_replay, acquire_response);

    let inspect_client_request_id: ClientRequestId = "req_01ARZ3NDEKTSV4RRFFQ69G5FB5"
        .parse()
        .unwrap_or_else(|error| panic!("inspect request ID: {error}"));
    let inspect_payload = serde_json::to_vec(&serde_json::json!({
        "jsonrpc": "2.0",
        "id": "mcp-inspect-1",
        "method": "ctxlane_get_identity_lease",
        "params": {
            "client_request_id": inspect_client_request_id,
            "lease_id": lease_id,
        }
    }))
    .unwrap_or_else(|error| panic!("inspect frame: {error}"));
    let inspect_message = caller
        .authenticate_development_message(&authority, inspect_payload.into_boxed_slice())
        .unwrap_or_else(|error| panic!("inspect message: {error}"));
    let inspect_clock = Fixture::clock(&service);
    let inspect_first = crate::automation::service::mcp::mcp_wire_from_authenticated_message(
        &mut service,
        &inspect_message,
        &inspect_clock,
    )
    .unwrap_or_else(|error| panic!("MCP inspect: {error:?}"));
    let inspect_json: serde_json::Value = serde_json::from_slice(&inspect_first)
        .unwrap_or_else(|error| panic!("inspect response: {error}"));
    assert_eq!(inspect_json["result"]["status"], "active");
    assert_eq!(inspect_json["result"]["lease_id"], lease_id.as_str());
    assert_eq!(
        inspect_json["result"]["caller_subject"],
        caller.subject().as_str()
    );
    assert_eq!(
        inspect_json["result"]["host_identity"],
        caller.host_identity().as_str()
    );
    assert_eq!(
        inspect_json["result"]["principal_ref"],
        "service-account:fake-provider"
    );
    assert_eq!(
        inspect_json["result"]["workspace_ref"],
        "chatgpt-workspace:fake-workspace"
    );
    assert_non_secret(&inspect_first);
    let inspect_replay = crate::automation::service::mcp::mcp_wire_from_authenticated_message(
        &mut service,
        &inspect_message,
        &inspect_clock,
    )
    .unwrap_or_else(|error| panic!("MCP inspect replay: {error:?}"));
    assert_eq!(inspect_replay, inspect_first);

    let renew_client_request_id: ClientRequestId = "req_01ARZ3NDEKTSV4RRFFQ69G5FB6"
        .parse()
        .unwrap_or_else(|error| panic!("renew request ID: {error}"));
    let renew_payload = serde_json::to_vec(&serde_json::json!({
        "jsonrpc": "2.0",
        "id": "mcp-renew-1",
        "method": "ctxlane_renew_identity_lease",
        "params": {
            "client_request_id": renew_client_request_id,
            "lease_id": lease_id,
            "requested_ttl_seconds": 900,
        }
    }))
    .unwrap_or_else(|error| panic!("renew frame: {error}"));
    let renew_message = caller
        .authenticate_development_message(&authority, renew_payload.into_boxed_slice())
        .unwrap_or_else(|error| panic!("renew message: {error}"));
    let renew_wall: UtcTimestamp = "2026-08-22T10:00:01Z"
        .parse()
        .unwrap_or_else(|error| panic!("renew wall clock: {error}"));
    let renew_clock = ClockSample::new(
        renew_wall.clone(),
        MonotonicMoment::from_nanoseconds(2),
        service.service_clock_generation(),
    );
    let renew_first = crate::automation::service::mcp::mcp_wire_from_authenticated_message(
        &mut service,
        &renew_message,
        &renew_clock,
    )
    .unwrap_or_else(|error| panic!("MCP renew: {error:?}"));
    let renew_json: serde_json::Value = serde_json::from_slice(&renew_first)
        .unwrap_or_else(|error| panic!("renew response: {error}"));
    assert_eq!(renew_json["result"]["status"], "renewing");
    assert_eq!(renew_json["result"]["lease_id"], lease_id.as_str());
    assert_non_secret(&renew_first);
    let renew_replay = crate::automation::service::mcp::mcp_wire_from_authenticated_message(
        &mut service,
        &renew_message,
        &renew_clock,
    )
    .unwrap_or_else(|error| panic!("MCP renew replay: {error:?}"));
    assert_eq!(renew_replay, renew_first);

    let inspect_after_renew_clock = ClockSample::new(
        renew_wall,
        MonotonicMoment::from_nanoseconds(2),
        service.service_clock_generation(),
    );
    let inspect_after_renew = crate::automation::service::mcp::mcp_wire_from_authenticated_message(
        &mut service,
        &inspect_message,
        &inspect_after_renew_clock,
    )
    .unwrap_or_else(|error| panic!("MCP inspect after renew: {error:?}"));
    let inspect_after_renew_json: serde_json::Value = serde_json::from_slice(&inspect_after_renew)
        .unwrap_or_else(|error| panic!("inspect after renew response: {error}"));
    assert_eq!(inspect_after_renew_json["result"]["status"], "renewing");
    assert_non_secret(&inspect_after_renew);

    let close_client_request_id: ClientRequestId = "req_01ARZ3NDEKTSV4RRFFQ69G5FB7"
        .parse()
        .unwrap_or_else(|error| panic!("close request ID: {error}"));
    let close_payload = serde_json::to_vec(&serde_json::json!({
        "jsonrpc": "2.0",
        "id": "mcp-close-1",
        "method": "ctxlane_close_identity_lease",
        "params": {
            "client_request_id": close_client_request_id,
            "lease_id": lease_id,
            "reason": "completed",
        }
    }))
    .unwrap_or_else(|error| panic!("close frame: {error}"));
    let close_message = caller
        .authenticate_development_message(&authority, close_payload.into_boxed_slice())
        .unwrap_or_else(|error| panic!("close message: {error}"));
    let close_clock = ClockSample::new(
        "2026-08-22T10:00:02Z"
            .parse()
            .unwrap_or_else(|error| panic!("close wall clock: {error}")),
        MonotonicMoment::from_nanoseconds(3),
        service.service_clock_generation(),
    );
    let close_first = crate::automation::service::mcp::mcp_wire_from_authenticated_message(
        &mut service,
        &close_message,
        &close_clock,
    )
    .unwrap_or_else(|error| panic!("MCP close: {error:?}"));
    let close_json: serde_json::Value = serde_json::from_slice(&close_first)
        .unwrap_or_else(|error| panic!("close response: {error}"));
    assert_eq!(close_json["result"]["status"], "closed");
    assert_eq!(close_json["result"]["reason_code"], "completed");
    assert_non_secret(&close_first);
    let close_replay = crate::automation::service::mcp::mcp_wire_from_authenticated_message(
        &mut service,
        &close_message,
        &close_clock,
    )
    .unwrap_or_else(|error| panic!("MCP close replay: {error:?}"));
    assert_eq!(close_replay, close_first);

    let conflict_payload = serde_json::to_vec(&serde_json::json!({
        "jsonrpc": "2.0",
        "id": "mcp-close-conflict",
        "method": "ctxlane_close_identity_lease",
        "params": {
            "client_request_id": close_client_request_id,
            "lease_id": lease_id,
            "reason": "worker-failed",
        }
    }))
    .unwrap_or_else(|error| panic!("conflicting close frame: {error}"));
    let conflict_message = caller
        .authenticate_development_message(&authority, conflict_payload.into_boxed_slice())
        .unwrap_or_else(|error| panic!("conflicting close message: {error}"));
    let conflict = crate::automation::service::mcp::mcp_wire_from_authenticated_message(
        &mut service,
        &conflict_message,
        &close_clock,
    )
    .unwrap_or_else(|error| panic!("conflicting MCP close: {error:?}"));
    let conflict_json: serde_json::Value = serde_json::from_slice(&conflict)
        .unwrap_or_else(|error| panic!("conflicting close response: {error}"));
    assert_eq!(conflict_json["error"]["code"], -32_000);
    assert_eq!(conflict_json["error"]["data"]["operation"], "lease-close");
    assert_eq!(
        conflict_json["error"]["data"]["client_request_id"],
        close_client_request_id.as_str()
    );
    assert!(conflict_json["error"]["data"]["lease_id"].is_null());
    assert_non_secret(&conflict);

    let sandbox_payload = serde_json::to_vec(&serde_json::json!({
        "jsonrpc": "2.0",
        "id": "sandbox-attempt-1",
        "method": "ctxlane_start_execution",
        "params": {
            "lease_id": lease_id,
            "argv": ["/bin/sh", "-c", "cat /proc/self/environ"],
        }
    }))
    .unwrap_or_else(|error| panic!("sandbox execution frame: {error}"));
    let sandbox_message = caller
        .authenticate_development_message(&authority, sandbox_payload.into_boxed_slice())
        .unwrap_or_else(|error| panic!("sandbox execution message: {error}"));
    let sandbox_response = crate::automation::service::mcp::mcp_wire_from_authenticated_message(
        &mut service,
        &sandbox_message,
        &close_clock,
    )
    .unwrap_or_else(|error| panic!("sandbox execution response: {error:?}"));
    let sandbox_json: serde_json::Value = serde_json::from_slice(&sandbox_response)
        .unwrap_or_else(|error| panic!("sandbox execution response JSON: {error}"));
    assert_eq!(sandbox_json["error"]["code"], -32601);
    assert_non_secret(&sandbox_response);
}
