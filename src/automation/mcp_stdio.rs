//! Bounded MCP STDIO connector for the authenticated local automation service.
//!
//! STDIO is only a transport adapter: on Linux it connects each validated
//! request to the operator-owned authenticated SEQPACKET service socket. The
//! service, not this adapter, authenticates the caller and performs dispatch.

#[cfg(target_os = "linux")]
use std::io::{self, BufRead, Write};

#[cfg(feature = "unqualified-automation")]
use crate::Error;
#[cfg(any(feature = "unqualified-automation", target_os = "linux"))]
use crate::Result;

#[cfg(target_os = "linux")]
use crate::config::AppPaths;

#[cfg(target_os = "linux")]
use std::{
    fs,
    os::fd::{AsRawFd, OwnedFd},
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::Path,
};

#[cfg(any(target_os = "linux", test))]
const RESPONSE_MAX_BYTES: usize = crate::automation::mcp::MAX_RECORD_BYTES;

/// Run the bounded STDIO adapter.
#[cfg(feature = "unqualified-automation")]
pub(crate) fn run_mcp_stdio(explicit_root: Option<&std::path::Path>) -> Result<i32> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = explicit_root;
        Err(Error::PolicyRefused(
            "MCP automation is unsupported on this platform".to_owned(),
        ))
    }

    #[cfg(target_os = "linux")]
    {
        let paths = AppPaths::discover(explicit_root)?;
        let socket_path = paths.automation_controller_socket();
        let stdin = io::stdin();
        let mut input = stdin.lock();
        let stdout = io::stdout();
        let mut output = stdout.lock();

        while let Some(frame) = read_frame(&mut input).map_err(Error::Terminal)? {
            let parsed_request = if frame.len() <= RESPONSE_MAX_BYTES {
                crate::automation::mcp::parse_request(&frame).ok()
            } else {
                None
            };
            let response = if let Some(request) = parsed_request {
                request_service(&socket_path, &frame, &request.id)
                    .unwrap_or_else(|_| crate::automation::mcp::handle_service_failure(&frame))
            } else {
                // Invalid input is answered locally; no socket is opened for it.
                crate::automation::mcp::handle_one_record(&frame)
            };
            if response.is_empty() || response.len() > RESPONSE_MAX_BYTES {
                return Err(Error::PolicyRefused(
                    "MCP service returned an invalid response".to_owned(),
                ));
            }
            output.write_all(&response).map_err(Error::Terminal)?;
            output.write_all(b"\n").map_err(Error::Terminal)?;
            output.flush().map_err(Error::Terminal)?;
        }
        Ok(0)
    }
}

/// Read one newline-delimited frame while retaining at most max+1 bytes.
/// The extra byte is a precise over-limit marker; the remainder of an
/// overlong line is still drained before returning so the next request cannot
/// be confused with its tail.
#[cfg(any(target_os = "linux", test))]
fn read_frame(reader: &mut impl std::io::BufRead) -> std::io::Result<Option<Vec<u8>>> {
    let cap = RESPONSE_MAX_BYTES.saturating_add(1);
    let mut frame = Vec::with_capacity(cap.min(4096));
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return if frame.is_empty() {
                Ok(None)
            } else {
                Ok(Some(frame))
            };
        }
        let newline = available.iter().position(|byte| *byte == b'\n');
        let consumed = newline.map_or(available.len(), |index| index + 1);
        let content_len = newline.unwrap_or(available.len());
        if frame.len() < cap {
            let remaining = cap - frame.len();
            frame.extend_from_slice(&available[..content_len.min(remaining)]);
        }
        reader.consume(consumed);
        if newline.is_some() {
            return Ok(Some(frame));
        }
    }
}

/// Identity of the pathname used for the local service socket.
///
/// A pathname is not an authority.  Callers take this snapshot before
/// connecting and compare it again after the connection is established.  The
/// device/inode pair protects against replacement of either the socket or its
/// containing directory while the pathname is being resolved.
#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ServiceSocketSnapshot {
    device: u64,
    inode: u64,
    parent_device: u64,
    parent_inode: u64,
}

/// Validate and snapshot the operator-owned service socket pathname.
///
/// This deliberately uses `symlink_metadata`: a symlink is never followed into
/// an untrusted socket.  The parent directory is also required to be an
/// operator-owned, non-group/world-writable directory so that an attacker
/// cannot race a replacement through the containing pathname.
#[cfg(target_os = "linux")]
pub(crate) fn snapshot_service_socket(path: &Path) -> Result<ServiceSocketSnapshot, ()> {
    let metadata = fs::symlink_metadata(path).map_err(|_| ())?;
    let parent = path.parent().ok_or(())?;
    let parent_metadata = fs::symlink_metadata(parent).map_err(|_| ())?;
    let uid = rustix::process::geteuid().as_raw();
    if !metadata.file_type().is_socket()
        || metadata.uid() != uid
        || (metadata.mode() & 0o7777) != 0o600
        || !parent_metadata.file_type().is_dir()
        || parent_metadata.uid() != uid
        || (parent_metadata.mode() & 0o002) != 0
        || (parent_metadata.mode() & 0o020) != 0
    {
        return Err(());
    }
    Ok(ServiceSocketSnapshot {
        device: metadata.dev(),
        inode: metadata.ino(),
        parent_device: parent_metadata.dev(),
        parent_inode: parent_metadata.ino(),
    })
}

#[cfg(target_os = "linux")]
fn request_service(
    path: &Path,
    payload: &[u8],
    expected_id: &crate::automation::mcp::McpRequestId,
) -> Result<Vec<u8>, ()> {
    let expected_socket = snapshot_service_socket(path)?;
    let uid = rustix::process::geteuid().as_raw();

    let socket: OwnedFd = rustix::net::socket_with(
        rustix::net::AddressFamily::UNIX,
        rustix::net::SocketType::SEQPACKET,
        rustix::net::SocketFlags::CLOEXEC,
        None,
    )
    .map_err(|_| ())?;
    let address = rustix::net::SocketAddrUnix::new(path).map_err(|_| ())?;
    rustix::net::connect(&socket, &address).map_err(|_| ())?;
    if snapshot_service_socket(path)? != expected_socket {
        return Err(());
    }
    let peer = rustix::net::sockopt::socket_peercred(&socket).map_err(|_| ())?;
    if peer.uid.as_raw() != uid {
        return Err(());
    }

    let sent = nix::sys::socket::send(
        socket.as_raw_fd(),
        payload,
        nix::sys::socket::MsgFlags::MSG_NOSIGNAL,
    )
    .map_err(|_| ())?;
    if sent != payload.len() {
        return Err(());
    }

    let mut response = vec![0_u8; RESPONSE_MAX_BYTES + 1];
    let received = nix::sys::socket::recv(
        socket.as_raw_fd(),
        &mut response,
        nix::sys::socket::MsgFlags::empty(),
    )
    .map_err(|_| ())?;
    if received == 0 || received > RESPONSE_MAX_BYTES {
        return Err(());
    }
    response.truncate(received);
    validate_response(&response, expected_id)?;
    Ok(response)
}

#[cfg(target_os = "linux")]
fn validate_response(
    payload: &[u8],
    expected_id: &crate::automation::mcp::McpRequestId,
) -> Result<(), ()> {
    if payload.is_empty()
        || payload.len() > RESPONSE_MAX_BYTES
        || crate::automation::json::validate_unique_document(payload).is_err()
    {
        return Err(());
    }
    let value: serde_json::Value = serde_json::from_slice(payload).map_err(|_| ())?;
    let object = value.as_object().ok_or(())?;
    if object.get("jsonrpc").and_then(serde_json::Value::as_str) != Some("2.0") || object.len() != 3
    {
        return Err(());
    }
    let response_id = object.get("id").ok_or(())?;
    let response_id =
        serde_json::from_value::<crate::automation::mcp::McpRequestId>(response_id.clone())
            .map_err(|_| ())?;
    if &response_id != expected_id {
        return Err(());
    }
    let has_result = object.contains_key("result");
    let has_error = object.contains_key("error");
    if has_result == has_error {
        return Err(());
    }
    if let Some(result) = object.get("result") {
        validate_result_projection(result)?;
    }
    if let Some(error) = object.get("error") {
        validate_error_projection(error)?;
    }
    Ok(())
}

/// Keep the generic STDIO bridge a transport-only projection boundary.
///
/// The service's private identity-lease response contains the execution handle
/// and fencing generation needed for launch.  A capability-free lease view is
/// intentionally suitable for controller attribution, but must never be
/// promoted back into that private response by a generic bridge (including a
/// compromised or misconfigured same-user socket).  Walk nested result values
/// because a consumer may wrap a lease view in a controller-specific object;
/// fail closed on the private schema or on any private authority key.
#[cfg(target_os = "linux")]
fn validate_result_projection(value: &serde_json::Value) -> std::result::Result<(), ()> {
    let schema = value
        .get("schema")
        .and_then(serde_json::Value::as_str)
        .ok_or(())?;
    match schema {
        "ctxlane.profile-list/v1" => {
            serde_json::from_value::<crate::automation::mcp::ProfileListResult>(value.clone())
                .map_err(|_| ())?;
        }
        "ctxlane.automation-readiness/v1" => {
            serde_json::from_value::<crate::automation::contracts::AutomationReadiness>(
                value.clone(),
            )
            .map_err(|_| ())?;
        }
        "ctxlane.profile-resolution/v1" => {
            serde_json::from_value::<crate::automation::mcp::ProfileResolutionResult>(
                value.clone(),
            )
            .map_err(|_| ())?;
        }
        "ctxlane.lease-view/v1" => {
            serde_json::from_value::<crate::automation::mcp::LeaseResult>(value.clone())
                .map_err(|_| ())?;
        }
        "ctxlane.service-health/v1" => {
            serde_json::from_value::<crate::automation::mcp::ServiceHealthResult>(value.clone())
                .map_err(|_| ())?;
        }
        // The private identity-lease and execution result schemas never cross
        // this generic STDIO projection boundary.
        _ => return Err(()),
    }

    validate_nested_result_projection(value)
}

/// Recursively inspect already-typed result values for capability-bearing
/// fields. Nested contract objects (for example profile entries and readiness
/// checks) do not carry their own `schema`, so they must not be sent through
/// [`validate_result_projection`] a second time.
#[cfg(target_os = "linux")]
fn validate_nested_result_projection(value: &serde_json::Value) -> std::result::Result<(), ()> {
    match value {
        serde_json::Value::Object(object) => {
            if matches!(
                object.get("schema").and_then(serde_json::Value::as_str),
                Some("ctxlane.identity-lease/v1" | "ctxlane.execution-result/v1")
            ) {
                return Err(());
            }
            for key in [
                "authority",
                "execution_handle",
                "fencing_generation",
                "work_order_authorization",
            ] {
                if object.contains_key(key) {
                    return Err(());
                }
            }
            for child in object.values() {
                validate_nested_result_projection(child)?;
            }
            Ok(())
        }
        serde_json::Value::Array(values) => {
            for child in values {
                validate_nested_result_projection(child)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Validate the complete published JSON-RPC error union before returning it
/// from the generic bridge.  An error body is still an authority-bearing
/// response surface: arbitrary messages, unknown fields, or malformed
/// `AutomationError` data could otherwise smuggle paths or credentials.
#[cfg(target_os = "linux")]
fn validate_error_projection(value: &serde_json::Value) -> std::result::Result<(), ()> {
    let error: crate::automation::mcp::McpErrorBody =
        serde_json::from_value(value.clone()).map_err(|_| ())?;
    let expected_message = match error.code {
        -32700 => {
            if error.data.is_some() {
                return Err(());
            }
            "parse error"
        }
        -32600 => {
            if error.data.is_some() {
                return Err(());
            }
            "invalid request"
        }
        -32601 => {
            if error.data.is_some() {
                return Err(());
            }
            "method not found"
        }
        -32000 => {
            if error.data.is_none() {
                return Err(());
            }
            "automation request refused"
        }
        _ => return Err(()),
    };
    if error.message != expected_message {
        return Err(());
    }
    if let Some(data) = error.data {
        data.validate().map_err(|_| ())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[test]
    fn frame_reader_handles_final_eof_without_newline() {
        let mut input = Cursor::new(b"{}".to_vec());
        assert_eq!(read_frame(&mut input).ok().flatten(), Some(b"{}".to_vec()));
        assert!(read_frame(&mut input).ok().flatten().is_none());
    }

    #[test]
    fn frame_reader_drains_overlong_line_and_keeps_next_frame() {
        let mut bytes = vec![b'x'; RESPONSE_MAX_BYTES + 100];
        bytes.push(b'\n');
        bytes.extend_from_slice(b"{}\n");
        let mut input = Cursor::new(bytes);
        let Some(first) = read_frame(&mut input).ok().flatten() else {
            panic!("first frame missing")
        };
        assert_eq!(first.len(), RESPONSE_MAX_BYTES + 1);
        assert_eq!(read_frame(&mut input).ok().flatten(), Some(b"{}".to_vec()));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn response_validation_requires_bounded_unique_jsonrpc_object() {
        let expected = crate::automation::mcp::McpRequestId::Number(1);
        assert!(validate_response(
            br#"{"jsonrpc":"2.0","id":1,"result":{"schema":"ctxlane.service-health/v1","process_liveness":false,"store_available":false,"recovery_complete":false,"controller_channel_ready":false,"policy_trust_root_valid":false,"profile_readiness":false,"harness_ready":false,"capacity_available":false,"audit_export_healthy":false,"ready":false}}"#,
            &expected
        )
        .is_ok());
        assert!(validate_response(br#"[1]"#, &expected).is_err());
        assert!(validate_response(br#"{"jsonrpc":"1.0"}"#, &expected).is_err());
        assert!(
            validate_response(
                br#"{"jsonrpc":"2.0","id":1,"result":{},"error":{}}"#,
                &expected
            )
            .is_err()
        );
        assert!(validate_response(br#"{"jsonrpc":"2.0","id":2,"result":{}}"#, &expected).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn response_validation_rejects_unmodelled_error_fields_and_messages() {
        let expected = crate::automation::mcp::McpRequestId::Number(1);
        assert!(validate_response(
            br#"{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"automation request refused","data":{"schema":"ctxlane.automation-error/v1","operation":"service-health","code":"internal-error","client_request_id":null,"lease_id":null}}}"#,
            &expected
        )
        .is_ok());
        assert!(validate_response(
            br#"{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"secret/path","data":null}}"#,
            &expected
        )
        .is_err());
        assert!(validate_response(
            br#"{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"automation request refused","data":null,"path":"/secret"}}"#,
            &expected
        )
        .is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn response_validation_rejects_authority_promotion_from_generic_bridge() {
        let expected = crate::automation::mcp::McpRequestId::Number(1);
        let private_response: serde_json::Value = serde_json::from_str(include_str!(
            "../../schemas/examples/identity-lease-active.v1.json"
        ))
        .unwrap_or_else(|error| panic!("private lease fixture: {error}"));
        let private_wire = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": private_response,
        });
        let private_bytes = serde_json::to_vec(&private_wire)
            .unwrap_or_else(|error| panic!("private response encoding: {error}"));
        assert!(validate_response(&private_bytes, &expected).is_err());

        let mut capability_free: serde_json::Value = serde_json::from_str(include_str!(
            "../../schemas/examples/lease-view-active.v1.json"
        ))
        .unwrap_or_else(|error| panic!("lease-view fixture: {error}"));
        capability_free["execution_handle"] = serde_json::json!("must-not-cross-bridge");
        let forged_wire = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": capability_free,
        });
        let forged_bytes = serde_json::to_vec(&forged_wire)
            .unwrap_or_else(|error| panic!("forged response encoding: {error}"));
        assert!(validate_response(&forged_bytes, &expected).is_err());

        let capability_free: serde_json::Value = serde_json::from_str(include_str!(
            "../../schemas/examples/lease-view-active.v1.json"
        ))
        .unwrap_or_else(|error| panic!("lease-view fixture: {error}"));
        let valid_wire = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": capability_free,
        });
        let valid_bytes = serde_json::to_vec(&valid_wire)
            .unwrap_or_else(|error| panic!("valid response encoding: {error}"));
        assert!(validate_response(&valid_bytes, &expected).is_ok());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn response_validation_accepts_all_published_success_projections() {
        let expected = crate::automation::mcp::McpRequestId::Number(1);
        let response = |result: serde_json::Value| {
            serde_json::to_vec(&serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": result,
            }))
            .unwrap_or_else(|error| panic!("response encoding: {error}"))
        };

        let profile_list: serde_json::Value =
            serde_json::from_str(include_str!("../../schemas/examples/profile-list.v1.json"))
                .unwrap_or_else(|error| panic!("profile list fixture: {error}"));
        let readiness: serde_json::Value = serde_json::from_str(include_str!(
            "../../schemas/examples/automation-readiness-ready.v1.json"
        ))
        .unwrap_or_else(|error| panic!("readiness fixture: {error}"));
        let profile_resolution = serde_json::json!({
            "schema": "ctxlane.profile-resolution/v1",
            "profile_uid": readiness["profile_uid"].clone(),
            "profile_ref": readiness["profile_ref"].clone(),
            "provider": readiness["provider"].clone(),
            "environment": readiness["environment"].clone(),
            "role": readiness["role"].clone(),
            "readiness": readiness,
        });
        let service_health: serde_json::Value = serde_json::from_str(include_str!(
            "../../schemas/examples/service-health.v1.json"
        ))
        .unwrap_or_else(|error| panic!("service health fixture: {error}"));
        let lease_active: serde_json::Value = serde_json::from_str(include_str!(
            "../../schemas/examples/lease-view-active.v1.json"
        ))
        .unwrap_or_else(|error| panic!("active lease fixture: {error}"));
        let lease_per_lease_isolated: serde_json::Value = serde_json::from_str(include_str!(
            "../../schemas/examples/lease-view-per-lease-isolated.v1.json"
        ))
        .unwrap_or_else(|error| panic!("per-lease-isolated fixture: {error}"));

        for (name, result) in [
            ("profile list", profile_list),
            ("readiness", readiness),
            ("profile resolution", profile_resolution),
            ("service health", service_health),
            ("active lease", lease_active),
            ("per-lease-isolated lease", lease_per_lease_isolated),
        ] {
            let bytes = response(result);
            assert!(
                validate_response(&bytes, &expected).is_ok(),
                "published {name} projection must validate"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn response_validation_rejects_unknown_result_fields_and_error_data_mismatch() {
        let expected = crate::automation::mcp::McpRequestId::Number(1);
        let mut result: serde_json::Value =
            serde_json::from_str(include_str!("../../schemas/examples/profile-list.v1.json"))
                .unwrap_or_else(|error| panic!("profile list fixture: {error}"));
        result["unexpected"] = serde_json::json!("must-not-cross-bridge");
        let unknown_result = serde_json::to_vec(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": result,
        }))
        .unwrap_or_else(|error| panic!("unknown result encoding: {error}"));
        assert!(validate_response(&unknown_result, &expected).is_err());

        let protocol_with_data = serde_json::to_vec(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "error": {
                "code": -32600,
                "message": "invalid request",
                "data": {
                    "schema": "ctxlane.automation-error/v1",
                    "operation": "service-health",
                    "code": "invalid-request",
                    "client_request_id": null,
                    "lease_id": null,
                },
            },
        }))
        .unwrap_or_else(|error| panic!("protocol error encoding: {error}"));
        assert!(validate_response(&protocol_with_data, &expected).is_err());

        let automation_without_data = serde_json::to_vec(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "error": {
                "code": -32000,
                "message": "automation request refused",
            },
        }))
        .unwrap_or_else(|error| panic!("automation error encoding: {error}"));
        assert!(validate_response(&automation_without_data, &expected).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn service_socket_snapshot_changes_when_path_is_replaced() {
        use std::{
            os::unix::{fs::PermissionsExt, net::UnixListener},
            time::{SystemTime, UNIX_EPOCH},
        };

        let root = std::env::temp_dir().join(format!(
            "ctxlane-socket-snapshot-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_else(|_| panic!("clock"))
                .as_nanos()
        ));
        std::fs::create_dir(&root).unwrap_or_else(|error| panic!("create test directory: {error}"));
        let _cleanup = CleanupPath(root.clone());
        let path = root.join("service.sock");
        let listener =
            UnixListener::bind(&path).unwrap_or_else(|error| panic!("bind test socket: {error}"));
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            .unwrap_or_else(|error| panic!("chmod test socket: {error}"));
        let before = snapshot_service_socket(&path).unwrap_or_else(|_| panic!("initial snapshot"));
        drop(listener);
        let listener =
            UnixListener::bind(&path).unwrap_or_else(|error| panic!("rebind test socket: {error}"));
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            .unwrap_or_else(|error| panic!("chmod replacement socket: {error}"));
        let after =
            snapshot_service_socket(&path).unwrap_or_else(|_| panic!("replacement snapshot"));
        assert_ne!(before, after);
        assert_eq!(before.parent_device, after.parent_device);
        assert_eq!(before.parent_inode, after.parent_inode);
        drop(listener);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn service_socket_snapshot_rejects_non_socket_links_modes_and_writable_parent() {
        use std::os::unix::{
            fs::{PermissionsExt, symlink},
            net::UnixListener,
        };

        let temporary = tempfile::TempDir::new()
            .unwrap_or_else(|error| panic!("create socket snapshot fixture: {error}"));
        let path = temporary.path().join("controller.sock");

        std::fs::write(&path, b"not a socket")
            .unwrap_or_else(|error| panic!("write regular-file fixture: {error}"));
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            .unwrap_or_else(|error| panic!("secure regular-file fixture: {error}"));
        assert!(snapshot_service_socket(&path).is_err());
        std::fs::remove_file(&path)
            .unwrap_or_else(|error| panic!("remove regular-file fixture: {error}"));

        let listener =
            UnixListener::bind(&path).unwrap_or_else(|error| panic!("bind mode fixture: {error}"));
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o660))
            .unwrap_or_else(|error| panic!("widen socket mode: {error}"));
        assert!(snapshot_service_socket(&path).is_err());
        drop(listener);
        std::fs::remove_file(&path).unwrap_or_else(|error| panic!("remove mode fixture: {error}"));

        let target = temporary.path().join("target.sock");
        let target_listener = UnixListener::bind(&target)
            .unwrap_or_else(|error| panic!("bind symlink target: {error}"));
        symlink(&target, &path).unwrap_or_else(|error| panic!("create socket symlink: {error}"));
        assert!(snapshot_service_socket(&path).is_err());
        drop(target_listener);
        std::fs::remove_file(&path)
            .unwrap_or_else(|error| panic!("remove socket symlink: {error}"));

        let parent_listener = UnixListener::bind(&path)
            .unwrap_or_else(|error| panic!("bind parent-mode fixture: {error}"));
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            .unwrap_or_else(|error| panic!("secure parent-mode socket: {error}"));
        assert!(snapshot_service_socket(&path).is_ok());
        std::fs::set_permissions(temporary.path(), std::fs::Permissions::from_mode(0o702))
            .unwrap_or_else(|error| panic!("widen socket parent mode: {error}"));
        assert!(snapshot_service_socket(&path).is_err());
        drop(parent_listener);
    }

    #[cfg(target_os = "linux")]
    struct CleanupPath(std::path::PathBuf);

    #[cfg(target_os = "linux")]
    impl Drop for CleanupPath {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn local_invalid_response_does_not_echo_secret_like_input() {
        let input = br#"{"jsonrpc":"2.0","id":"request","method":"unknown","params":{"token":"super-secret"}}"#;
        let output = crate::automation::mcp::handle_one_record(input);
        let text = String::from_utf8(output).unwrap_or_else(|_| panic!("utf8"));
        assert!(!text.contains("super-secret"));
    }

    #[cfg(all(feature = "unqualified-automation", not(target_os = "linux")))]
    #[test]
    fn unsupported_platform_refuses_before_io() {
        assert!(matches!(
            run_mcp_stdio(None),
            Err(Error::PolicyRefused(message)) if message.contains("unsupported")
        ));
    }
}
