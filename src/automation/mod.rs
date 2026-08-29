//! Versioned, secret-free contracts for local automation clients.

pub mod contracts;
pub mod lease;
pub mod policy;
// These authority boundaries are consumed only by future explicit service entry points.
#[allow(dead_code)]
pub(crate) mod attestation;
#[allow(dead_code)]
pub(crate) mod authority;
// The MCP tool registry is served only through the explicit authenticated
// service boundary; it never becomes a standalone unauthenticated authority.
pub(crate) mod json;
#[cfg(target_os = "linux")]
pub(crate) mod local_transport;
#[allow(dead_code)]
pub(crate) mod mcp;
pub(crate) mod mcp_stdio;
pub(crate) mod profile_readiness;
// The service composition is explicit, crate-private, and not production-qualified.
#[allow(dead_code)]
pub(crate) mod service;
// Fixed-fake execution admission is sealed and service-wired but unqualified;
// production provider adapter deferred.
#[allow(dead_code)]
pub(crate) mod execution;
// Fixed fake-harness qualification boundary; no process, network, or credential access.
#[allow(dead_code)]
pub(crate) mod fixed_harness;
// Fixed fake-provider process boundary; no caller-selected executable or credentials.
#[allow(dead_code)]
pub(crate) mod fixed_harness_process;
// Linux-only pidfd supervision evidence; unsupported targets fail closed.
#[allow(dead_code)]
pub(crate) mod process_supervisor;
#[allow(dead_code)]
pub(crate) mod readiness_token;
// Private lifecycle envelopes are authenticated-channel-only. The Linux
// service binds them to the store journal; public MCP remains refusal-only.
#[allow(dead_code)]
pub(crate) mod private_lifecycle;
#[allow(dead_code)]
pub(crate) mod store;

#[cfg(test)]
mod mcp_tests;
