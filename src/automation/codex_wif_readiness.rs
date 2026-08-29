//! Runtime-owned Codex WIF token-file readiness adapter.
//!
//! This module is included by `profile_readiness` so the adapter remains
//! crate-private.  It opens only the configured token file and returns typed,
//! non-secret evidence; it cannot perform provider requests or expose paths.

#![allow(dead_code)] // Explicitly injected qualification seam; not production-wired.

use std::{fmt, path::PathBuf};

use crate::{
    automation::contracts::{
        AutomationAuthMode, ExecutionHandle, IsolationClassification, PrincipalRef, ProbeCost,
        ProfileRef, ProfileUid, Provider, ReadinessCheck, ReadinessReasonCode, ReadinessStatus,
        UtcTimestamp, WorkspaceRef,
    },
    model::{
        CodexWifConfig, ProfileId,
        wif_runtime::{WifRuntimeError, inspect_token_file_with_trust},
    },
};

use super::{
    ProviderReadinessAdapter, ProviderReadinessEvidence, ProviderReadinessQuery, ReadinessRefusal,
};

/// Runtime-owned Codex WIF token-file adapter.
///
/// A successful probe proves that the current token file is structurally
/// valid, unexpired, and signed by the configured Ed25519 issuer key with
/// exact principal/workspace claims.  It does not claim native Codex API,
/// harness, or provider-session verification; those checks remain closed.
#[derive(Clone, Eq, PartialEq)]
pub(crate) struct CodexWifReadinessAdapter {
    profile_uid: ProfileUid,
    profile_ref: ProfileRef,
    identity_token_file: PathBuf,
    expected_principal: String,
    expected_workspace: String,
    metadata: CodexWifConfig,
    execution_handle: ExecutionHandle,
    allowed_environments: std::collections::BTreeSet<String>,
}

impl fmt::Debug for CodexWifReadinessAdapter {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CodexWifReadinessAdapter")
            .field("profile_uid", &self.profile_uid)
            .field("profile_ref", &self.profile_ref)
            .field("identity_token_file", &"[redacted]")
            .field("expected_principal", &"[redacted]")
            .field("expected_workspace", &"[redacted]")
            .field("metadata", &self.metadata)
            .field("execution_handle", &self.execution_handle)
            .field(
                "allowed_environment_count",
                &self.allowed_environments.len(),
            )
            .finish()
    }
}

impl CodexWifReadinessAdapter {
    /// Construct an adapter from already-validated Codex WIF metadata.
    ///
    /// `execution_handle` is an opaque runtime-owned handle retained for the
    /// common evidence shape.  It is not evidence that a harness has started;
    /// this adapter deliberately reports the harness as untrusted.
    #[must_use]
    pub(crate) fn new(
        profile_uid: ProfileUid,
        profile_ref: ProfileRef,
        wif: &CodexWifConfig,
        execution_handle: ExecutionHandle,
    ) -> Self {
        Self {
            profile_uid,
            profile_ref,
            identity_token_file: wif.identity_token_file.clone(),
            expected_principal: wif.expected_principal.clone(),
            expected_workspace: wif.expected_workspace.clone(),
            metadata: wif.clone(),
            execution_handle,
            allowed_environments: wif.allowed_environments.clone(),
        }
    }

    fn unavailable_evidence(&self) -> Result<ProviderReadinessEvidence, ReadinessRefusal> {
        let principal_ref: PrincipalRef = self
            .expected_principal
            .parse()
            .map_err(|_| ReadinessRefusal::InvalidMetadata)?;
        let workspace_ref: WorkspaceRef = self
            .expected_workspace
            .parse()
            .map_err(|_| ReadinessRefusal::InvalidMetadata)?;
        Ok(ProviderReadinessEvidence {
            credential_source_available: check(
                ReadinessStatus::Fail,
                Some(ReadinessReasonCode::CredentialSourceUnavailable),
            ),
            identity_token_current: check(
                ReadinessStatus::Fail,
                Some(ReadinessReasonCode::IdentityTokenStale),
            ),
            harness_trusted: harness_untrusted(),
            provider_principal_verified: check(
                ReadinessStatus::Unknown,
                Some(ReadinessReasonCode::PrincipalUnverified),
            ),
            expected_tenant_verified: check(
                ReadinessStatus::Unknown,
                Some(ReadinessReasonCode::ExpectedTenantUnverified),
            ),
            isolation: IsolationClassification::Unproven,
            principal_ref,
            workspace_ref,
            execution_handle: self.execution_handle.clone(),
            probe_cost: ProbeCost::None,
            credential_expires_at: None,
        })
    }
}

impl ProviderReadinessAdapter for CodexWifReadinessAdapter {
    fn probe(
        &self,
        query: &ProviderReadinessQuery<'_>,
    ) -> Result<ProviderReadinessEvidence, ReadinessRefusal> {
        query.deadline.check()?;
        if query.profile_uid != &self.profile_uid || query.profile_ref != &self.profile_ref {
            return Err(ReadinessRefusal::ProfileNotFound);
        }
        if query.provider != Provider::Codex || query.auth_mode != AutomationAuthMode::Wif {
            return Err(ReadinessRefusal::ProviderMismatch);
        }
        let profile_id: ProfileId = self
            .profile_ref
            .as_str()
            .parse()
            .map_err(|_| ReadinessRefusal::InvalidMetadata)?;
        // Do not rely on a separately validated Config snapshot.  The
        // provider adapter is an explicit runtime boundary and must reject
        // malformed federation rule, reference, environment, label, version,
        // or token-path metadata before touching the configured file.
        self.metadata
            .validate_runtime_metadata(&profile_id)
            .map_err(|_| ReadinessRefusal::InvalidMetadata)?;
        if !self
            .allowed_environments
            .contains(query.environment.as_str())
        {
            return Err(ReadinessRefusal::ProfileNotFound);
        }
        // Re-check the complete path chain immediately before opening the
        // identity source.  The persisted metadata shape is intentionally
        // pure, so a runtime probe must reject a token beneath a symlinked or
        // group/other-writable parent even when the final file itself is
        // owner-private.  This remains a file-safety check, not provider
        // authentication or native Codex qualification.
        crate::config::validate_sensitive_file(&self.identity_token_file)
            .map_err(|_| ReadinessRefusal::InvalidMetadata)?;
        query.deadline.check()?;
        let now = unix_timestamp(query.now)?;
        let principal_ref: PrincipalRef = self
            .expected_principal
            .parse()
            .map_err(|_| ReadinessRefusal::InvalidMetadata)?;
        let workspace_ref: WorkspaceRef = self
            .expected_workspace
            .parse()
            .map_err(|_| ReadinessRefusal::InvalidMetadata)?;
        let evidence = match inspect_token_file_with_trust(
            &self.identity_token_file,
            &self.expected_principal,
            Some(&self.expected_workspace),
            now,
            self.metadata.trust.as_ref(),
        ) {
            Ok(token) => ProviderReadinessEvidence {
                credential_source_available: check(ReadinessStatus::Pass, None),
                identity_token_current: check(ReadinessStatus::Pass, None),
                harness_trusted: harness_untrusted(),
                provider_principal_verified: check(ReadinessStatus::Pass, None),
                expected_tenant_verified: check(ReadinessStatus::Pass, None),
                isolation: IsolationClassification::Unproven,
                principal_ref,
                workspace_ref,
                execution_handle: self.execution_handle.clone(),
                probe_cost: ProbeCost::None,
                credential_expires_at: Some(token.expires_at()),
            },
            Err(WifRuntimeError::Expired) => {
                let mut evidence = self.unavailable_evidence()?;
                evidence.credential_source_available = check(ReadinessStatus::Pass, None);
                evidence
            }
            Err(WifRuntimeError::PrincipalMismatch) => {
                let mut evidence = self.unavailable_evidence()?;
                evidence.credential_source_available = check(ReadinessStatus::Pass, None);
                evidence.identity_token_current = check(ReadinessStatus::Pass, None);
                evidence.provider_principal_verified = check(
                    ReadinessStatus::Fail,
                    Some(ReadinessReasonCode::PrincipalMismatch),
                );
                evidence
            }
            Err(WifRuntimeError::WorkspaceMismatch) => {
                let mut evidence = self.unavailable_evidence()?;
                evidence.credential_source_available = check(ReadinessStatus::Pass, None);
                evidence.identity_token_current = check(ReadinessStatus::Pass, None);
                evidence.expected_tenant_verified = check(
                    ReadinessStatus::Fail,
                    Some(ReadinessReasonCode::WorkspaceMismatch),
                );
                evidence
            }
            Err(WifRuntimeError::VerificationUnavailable | WifRuntimeError::MalformedToken) => {
                self.unavailable_evidence()?
            }
            Err(_) => self.unavailable_evidence()?,
        };
        query.deadline.check()?;
        Ok(evidence)
    }
}

fn check(status: ReadinessStatus, reason_code: Option<ReadinessReasonCode>) -> ReadinessCheck {
    ReadinessCheck {
        status,
        reason_code,
    }
}

fn harness_untrusted() -> ReadinessCheck {
    check(
        ReadinessStatus::Fail,
        Some(if cfg!(target_os = "linux") {
            ReadinessReasonCode::HarnessUntrusted
        } else {
            ReadinessReasonCode::UnsupportedPlatform
        }),
    )
}

fn unix_timestamp(now: &UtcTimestamp) -> Result<i64, ReadinessRefusal> {
    time::OffsetDateTime::parse(now.as_str(), &time::format_description::well_known::Rfc3339)
        .map(time::OffsetDateTime::unix_timestamp)
        .map_err(|_| ReadinessRefusal::InvalidMetadata)
}
