use std::sync::Arc;

use crate::automation::{
    authority::{PreparedAuthority, VerifiedWorkOrder},
    contracts::{
        CallerSubject, IdentityLeaseRequest, IsolationClassification, ProbeTimeoutMilliseconds,
        RefusalCode,
    },
    lease::{ClockSample, LeaseResolution},
    policy::{
        AuthorizationProof, CapacityUsage, ControllerPolicy, EffectivePolicy, PolicyDecision,
        PolicyEvaluation, ProfilePolicy, ReadinessDenial, RuntimeReadiness, evaluate_policy,
    },
};
use crate::model::Config;

pub(crate) trait AutomationActivationResolver: Send + Sync {
    fn resolve(
        &self,
        request: &IdentityLeaseRequest,
        verified: &VerifiedWorkOrder,
        now: &ClockSample,
        request_deadline: Option<crate::automation::profile_readiness::ProbeDeadline>,
    ) -> Result<ResolvedActivation, RefusalCode>;
}

pub(crate) struct ResolvedActivation {
    pub(crate) policy: EffectivePolicy,
    pub(crate) resolution: LeaseResolution,
}

pub(super) struct ProviderReadinessActivationResolver {
    pub(super) config: Config,
    pub(super) authority: Arc<PreparedAuthority>,
    pub(super) controller_policies: Vec<(CallerSubject, ControllerPolicy)>,
    pub(super) adapter: Arc<dyn crate::automation::profile_readiness::ProviderReadinessAdapter>,
}

impl ProviderReadinessActivationResolver {
    /// Build the explicit operator-owned activation seam from already loaded
    /// metadata and authority.  This constructor performs the same
    /// authoritative-config/controller extraction for every caller, so an
    /// injected adapter can never be mistaken for a policy or authority
    /// source.  The normal service entrypoint does not call it.
    pub(super) fn from_operator_metadata(
        config: Config,
        authority: Arc<PreparedAuthority>,
        adapter: Arc<dyn crate::automation::profile_readiness::ProviderReadinessAdapter>,
    ) -> Result<Self, RefusalCode> {
        if !config.is_authoritative() || config.validate().is_err() {
            return Err(RefusalCode::ProfileNotReady);
        }
        let controller_policies = authority
            .controllers()
            .iter()
            .map(|controller| {
                controller
                    .exact_policy()
                    .map(|policy| (controller.subject().clone(), policy))
                    .map_err(|_| RefusalCode::ProfileNotReady)
            })
            .collect::<Result<Vec<_>, _>>()?;
        if controller_policies.is_empty() {
            return Err(RefusalCode::ProfileNotReady);
        }
        Ok(Self {
            config,
            authority,
            controller_policies,
            adapter,
        })
    }
}

impl AutomationActivationResolver for ProviderReadinessActivationResolver {
    fn resolve(
        &self,
        request: &IdentityLeaseRequest,
        verified: &VerifiedWorkOrder,
        now: &ClockSample,
        request_deadline: Option<crate::automation::profile_readiness::ProbeDeadline>,
    ) -> Result<ResolvedActivation, RefusalCode> {
        let profile_id = request
            .profile_ref
            .as_str()
            .parse::<crate::model::ProfileId>()
            .map_err(|_| RefusalCode::ProfileNotFound)?;
        let profile = self
            .config
            .profiles
            .get(&profile_id)
            .ok_or(RefusalCode::ProfileNotFound)?;
        if profile.profile_uid() != &request.profile_uid {
            return Err(RefusalCode::ProfileNotFound);
        }
        if profile.provider() != request.provider || profile_id.provider() != request.provider {
            return Err(RefusalCode::ProviderMismatch);
        }
        let profile_policy = ProfilePolicy::from_config(&self.config, &profile_id)
            .map_err(|_| RefusalCode::ProfileNotFound)?;
        let controller = self
            .controller_policies
            .iter()
            .find(|(subject, _)| subject == verified.caller_subject())
            .ok_or(RefusalCode::CallerNotAllowed)?;
        let evidence = crate::automation::profile_readiness::probe_with_bounded_executor(
            Arc::clone(&self.adapter),
            &crate::automation::profile_readiness::ProviderReadinessQuery {
                profile_uid: &request.profile_uid,
                profile_ref: &request.profile_ref,
                provider: profile.provider(),
                auth_mode: crate::automation::profile_readiness::auth_mode(profile),
                environment: &request.environment,
                role: request.role,
                now: now.wall(),
                deadline: crate::automation::profile_readiness::ProbeDeadline::after(
                    std::time::Duration::from_secs(5),
                )
                .capped_by(request_deadline),
            },
        )
        .map_err(|_| RefusalCode::ProfileNotReady)?;
        // The adapter is an explicit qualification seam and may be supplied
        // by a test/deployment integration. Bind its non-secret identity
        // evidence to the operator-owned profile before using it for either
        // readiness or lease resolution. Raw adapter evidence must never
        // become execution authority.
        let evidence =
            crate::automation::profile_readiness::bind_evidence_to_profile(profile, evidence);
        let readiness = crate::automation::profile_readiness::evaluate_profile_with_evidence(
            &self.config,
            &self.authority,
            verified.caller_subject(),
            verified.host_identity(),
            &request.profile_uid,
            &request.profile_ref,
            &request.environment,
            request.role,
            ProbeTimeoutMilliseconds::from_value(5_000)
                .map_err(|_| RefusalCode::ProfileNotReady)?,
            now.wall(),
            Some(&evidence),
        )
        .map_err(|_| RefusalCode::ProfileNotReady)?;
        let runtime = runtime_readiness(&readiness, profile);
        let decision = evaluate_policy(&PolicyEvaluation {
            request,
            profile: &profile_policy,
            controller: &controller.1,
            caller_subject: verified.caller_subject(),
            host_identity: verified.host_identity(),
            authorization_proof: AuthorizationProof::Verified,
            readiness: runtime,
            capacity_usage: CapacityUsage::default(),
            now: now.wall(),
        });
        let PolicyDecision::Permitted(policy) = decision else {
            return Err(match decision {
                PolicyDecision::Refused(refusal) => refusal,
                PolicyDecision::Permitted(_) => RefusalCode::ProfileNotReady,
            });
        };
        if !readiness.ready {
            return Err(readiness_refusal(&readiness));
        }
        if evidence.workspace_ref.matches_provider(request.provider)
            && !evidence.principal_ref.as_str().is_empty()
        {
            Ok(ResolvedActivation {
                policy: *policy,
                resolution: LeaseResolution {
                    execution_handle: evidence.execution_handle,
                    worker_identity: None,
                    principal_ref: evidence.principal_ref,
                    workspace_ref: evidence.workspace_ref,
                    auth_mode: crate::automation::profile_readiness::auth_mode(profile),
                    isolation: evidence.isolation,
                },
            })
        } else {
            Err(RefusalCode::ProfileNotReady)
        }
    }
}

pub(super) fn runtime_readiness(
    readiness: &crate::automation::contracts::AutomationReadiness,
    profile: &crate::model::Profile,
) -> RuntimeReadiness {
    use crate::automation::contracts::{ReadinessReasonCode, ReadinessStatus};
    let checks = &readiness.checks;
    if checks.metadata_valid.status != ReadinessStatus::Pass
        || checks.credential_source_available.status != ReadinessStatus::Pass
    {
        return RuntimeReadiness::Denied(ReadinessDenial::ProfileNotReady);
    }
    if checks.identity_token_current.reason_code == Some(ReadinessReasonCode::IdentityTokenStale) {
        return RuntimeReadiness::Denied(ReadinessDenial::IdentityTokenStale);
    }
    if checks.harness_trusted.status != ReadinessStatus::Pass {
        return RuntimeReadiness::Denied(ReadinessDenial::HarnessUntrusted);
    }
    if checks.provider_principal_verified.reason_code
        == Some(ReadinessReasonCode::PrincipalMismatch)
    {
        return RuntimeReadiness::Denied(ReadinessDenial::PrincipalMismatch);
    }
    if checks.provider_principal_verified.status != ReadinessStatus::Pass {
        return RuntimeReadiness::Denied(ReadinessDenial::PrincipalUnverified);
    }
    match checks.expected_tenant_verified.reason_code {
        Some(ReadinessReasonCode::OrganizationMismatch) => {
            return RuntimeReadiness::Denied(ReadinessDenial::OrganizationMismatch);
        }
        Some(ReadinessReasonCode::WorkspaceMismatch) => {
            return RuntimeReadiness::Denied(ReadinessDenial::WorkspaceMismatch);
        }
        _ => {}
    }
    if checks.expected_tenant_verified.status != ReadinessStatus::Pass {
        return RuntimeReadiness::Denied(ReadinessDenial::ProfileNotReady);
    }
    if readiness.isolation == IsolationClassification::Unproven {
        return RuntimeReadiness::Denied(ReadinessDenial::IsolationUnproven);
    }
    let automation = profile.automation();
    RuntimeReadiness::Ready {
        isolation: readiness.isolation,
        shared_state_isolation: match automation.concurrency_mode {
            crate::model::AutomationConcurrencyMode::Shared => {
                automation.shared_state_isolation_requirement
            }
            crate::model::AutomationConcurrencyMode::Exclusive => None,
        },
    }
}

pub(super) fn readiness_refusal(
    readiness: &crate::automation::contracts::AutomationReadiness,
) -> RefusalCode {
    use crate::automation::contracts::ReadinessReasonCode;
    let checks = &readiness.checks;
    let reason = checks
        .credential_source_available
        .reason_code
        .or(checks.identity_token_current.reason_code)
        .or(checks.harness_trusted.reason_code)
        .or(checks.provider_principal_verified.reason_code)
        .or(checks.expected_tenant_verified.reason_code)
        .or(checks.credential_isolation_proven.reason_code);
    match reason {
        Some(ReadinessReasonCode::IdentityTokenStale) => RefusalCode::IdentityTokenStale,
        Some(ReadinessReasonCode::HarnessUntrusted) => RefusalCode::HarnessUntrusted,
        Some(ReadinessReasonCode::PrincipalMismatch) => RefusalCode::PrincipalMismatch,
        Some(ReadinessReasonCode::OrganizationMismatch) => RefusalCode::OrganizationMismatch,
        Some(ReadinessReasonCode::WorkspaceMismatch) => RefusalCode::WorkspaceMismatch,
        Some(
            ReadinessReasonCode::IsolationUnproven
            | ReadinessReasonCode::IsolationExceptionRequired,
        ) => RefusalCode::IsolationUnproven,
        _ => RefusalCode::ProfileNotReady,
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use crate::automation::contracts::{
        AutomationAuthMode, ReadinessCheck, ReadinessChecks, ReadinessReasonCode, ReadinessStatus,
    };
    use crate::model::{AutomationPolicy, BillingDomain, CodexAuth, CodexCredentialStore, Profile};

    fn check(status: ReadinessStatus, reason_code: Option<ReadinessReasonCode>) -> ReadinessCheck {
        ReadinessCheck {
            status,
            reason_code,
        }
    }

    fn checks(
        harness_trusted: ReadinessCheck,
        provider_principal_verified: ReadinessCheck,
    ) -> ReadinessChecks {
        ReadinessChecks {
            metadata_valid: check(ReadinessStatus::Pass, None),
            credential_source_available: check(ReadinessStatus::Pass, None),
            identity_token_current: check(ReadinessStatus::Pass, None),
            harness_trusted,
            provider_principal_verified,
            expected_tenant_verified: check(ReadinessStatus::Pass, None),
            automation_policy_permits: check(ReadinessStatus::Pass, None),
            credential_isolation_proven: check(ReadinessStatus::Pass, None),
        }
    }

    fn profile() -> Profile {
        Profile::Codex {
            profile_uid: "profile_01ARZ3NDEKTSV4RRFFQ69G5FAV"
                .parse()
                .unwrap_or_else(|error| panic!("profile uid: {error}")),
            billing_domain: BillingDomain::ChatgptSubscription,
            auth: CodexAuth::Wif,
            state_dir: PathBuf::from("/var/lib/ctxlane/codex"),
            secret_ref: None,
            account_hint: None,
            expected_workspace_id: None,
            credential_store: CodexCredentialStore::File,
            trusted_runners_only: false,
            wif: None,
            automation: AutomationPolicy::default(),
        }
    }

    #[test]
    fn runtime_readiness_refuses_untrusted_harness() {
        let readiness = crate::automation::contracts::AutomationReadiness {
            schema: crate::automation::contracts::ReadinessSchema,
            profile_uid: "profile_01ARZ3NDEKTSV4RRFFQ69G5FAV"
                .parse()
                .unwrap_or_else(|error| panic!("profile uid: {error}")),
            profile_ref: "codex:automation"
                .parse()
                .unwrap_or_else(|error| panic!("profile ref: {error}")),
            provider: crate::automation::contracts::Provider::Codex,
            environment: "production"
                .parse()
                .unwrap_or_else(|error| panic!("environment: {error}")),
            role: crate::automation::contracts::AgentRole::Implementer,
            auth_mode: AutomationAuthMode::Wif,
            ready: false,
            isolation: IsolationClassification::CredentialIsolated,
            authentication_exception_acknowledged: false,
            isolation_exception_acknowledged: false,
            probe_cost: crate::automation::contracts::ProbeCost::None,
            probe_timeout_milliseconds: ProbeTimeoutMilliseconds::from_value(5_000)
                .unwrap_or_else(|error| panic!("timeout: {error}")),
            probe_interactive: false,
            checked_at: "2026-08-24T10:00:00Z"
                .parse()
                .unwrap_or_else(|error| panic!("checked at: {error}")),
            valid_until: "2026-08-24T10:00:01Z"
                .parse()
                .unwrap_or_else(|error| panic!("valid until: {error}")),
            checks: checks(
                check(
                    ReadinessStatus::Fail,
                    Some(ReadinessReasonCode::HarnessUntrusted),
                ),
                check(ReadinessStatus::Pass, None),
            ),
        };
        assert_eq!(
            runtime_readiness(&readiness, &profile()),
            RuntimeReadiness::Denied(ReadinessDenial::HarnessUntrusted)
        );
    }

    #[test]
    fn runtime_readiness_refuses_unproven_isolation() {
        let mut readiness = crate::automation::contracts::AutomationReadiness {
            schema: crate::automation::contracts::ReadinessSchema,
            profile_uid: "profile_01ARZ3NDEKTSV4RRFFQ69G5FAV"
                .parse()
                .unwrap_or_else(|error| panic!("profile uid: {error}")),
            profile_ref: "codex:automation"
                .parse()
                .unwrap_or_else(|error| panic!("profile ref: {error}")),
            provider: crate::automation::contracts::Provider::Codex,
            environment: "production"
                .parse()
                .unwrap_or_else(|error| panic!("environment: {error}")),
            role: crate::automation::contracts::AgentRole::Implementer,
            auth_mode: AutomationAuthMode::Wif,
            ready: false,
            isolation: IsolationClassification::Unproven,
            authentication_exception_acknowledged: false,
            isolation_exception_acknowledged: false,
            probe_cost: crate::automation::contracts::ProbeCost::None,
            probe_timeout_milliseconds: ProbeTimeoutMilliseconds::from_value(5_000)
                .unwrap_or_else(|error| panic!("timeout: {error}")),
            probe_interactive: false,
            checked_at: "2026-08-24T10:00:00Z"
                .parse()
                .unwrap_or_else(|error| panic!("checked at: {error}")),
            valid_until: "2026-08-24T10:00:01Z"
                .parse()
                .unwrap_or_else(|error| panic!("valid until: {error}")),
            checks: checks(
                check(ReadinessStatus::Pass, None),
                check(ReadinessStatus::Pass, None),
            ),
        };
        readiness.checks.credential_isolation_proven = check(
            ReadinessStatus::Fail,
            Some(ReadinessReasonCode::IsolationUnproven),
        );
        assert_eq!(
            runtime_readiness(&readiness, &profile()),
            RuntimeReadiness::Denied(ReadinessDenial::IsolationUnproven)
        );
    }

    #[test]
    fn runtime_readiness_refuses_principal_mismatch() {
        let readiness = crate::automation::contracts::AutomationReadiness {
            schema: crate::automation::contracts::ReadinessSchema,
            profile_uid: "profile_01ARZ3NDEKTSV4RRFFQ69G5FAV"
                .parse()
                .unwrap_or_else(|error| panic!("profile uid: {error}")),
            profile_ref: "codex:automation"
                .parse()
                .unwrap_or_else(|error| panic!("profile ref: {error}")),
            provider: crate::automation::contracts::Provider::Codex,
            environment: "production"
                .parse()
                .unwrap_or_else(|error| panic!("environment: {error}")),
            role: crate::automation::contracts::AgentRole::Implementer,
            auth_mode: AutomationAuthMode::Wif,
            ready: false,
            isolation: IsolationClassification::CredentialIsolated,
            authentication_exception_acknowledged: false,
            isolation_exception_acknowledged: false,
            probe_cost: crate::automation::contracts::ProbeCost::None,
            probe_timeout_milliseconds: ProbeTimeoutMilliseconds::from_value(5_000)
                .unwrap_or_else(|error| panic!("timeout: {error}")),
            probe_interactive: false,
            checked_at: "2026-08-24T10:00:00Z"
                .parse()
                .unwrap_or_else(|error| panic!("checked at: {error}")),
            valid_until: "2026-08-24T10:00:01Z"
                .parse()
                .unwrap_or_else(|error| panic!("valid until: {error}")),
            checks: checks(
                check(ReadinessStatus::Pass, None),
                check(
                    ReadinessStatus::Fail,
                    Some(ReadinessReasonCode::PrincipalMismatch),
                ),
            ),
        };
        assert_eq!(
            runtime_readiness(&readiness, &profile()),
            RuntimeReadiness::Denied(ReadinessDenial::PrincipalMismatch)
        );
    }
}
