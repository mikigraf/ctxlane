use std::{ffi::OsString, path::PathBuf};

use clap::{Args, Parser, Subcommand, ValueEnum};

use crate::model::{AuthArg, CodexCredentialStore, Name, ProfileId, Provider};
#[cfg(feature = "unqualified-automation")]
use crate::model::{AutomationConcurrencyMode, AutomationRole, SharedStateIsolationRequirement};

#[derive(Debug, Parser)]
#[command(
    name = "ctxlane",
    version,
    about = "Switch and isolate personal, work, and CI accounts for Claude Code and Codex",
    long_about = None,
    propagate_version = true,
    after_help = "Run `ctxlane` with no subcommand to open the interactive terminal dashboard.",
    after_long_help = "Examples:\n  ctxlane init --guided\n  ctxlane init\n  ctxlane profile add claude personal --auth subscription\n  ctxlane profile add codex personal --auth subscription\n  ctxlane context add personal --claude claude:personal --codex codex:personal\n  ctxlane use personal\n  ctxlane run claude -- -p \"explain this repository\""
)]
pub struct Cli {
    /// Use an explicit application root outside the current repository.
    #[arg(
        long,
        global = true,
        value_name = "ABSOLUTE_PATH",
        help_heading = "Global options"
    )]
    pub root: Option<PathBuf>,

    /// Use this trusted Claude executable for the current invocation.
    #[arg(
        long,
        global = true,
        value_name = "ABSOLUTE_PATH",
        help_heading = "Global options"
    )]
    pub claude_bin: Option<PathBuf>,

    /// Use this trusted Codex executable for the current invocation.
    #[arg(
        long,
        global = true,
        value_name = "ABSOLUTE_PATH",
        help_heading = "Global options"
    )]
    pub codex_bin: Option<PathBuf>,

    /// Fail instead of opening a browser, prompting, or unlocking an OS keyring.
    #[arg(long, global = true, help_heading = "Global options")]
    pub non_interactive: bool,

    /// Suppress informational banners; security warnings and errors are still shown.
    #[arg(long, global = true, help_heading = "Global options")]
    pub quiet: bool,

    #[command(subcommand)]
    pub command: Option<Command>,
}

#[allow(clippy::large_enum_variant)]
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Initialize versioned metadata and secure application directories.
    Init(InitArgs),
    /// Add, inspect, list, or remove provider profiles.
    Profile(ProfileArgs),
    /// Add, inspect, list, or remove user-facing contexts.
    Context(ContextArgs),
    /// Select the active context without copying or exporting credentials.
    Use(UseArgs),
    /// Print the context selected for the current directory.
    Current,
    /// Run a vendor-owned authentication flow or store a static credential.
    Login(LoginArgs),
    /// Remove local authentication state using the vendor-supported mechanism.
    Logout(LogoutArgs),
    /// Run an official vendor CLI in the resolved profile.
    Run(RunArgs),
    /// Start an approved automation execution for an already-issued lease.
    ///
    /// This command never accepts an executable path, shell, environment, or
    /// credential selector.  The service resolves those values from the
    /// persisted lease and its trusted execution configuration.
    #[cfg(feature = "unqualified-automation")]
    Exec(ExecArgs),
    /// Show selected profiles, billing domains, and credential metadata.
    Status(StatusArgs),
    /// Bind a directory tree to a context in user-owned global metadata.
    Bind(BindArgs),
    /// Remove a directory binding.
    Unbind(UnbindArgs),
    /// List configured directory bindings.
    Bindings,
    /// Check configuration, permissions, binaries, isolation, and inherited credentials.
    Doctor(DoctorArgs),
    /// Check whether configured credentials are available.
    Credential(CredentialArgs),
    /// Inspect the explicitly opened automation boundary without starting it.
    Automation(AutomationArgs),
    /// Inspect the explicitly opened automation lease store.
    #[cfg(feature = "unqualified-automation")]
    Leases(LeasesArgs),
    /// Emit non-secret environment selectors for a shell.
    Env(EnvArgs),
    /// Emit safe shell function shims for Claude and Codex.
    ShellInit(ShellInitArgs),
    /// Generate static shell completion definitions.
    Completions(CompletionsArgs),
    /// Copy an existing aictx store without moving or deleting source data.
    Migrate(MigrateArgs),
    /// Serve the fixed MCP protocol over an authenticated local transport.
    #[cfg(feature = "unqualified-automation")]
    Mcp(McpArgs),
    /// Manage the automation service lifecycle.
    #[cfg(feature = "unqualified-automation")]
    Service(ServiceArgs),
}

#[derive(Debug, Args)]
#[command(
    after_long_help = "Examples:\n  ctxlane automation status\n  ctxlane automation status --json"
)]
pub struct AutomationArgs {
    #[command(subcommand)]
    pub command: AutomationCommand,
}

#[derive(Debug, Subcommand)]
pub enum AutomationCommand {
    /// Report automation inputs and qualification without opening the lease store.
    Status(AutomationStatusArgs),
    /// Inspect operator policy, service inputs, and lease-store health without mutating state.
    Doctor(AutomationDoctorArgs),
}

#[derive(Debug, Args)]
pub struct AutomationStatusArgs {
    /// Emit a stable JSON object instead of human-readable text.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct AutomationDoctorArgs {
    /// Restrict policy checks to one explicit provider profile.
    #[arg(long)]
    pub profile: Option<ProfileId>,
    /// Emit a stable JSON object instead of human-readable text.
    #[arg(long)]
    pub json: bool,
}

#[cfg(feature = "unqualified-automation")]
#[derive(Debug, Args)]
#[command(
    after_long_help = "Examples:\n  ctxlane leases list --active\n  ctxlane leases list --json\n  ctxlane leases inspect lease_01ARZ3NDEKTSV4RRFFQ69G5FAV --json\n  ctxlane leases revoke lease_01ARZ3NDEKTSV4RRFFQ69G5FAV --reason operator-revoked"
)]
pub struct LeasesArgs {
    #[command(subcommand)]
    pub command: LeasesCommand,
}

#[cfg(feature = "unqualified-automation")]
#[derive(Debug, Subcommand)]
pub enum LeasesCommand {
    /// List redacted lease projections without opening the service authority.
    List(LeasesListArgs),
    /// Inspect one redacted lease projection.
    Inspect(LeasesInspectArgs),
    /// Request operator revocation; this remains refused without an authenticated service path.
    Revoke(LeasesRevokeArgs),
}

#[cfg(feature = "unqualified-automation")]
#[derive(Debug, Args)]
pub struct LeasesListArgs {
    /// Restrict results to active, renewing, or error leases.
    #[arg(long)]
    pub active: bool,
    /// Emit a stable JSON object instead of human-readable text.
    #[arg(long)]
    pub json: bool,
}

#[cfg(feature = "unqualified-automation")]
#[derive(Debug, Args)]
pub struct LeasesInspectArgs {
    /// Lease identifier to inspect.
    pub lease_id: crate::automation::contracts::LeaseId,
    /// Emit a stable JSON object instead of human-readable text.
    #[arg(long)]
    pub json: bool,
}

#[cfg(feature = "unqualified-automation")]
#[derive(Debug, Args)]
pub struct LeasesRevokeArgs {
    /// Lease identifier to revoke.
    pub lease_id: crate::automation::contracts::LeaseId,
    /// Required operator reason label. It is not interpreted as a command or shell input.
    #[arg(long, value_name = "REASON")]
    pub reason: String,
}

#[cfg(feature = "unqualified-automation")]
#[derive(Debug, Args)]
pub struct McpArgs {
    #[command(subcommand)]
    pub command: McpCommand,
}

#[cfg(feature = "unqualified-automation")]
#[derive(Debug, Subcommand)]
pub enum McpCommand {
    /// Start the MCP protocol server over standard input/output.
    Serve(McpServeArgs),
}

#[cfg(feature = "unqualified-automation")]
#[derive(Debug, Args)]
pub struct McpServeArgs {
    /// Use standard input/output for the MCP transport.
    #[arg(long)]
    pub stdio: bool,
}

#[cfg(feature = "unqualified-automation")]
#[derive(Debug, Args)]
#[command(
    after_long_help = "Examples:\n  ctxlane service start\n  ctxlane service start --once\n  ctxlane service status\n  ctxlane service status --json\n  ctxlane service stop"
)]
pub struct ServiceArgs {
    #[command(subcommand)]
    pub command: ServiceCommand,
}

#[cfg(feature = "unqualified-automation")]
#[derive(Debug, Subcommand)]
pub enum ServiceCommand {
    /// Start the automation service.
    Start(ServiceStartArgs),
    /// Report the automation service status.
    Status(ServiceStatusArgs),
    /// Request the automation service to stop.
    Stop,
}

#[cfg(feature = "unqualified-automation")]
#[derive(Debug, Args)]
pub struct ServiceStartArgs {
    /// Exit after one connection is accepted, whether served or rejected.
    #[arg(long)]
    pub once: bool,
}

#[cfg(feature = "unqualified-automation")]
#[derive(Debug, Args)]
pub struct ServiceStatusArgs {
    /// Emit a stable JSON object instead of human-readable text.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct MigrateArgs {
    #[command(subcommand)]
    pub command: MigrateCommand,
}

#[derive(Debug, Subcommand)]
pub enum MigrateCommand {
    /// Inspect or copy the legacy aictx store without moving or deleting source data.
    Aictx(MigrateAictxArgs),
    /// Clean up or finalize an interrupted aictx-to-ctxlane migration.
    Recover(MigrateRecoverArgs),
}

#[derive(Debug, Args)]
#[command(
    after_long_help = "Examples:\n  ctxlane migrate aictx --dry-run\n  ctxlane migrate aictx\n  ctxlane --root /new/ctxlane migrate aictx --from-root /old/aictx"
)]
pub struct MigrateAictxArgs {
    /// Read the legacy aictx store from this absolute root.
    #[arg(long, value_name = "ABSOLUTE_PATH")]
    pub from_root: Option<PathBuf>,

    /// Validate and describe the copy without creating target files.
    #[arg(long)]
    pub dry_run: bool,
}

#[derive(Debug, Args)]
#[command(
    after_long_help = "Examples:\n  ctxlane migrate recover\n  ctxlane --root /new/ctxlane migrate recover --from-root /old/aictx"
)]
pub struct MigrateRecoverArgs {
    /// Read the legacy aictx store from this absolute root.
    #[arg(long, value_name = "ABSOLUTE_PATH")]
    pub from_root: Option<PathBuf>,
}

#[derive(Debug, Args)]
#[command(
    after_long_help = "Examples:\n  ctxlane init\n  ctxlane init --guided\n  ctxlane init --fresh\n  ctxlane init --guided --fresh\n\nGuided setup creates or reuses the Claude `personal` subscription-token profile, runs the official `claude setup-token` flow, and stores the pasted token in the OS keyring. On success, run:\n  ctxlane run --profile claude:personal claude -- -p \"explain this repository\""
)]
pub struct InitArgs {
    /// Set up the Claude `personal` subscription profile and credential in one guided flow.
    #[arg(long)]
    pub guided: bool,

    /// Allow a separate empty ctxlane store when legacy metadata is detected.
    #[arg(long)]
    pub fresh: bool,
}

#[derive(Debug, Args)]
pub struct ProfileArgs {
    #[command(subcommand)]
    pub command: ProfileCommand,
}

#[allow(clippy::large_enum_variant)]
#[derive(Debug, Subcommand)]
pub enum ProfileCommand {
    /// Add a provider profile with a validated authentication/billing combination.
    Add(ProfileAddArgs),
    /// Enable or disable the explicitly operator-managed automation policy.
    #[cfg(feature = "unqualified-automation")]
    Automation(ProfileAutomationArgs),
    /// List profiles without resolving or exposing credentials.
    List,
    /// Show one profile's non-secret metadata.
    Show {
        /// Provider profile ID, for example `claude:personal` or `codex:work`.
        profile: ProfileId,
        /// Include the operator-owned automation policy projection.
        #[arg(long)]
        automation: bool,
    },
    /// Remove metadata and detach managed vendor state. Does not revoke remotely.
    Remove {
        /// Provider profile ID, for example `claude:personal` or `codex:work`.
        profile: ProfileId,
        /// Also delete the wrapper-held OS-keyring credential.
        #[arg(long)]
        delete_secret: bool,
    },
}

#[cfg(feature = "unqualified-automation")]
#[derive(Debug, Args)]
#[command(
    after_long_help = "Examples:\n  ctxlane profile automation enable codex:ci --environment production --role implementer --caller-subject caller:controller --require-workload-identity\n  ctxlane profile automation disable codex:ci"
)]
pub struct ProfileAutomationArgs {
    #[command(subcommand)]
    pub command: ProfileAutomationCommand,
}

#[cfg(feature = "unqualified-automation")]
#[derive(Debug, Subcommand)]
pub enum ProfileAutomationCommand {
    /// Enable automation and optionally replace its bounded policy fields.
    Enable(ProfileAutomationEnableArgs),
    /// Disable automation while retaining the policy for a later re-enable.
    Disable(ProfileAutomationDisableArgs),
}

#[cfg(feature = "unqualified-automation")]
#[derive(Debug, Args)]
#[allow(clippy::struct_excessive_bools)]
pub struct ProfileAutomationEnableArgs {
    /// Provider profile to manage, for example `codex:ci`.
    pub profile: ProfileId,

    /// Allowed environment. Repeat to replace the existing environment set.
    #[arg(long = "environment", value_name = "NAME", num_args = 1..)]
    pub environments: Option<Vec<String>>,
    /// Allowed automation role. Repeat to replace the existing role set.
    #[arg(long = "role", value_name = "ROLE", num_args = 1..)]
    pub roles: Option<Vec<AutomationRole>>,
    /// Normalized caller subject (`caller:<id>`). Repeat to replace the existing set.
    #[arg(long = "caller-subject", value_name = "SUBJECT", num_args = 1..)]
    pub caller_subjects: Option<Vec<String>>,
    /// Maximum lease TTL in seconds (1-86400).
    #[arg(long, visible_alias = "ttl")]
    pub lease_ttl_seconds: Option<u32>,
    /// Maximum session lifetime in seconds (at least TTL, at most 604800).
    #[arg(long, visible_alias = "max-lifetime-seconds")]
    pub max_session_seconds: Option<u32>,
    /// Maximum concurrent leases (1-64).
    #[arg(long, visible_alias = "max-concurrency")]
    pub max_concurrent_leases: Option<u32>,
    /// Lease concurrency mode.
    #[arg(long, visible_alias = "mode")]
    pub concurrency_mode: Option<AutomationConcurrencyMode>,
    /// Required state shape when `--concurrency-mode shared` is selected.
    #[arg(long, visible_alias = "shared-state-isolation")]
    pub shared_state_isolation_requirement: Option<SharedStateIsolationRequirement>,
    /// Workload-identity requirement. `required` is the safe default.
    #[arg(long, value_name = "required|optional")]
    pub workload_identity: Option<WorkloadIdentityMode>,
    /// Explicitly retain the workload-identity requirement.
    #[arg(long, conflicts_with_all = ["no_require_workload_identity", "workload_identity"])]
    pub require_workload_identity: bool,
    /// Explicitly permit non-WIF authentication, subject to policy validation.
    #[arg(
        long = "no-require-workload-identity",
        visible_alias = "allow-static-auth",
        conflicts_with_all = ["require_workload_identity", "workload_identity"]
    )]
    pub no_require_workload_identity: bool,
    /// Acknowledge the narrow non-WIF exception required by non-local environments.
    #[arg(long)]
    pub acknowledge_authentication_exception: bool,
    /// Acknowledge the narrow local/pr-reviewer isolation exception.
    #[arg(long)]
    pub acknowledge_isolation_exception: bool,
}

#[cfg(feature = "unqualified-automation")]
#[derive(Debug, Args)]
pub struct ProfileAutomationDisableArgs {
    /// Provider profile to manage, for example `codex:ci`.
    pub profile: ProfileId,
}

#[cfg(feature = "unqualified-automation")]
#[derive(Clone, Copy, Debug, ValueEnum)]
#[value(rename_all = "kebab-case")]
pub enum WorkloadIdentityMode {
    Required,
    Optional,
}

#[derive(Debug, Args)]
#[command(
    after_long_help = "Examples:\n  ctxlane profile add claude personal --auth subscription\n  ctxlane profile add codex work --auth subscription\n  ctxlane profile add claude ci --auth wif --organization-id org_123 --federation-rule-id rule_123 --service-account-id svc_123 --identity-token-file /run/secrets/anthropic.jwt\n  ctxlane profile add codex factory --auth wif --federation-rule-id idpm_rule --identity-token-file /run/secrets/openai.jwt --workspace chatgpt-workspace:factory --principal service-account:factory --environment production --minimum-codex-version 0.148.0"
)]
pub struct ProfileAddArgs {
    /// Vendor that owns the profile: `claude` or `codex`.
    #[arg(value_enum)]
    pub provider: Provider,
    /// Short local name used in the profile ID, for example `personal` or `work`.
    pub name: Name,

    /// Authentication mechanism. Use `subscription` for either subscription provider.
    #[arg(long, value_enum)]
    pub auth: AuthArg,

    /// OS-keyring reference in the form `keyring://service/account`.
    #[arg(long)]
    pub secret_ref: Option<String>,

    /// Display-only account label (for example an email); masked in normal status output.
    #[arg(long)]
    pub account: Option<String>,

    /// Expected Claude organization label or ID.
    #[arg(long)]
    pub organization: Option<String>,

    /// Expected Codex/ChatGPT workspace ID, or optional Anthropic WIF workspace ID.
    #[arg(long)]
    pub workspace: Option<String>,

    /// Anthropic WIF organization ID.
    #[arg(long)]
    pub organization_id: Option<String>,

    /// Provider WIF federation rule ID.
    #[arg(long)]
    pub federation_rule_id: Option<String>,

    /// Anthropic WIF service account ID.
    #[arg(long)]
    pub service_account_id: Option<String>,

    /// File populated by the upstream identity provider with an OIDC identity token.
    #[arg(long)]
    pub identity_token_file: Option<PathBuf>,

    /// Expected normalized Codex WIF principal (`user:...` or `service-account:...`).
    #[arg(long)]
    pub principal: Option<String>,

    /// Environment allowed to use a Codex WIF profile. Repeat for multiple values.
    #[arg(long = "environment", value_name = "NAME")]
    pub environments: Vec<String>,

    /// Required Codex WIF workload label in `KEY=VALUE` form. Repeat as needed.
    #[arg(long = "workload-label", value_name = "KEY=VALUE")]
    pub workload_labels: Vec<String>,

    /// Optional non-authoritative Codex workload-context instance ID.
    #[arg(long)]
    pub workload_instance_id: Option<String>,

    /// Optional non-authoritative Codex workload-context display name.
    #[arg(long, requires = "workload_instance_id")]
    pub workload_display_name: Option<String>,

    /// Optional non-authoritative Codex context label in `KEY=VALUE` form.
    #[arg(
        long = "workload-context-label",
        value_name = "KEY=VALUE",
        requires = "workload_instance_id"
    )]
    pub workload_context_labels: Vec<String>,

    /// Minimum qualified Codex CLI version in canonical `x.y.z` form.
    #[arg(long)]
    pub minimum_codex_version: Option<String>,

    /// Codex's vendor-owned credential storage policy inside the isolated `CODEX_HOME`.
    #[arg(long, value_enum, default_value_t)]
    pub codex_credential_store: CodexCredentialStore,
}

#[derive(Debug, Args)]
pub struct ContextArgs {
    #[command(subcommand)]
    pub command: ContextCommand,
}

#[derive(Debug, Subcommand)]
pub enum ContextCommand {
    /// Add a context mapping to one or both provider profiles.
    #[command(
        after_long_help = "Examples:\n  ctxlane context add personal --claude claude:personal\n  ctxlane context add work --claude claude:work --codex codex:work"
    )]
    Add {
        /// Short local context name, for example `personal` or `work`.
        name: Name,
        /// Claude profile selected by this context.
        #[arg(long, value_name = "PROFILE")]
        claude: Option<ProfileId>,
        /// Codex profile selected by this context.
        #[arg(long, value_name = "PROFILE")]
        codex: Option<ProfileId>,
    },
    /// List contexts.
    List,
    /// Show one context.
    Show {
        /// Context name to inspect.
        name: Name,
    },
    /// Remove a context that is not active or referenced by bindings.
    Remove {
        /// Context name to remove.
        name: Name,
    },
}

#[derive(Debug, Args)]
#[command(after_long_help = "Examples:\n  ctxlane use work\n  ctxlane use work --yes")]
pub struct UseArgs {
    /// Configured context to make globally active.
    pub context: Name,
    /// Confirm an account-profile change without an interactive prompt.
    #[arg(long, short = 'y')]
    pub yes: bool,
}

#[derive(Debug, Args)]
#[command(
    after_long_help = "Examples:\n  ctxlane login claude:personal --generate\n  ctxlane login codex:work\n  ctxlane login codex:work --device"
)]
pub struct LoginArgs {
    /// Provider profile ID, for example `claude:personal` or `codex:work`.
    pub profile: ProfileId,
    /// Use Codex's official device authorization flow.
    #[arg(long)]
    pub device: bool,
    /// Run `claude setup-token` before securely prompting for the resulting token.
    #[arg(long)]
    pub generate: bool,
    /// Explicitly assert that the current CI/automation runner is private and trusted.
    #[arg(long)]
    pub trusted_runner: bool,
}

#[derive(Debug, Args)]
pub struct LogoutArgs {
    /// Provider profile ID, for example `claude:personal` or `codex:work`.
    pub profile: ProfileId,
}

#[derive(Debug, Args)]
#[command(
    after_long_help = "Examples:\n  ctxlane run claude -- -p \"explain this repository\"\n  ctxlane run codex -- exec \"run the tests\"\n  ctxlane run --profile codex:work codex -- exec \"review this change\""
)]
pub struct RunArgs {
    /// Resolve this context for one invocation without changing active state.
    #[arg(long, conflicts_with = "profile")]
    pub context: Option<Name>,
    /// Run one explicit provider profile, bypassing context resolution.
    #[arg(long, conflicts_with = "context")]
    pub profile: Option<ProfileId>,
    /// Explicitly assert that the current CI/automation runner is private and trusted.
    #[arg(long)]
    pub trusted_runner: bool,
    /// Official vendor CLI to run with the selected profile.
    #[arg(value_enum)]
    pub provider: Provider,
    /// Accepted arguments forwarded unchanged to the official vendor executable.
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    pub args: Vec<OsString>,
}

#[cfg(feature = "unqualified-automation")]
#[derive(Debug, Args)]
#[command(
    after_long_help = "Example:\n  ctxlane exec --lease lease_01ARZ3NDEKTSV4RRFFQ69G5FAV --generation 7"
)]
pub struct ExecArgs {
    /// Existing automation lease to execute.
    #[arg(long, value_name = "LEASE_ID")]
    pub(crate) lease: crate::automation::contracts::LeaseId,
    /// Service-clock generation observed when the lease was issued.
    #[arg(long, value_name = "GENERATION")]
    pub(crate) generation: u64,
    /// Bounded arguments for the fixed harness protocol. These are parsed and
    /// validated by the service; they are never treated as a shell command or
    /// forwarded to a vendor executable by the standalone CLI.
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    pub(crate) approved_harness_args: Vec<OsString>,
}

#[derive(Debug, Args)]
pub struct StatusArgs {
    /// Inspect this context without changing active state.
    #[arg(long)]
    pub context: Option<Name>,
    /// Include state paths, masked identity pins, and credential availability.
    #[arg(long)]
    pub verbose: bool,
}

#[derive(Debug, Args)]
#[command(after_long_help = "Examples:\n  ctxlane bind . personal\n  ctxlane bindings")]
pub struct BindArgs {
    /// Existing directory whose tree should use this context.
    pub path: PathBuf,
    /// Configured context selected inside the directory tree.
    pub context: Name,
}

#[derive(Debug, Args)]
#[command(after_long_help = "Example:\n  ctxlane unbind .")]
pub struct UnbindArgs {
    /// Directory path whose binding should be removed; it may no longer exist.
    pub path: PathBuf,
}

#[derive(Debug, Args)]
#[command(
    after_long_help = "Examples:\n  ctxlane doctor --provider claude\n  ctxlane doctor --provider codex --json"
)]
pub struct DoctorArgs {
    /// Limit vendor binary, settings, and profile checks to one provider.
    #[arg(long, value_enum)]
    pub provider: Option<Provider>,
    /// Emit a stable JSON report for support bundles and automation.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct CredentialArgs {
    #[command(subcommand)]
    pub command: CredentialCommand,
}

#[derive(Debug, Subcommand)]
pub enum CredentialCommand {
    /// Check one profile or every profile without printing secret values.
    #[command(
        after_long_help = "Examples:\n  ctxlane credential check claude:personal\n  ctxlane credential check --all"
    )]
    Check {
        /// Provider profile ID to check, for example `claude:personal`.
        profile: Option<ProfileId>,
        /// Check every configured profile.
        #[arg(long, conflicts_with = "profile")]
        all: bool,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
#[clap(rename_all = "lower")]
pub enum Shell {
    Bash,
    Zsh,
    Fish,
    Powershell,
}

#[derive(Debug, Args)]
pub struct EnvArgs {
    /// Resolve this context instead of the current directory selection.
    #[arg(long)]
    pub context: Option<Name>,
    /// Shell syntax to emit.
    #[arg(long, value_enum)]
    pub shell: Shell,
}

#[derive(Debug, Args)]
pub struct ShellInitArgs {
    /// Shell whose forwarding functions should be generated.
    #[arg(value_enum)]
    pub shell: Shell,
}

#[derive(Debug, Args)]
pub struct CompletionsArgs {
    /// Shell whose static completion definitions should be generated.
    #[arg(value_enum)]
    pub shell: clap_complete::Shell,
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    use super::*;

    #[test]
    fn command_definition_is_consistent() {
        Cli::command().debug_assert();
    }

    #[test]
    fn run_preserves_hostile_arguments_as_values() {
        let cli = Cli::try_parse_from([
            "ctxlane",
            "run",
            "claude",
            "--",
            "$(touch /tmp/nope)",
            "semi;colon",
            "two words",
        ])
        .unwrap_or_else(|error| panic!("valid CLI: {error}"));
        let Some(Command::Run(run)) = cli.command else {
            panic!("expected run command");
        };
        assert_eq!(run.args.len(), 3);
        assert_eq!(run.args[0], "$(touch /tmp/nope)");
    }

    #[cfg(feature = "unqualified-automation")]
    #[test]
    fn exec_requires_lease_and_generation_and_keeps_harness_args_bounded() {
        let cli = Cli::try_parse_from([
            "ctxlane",
            "exec",
            "--lease",
            "lease_01ARZ3NDEKTSV4RRFFQ69G5FAV",
            "--generation",
            "7",
            "--",
            "--session",
            "fixed",
        ])
        .unwrap_or_else(|error| panic!("valid exec CLI: {error}"));
        let Some(Command::Exec(exec)) = cli.command else {
            panic!("expected exec command");
        };
        assert_eq!(exec.lease.as_str(), "lease_01ARZ3NDEKTSV4RRFFQ69G5FAV");
        assert_eq!(exec.generation, 7);
        assert_eq!(exec.approved_harness_args.len(), 2);
    }

    #[test]
    fn no_subcommand_selects_interactive_mode() {
        let cli = Cli::try_parse_from(["ctxlane"])
            .unwrap_or_else(|error| panic!("interactive CLI should parse: {error}"));
        assert!(cli.command.is_none());
    }

    #[test]
    fn automation_status_is_explicit_and_supports_json() {
        let cli = Cli::try_parse_from(["ctxlane", "automation", "status", "--json"])
            .unwrap_or_else(|error| panic!("automation status should parse: {error}"));
        let Some(Command::Automation(args)) = cli.command else {
            panic!("expected automation command");
        };
        let AutomationCommand::Status(status) = args.command else {
            panic!("expected automation status");
        };
        assert!(status.json);
    }

    #[test]
    fn automation_doctor_parses_with_optional_profile_and_json() {
        let cli = Cli::try_parse_from([
            "ctxlane",
            "automation",
            "doctor",
            "--profile",
            "codex:automation-production",
            "--json",
        ])
        .unwrap_or_else(|error| panic!("automation doctor should parse: {error}"));
        let Some(Command::Automation(args)) = cli.command else {
            panic!("expected automation command");
        };
        let AutomationCommand::Doctor(doctor) = args.command else {
            panic!("expected automation doctor");
        };
        assert_eq!(
            doctor.profile.map(|profile| profile.to_string()),
            Some("codex:automation-production".to_owned())
        );
        assert!(doctor.json);
    }

    #[test]
    fn profile_show_can_request_the_non_secret_automation_projection() {
        let cli = Cli::try_parse_from([
            "ctxlane",
            "profile",
            "show",
            "codex:automation-production",
            "--automation",
        ])
        .unwrap_or_else(|error| panic!("profile show should parse: {error}"));
        let Some(Command::Profile(args)) = cli.command else {
            panic!("expected profile command");
        };
        let ProfileCommand::Show {
            profile,
            automation,
        } = args.command
        else {
            panic!("expected profile show");
        };
        assert_eq!(profile.to_string(), "codex:automation-production");
        assert!(automation);
    }

    #[cfg(feature = "unqualified-automation")]
    #[test]
    fn mcp_serve_parses_with_stdio_flag() {
        let cli = Cli::try_parse_from(["ctxlane", "mcp", "serve", "--stdio"])
            .unwrap_or_else(|error| panic!("mcp serve should parse: {error}"));
        let Some(Command::Mcp(args)) = cli.command else {
            panic!("expected mcp command");
        };
        let McpCommand::Serve(serve) = args.command;
        assert!(serve.stdio);
    }

    #[cfg(feature = "unqualified-automation")]
    #[test]
    fn service_start_parses_with_once_flag() {
        let cli = Cli::try_parse_from(["ctxlane", "service", "start", "--once"])
            .unwrap_or_else(|error| panic!("service start should parse: {error}"));
        let Some(Command::Service(args)) = cli.command else {
            panic!("expected service command");
        };
        let ServiceCommand::Start(start) = args.command else {
            panic!("expected service start");
        };
        assert!(start.once);
    }

    #[cfg(feature = "unqualified-automation")]
    #[test]
    fn service_status_parses_with_json_flag() {
        let cli = Cli::try_parse_from(["ctxlane", "service", "status", "--json"])
            .unwrap_or_else(|error| panic!("service status should parse: {error}"));
        let Some(Command::Service(args)) = cli.command else {
            panic!("expected service command");
        };
        let ServiceCommand::Status(status) = args.command else {
            panic!("expected service status");
        };
        assert!(status.json);
    }

    #[cfg(feature = "unqualified-automation")]
    #[test]
    fn profile_automation_enable_parses_bounded_policy_flags() {
        let cli = Cli::try_parse_from([
            "ctxlane",
            "profile",
            "automation",
            "enable",
            "codex:ci",
            "--environment",
            "production",
            "--role",
            "implementer",
            "--caller-subject",
            "caller:controller",
            "--lease-ttl-seconds",
            "300",
            "--max-session-seconds",
            "900",
            "--max-concurrent-leases",
            "2",
            "--concurrency-mode",
            "shared",
            "--shared-state-isolation-requirement",
            "per-lease-isolated",
            "--workload-identity",
            "required",
        ])
        .unwrap_or_else(|error| panic!("automation policy CLI should parse: {error}"));
        let Some(Command::Profile(args)) = cli.command else {
            panic!("expected profile command");
        };
        let ProfileCommand::Automation(automation) = args.command else {
            panic!("expected profile automation command");
        };
        let ProfileAutomationCommand::Enable(enable) = automation.command else {
            panic!("expected profile automation enable command");
        };
        assert_eq!(enable.profile.to_string(), "codex:ci");
        assert_eq!(
            enable.environments.as_deref(),
            Some([String::from("production")].as_slice())
        );
        assert_eq!(enable.roles, Some(vec![AutomationRole::Implementer]));
        assert_eq!(enable.lease_ttl_seconds, Some(300));
        assert_eq!(enable.max_session_seconds, Some(900));
        assert_eq!(enable.max_concurrent_leases, Some(2));
        assert_eq!(
            enable.concurrency_mode,
            Some(AutomationConcurrencyMode::Shared)
        );
        assert_eq!(
            enable.shared_state_isolation_requirement,
            Some(SharedStateIsolationRequirement::PerLeaseIsolated)
        );
        assert!(matches!(
            enable.workload_identity,
            Some(WorkloadIdentityMode::Required)
        ));
    }

    #[cfg(feature = "unqualified-automation")]
    #[test]
    fn leases_commands_require_explicit_read_only_or_refusal_inputs() {
        let cli = Cli::try_parse_from([
            "ctxlane",
            "leases",
            "inspect",
            "lease_01ARZ3NDEKTSV4RRFFQ69G5FAV",
            "--json",
        ])
        .unwrap_or_else(|error| panic!("lease inspect should parse: {error}"));
        let Some(Command::Leases(args)) = cli.command else {
            panic!("expected leases command");
        };
        let LeasesCommand::Inspect(inspect) = args.command else {
            panic!("expected lease inspect command");
        };
        assert!(inspect.json);

        let cli = Cli::try_parse_from([
            "ctxlane",
            "leases",
            "revoke",
            "lease_01ARZ3NDEKTSV4RRFFQ69G5FAV",
            "--reason",
            "operator-revoked",
        ])
        .unwrap_or_else(|error| panic!("lease revoke should parse: {error}"));
        let Some(Command::Leases(args)) = cli.command else {
            panic!("expected leases command");
        };
        let LeasesCommand::Revoke(revoke) = args.command else {
            panic!("expected lease revoke command");
        };
        assert_eq!(revoke.reason, "operator-revoked");
    }

    #[cfg(feature = "unqualified-automation")]
    #[test]
    fn service_stop_parses() {
        let cli = Cli::try_parse_from(["ctxlane", "service", "stop"])
            .unwrap_or_else(|error| panic!("service stop should parse: {error}"));
        let Some(Command::Service(args)) = cli.command else {
            panic!("expected service command");
        };
        matches!(args.command, ServiceCommand::Stop);
    }
}
