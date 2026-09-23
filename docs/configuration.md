# Configuration

`ctxlane` keeps four things apart: versioned metadata, mutable selection state, vendor state, and credentials.

## Location discovery

By default, `ctxlane` uses the platform's standard application directories for the `dev.Cloudsail.ctxlane` application identity. The exact paths depend on your operating system and user environment; none of them are hard-coded.

The v0.1 application identity used different platform directories, and `ctxlane` never imports them during ordinary startup. To bring that data over, use the explicit commands in [Migration from v0.1](migration-from-v0.1.md). To start clean instead, run `ctxlane init --fresh` to create an unrelated target store.

The global `--root <ABSOLUTE_PATH>` option moves the whole layout under `config/`, `data/`, and `state/` in that directory. This is handy for isolated tests and short-lived automation. Roots inside a repository are rejected. Put the directory in user-owned or runner-temporary storage, and never commit its metadata. This is a command-line option on purpose: we don't treat inherited environment variables as a trusted way to control `ctxlane`.

On Unix, directories must belong to the current user and be closed to group and other users (mode `0700`). Sensitive files must be regular files, not symlinks, owned by the current user, with mode `0600` or stricter. A parent chain that contains a symlink or a writable ancestor is rejected. Missing sensitive directories are created one path component at a time. Writes are atomic, and they're coordinated by per-file locks plus a cross-file `state/metadata.lock`. On Windows, `ctxlane` relies on user-profile storage and the platform's ACL semantics, so check those in your target environment.

## Metadata and state

`config.toml` contains no secret values. It stores:

- configuration schema version and an immutable installation UID;
- the default context;
- settings and trusted executable paths;
- profile metadata, immutable profile UIDs, default-disabled automation policy, and OS-keyring references;
- retired profile UIDs that must not be reused;
- contexts and canonical directory bindings.

`state.toml` has its own schema and holds the active context. `ctxlane use` changes only this file.

Unknown fields are rejected. The configuration schema is currently version `2`, and the mutable-state schema is still version `1`. When a coordinated normal metadata load or update finds a valid version-1 `config.toml`, it upgrades the file in place. The upgrade does three things:

- generates one installation UID;
- derives stable profile UIDs from that installation UID, the provider, and each immutable managed state leaf identity;
- adds `eligible = false` automation policies.

Reads that are only for diagnostics may validate an in-memory projection without writing it. Any other configuration version is refused. This internal schema upgrade has nothing to do with the explicit v0.1 application-store migration described above.

The installation UID identifies this metadata store. Don't edit it, and don't copy it to make another installation. Each profile UID identifies one profile's lifecycle, separately from its renameable `claude:name` or `codex:name` key. These identifiers aren't secret, but changing or reusing them breaks lifecycle identity.

The normal CLI, the terminal dashboard, and local account switching all stand on their own. They don't start or need an automation service, controller, MCP server, ASF, or Runmill.

The terminal dashboard (plain `ctxlane` with no subcommand) reads the same validated `config.toml` and `state.toml`. Moving around its lists doesn't write metadata, touch the OS keyring, or contact a vendor. Activating a context updates `state.toml` through the same metadata lock and the same fresh billing-policy check that `ctxlane use` goes through.

The dashboard's Add, Edit, Rename, and Remove forms write through the normal metadata locks and validation. They only change metadata. They never read or delete an OS-keyring credential, and they never start Claude Code or Codex. Authentication and vendor work stay in `ctxlane login`, `ctxlane logout`, and `ctxlane run`.

Here's an example of a generated configuration. In a real file the paths are absolute. Manage them through CLI commands whenever you can.

```toml
version = 2
installation_uid = "installation_01ARZ3NDEKTSV4RRFFQ69G5FAV"
default_context = "personal"

[settings]
require_billing_confirmation_on_change = true
show_run_banner = true
telemetry = false

[binaries]
claude = "/trusted/path/to/claude"
codex = "/trusted/path/to/codex"

[profiles."claude:personal"]
provider = "claude"
profile_uid = "profile_2DHQ0SEENBW9RM5FEH3HB0GTZ6"
billing_domain = "claude-subscription"
auth = "subscription-token"
state_dir = "/absolute/private/data/vendor-state/claude/p-00000000000000000000000000000001-00000001-0000000000000001"
secret_ref = "keyring://ctxlane/claude-personal-<generation>"

[profiles."claude:personal".automation]
eligible = false
environments = []
roles = []
caller_subjects = []
lease_ttl_seconds = 900
max_session_seconds = 14400
max_concurrent_leases = 1
concurrency_mode = "exclusive"
require_workload_identity = true
authentication_exception_acknowledged = false
isolation_exception_acknowledged = false

[profiles."codex:personal"]
provider = "codex"
profile_uid = "profile_1RJ7CPSH1B5NMFCRNA6A9AC0ZW"
billing_domain = "chatgpt-subscription"
auth = "chatgpt-oauth"
state_dir = "/absolute/private/data/vendor-state/codex/p-00000000000000000000000000000002-00000001-0000000000000002"
credential_store = "file"
trusted_runners_only = false

[profiles."codex:personal".automation]
eligible = false
environments = []
roles = []
caller_subjects = []
lease_ttl_seconds = 900
max_session_seconds = 14400
max_concurrent_leases = 1
concurrency_mode = "exclusive"
require_workload_identity = true
authentication_exception_acknowledged = false
isolation_exception_acknowledged = false

[contexts.personal]
claude = "claude:personal"
codex = "codex:personal"

[[bindings]]
path = "/home/example/src/personal"
context = "personal"
```

Don't paste this example in as-is. Provider/auth/billing combinations, state paths, references, and context links are all validated together, so they have to agree with each other.

## Settings

- `require_billing_confirmation_on_change`: when `true`, changing any exact provider-profile selection needs confirmation at the terminal or `ctxlane use --yes`. That applies even when both profiles share a billing domain. The setting keeps its legacy name when a version-1 configuration is upgraded.
- `show_run_banner`: prints the selected context/profile/auth/billing/source before a run, unless you pass the global `--quiet`.
- `telemetry`: must stay `false`. There is no telemetry implementation, and validation rejects `true`.

## Executables and overrides

On a fresh initialization, `ctxlane` tries to pin the `claude` and `codex` executables it finds to absolute paths. The configuration accepts either an absolute path or a bare executable name. At run time, any executable that resolves to somewhere inside the current repository is rejected, and so is one that resolves back to `ctxlane` itself.

You can override them for a single command with these global options. Both take an absolute path:

- `--claude-bin <ABSOLUTE_PATH>`
- `--codex-bin <ABSOLUTE_PATH>`

There's no environment variable for overriding executables. An override has to resolve to a regular, trusted executable outside the current Git worktree. On Unix it also needs a trusted owner and an ancestor chain that isn't writable. The child's `PATH` is filtered down to absolute, existing, trusted directories outside the current repository. That stops an `/usr/bin/env` shebang from picking up an interpreter that lives in the repository. Run `ctxlane doctor` after upgrades or path changes.

## OS keyring

```bash
ctxlane init --guided
```

Guided setup needs terminal input and output. It initializes the layout, creates the `claude:personal` subscription-token profile (or reuses it if it's compatible), runs the official `claude setup-token`, and stores the pasted token in the native OS keyring. It doesn't create or change a context. If a wrapper-held credential already exists, it's replaced only after you confirm, and that local replacement doesn't revoke the old remote token. For other authentication modes or profile names, use the separate `init`, `profile add`, and `login` commands.

If you don't give an explicit reference, the profile gets a `keyring://ctxlane/...` account that is specific to its generation. That way, recreating a removed profile can't quietly reconnect to an old wrapper-held secret. Explicit migration keeps existing `keyring://aictx/...` references, so they still point at the same OS-keyring item. It never reads or copies the secret value. Login writes through the native keyring library. Native stores may show an unlock or consent prompt, so in `--non-interactive` mode keyring reads and writes fail closed.

Static secret values can be at most 1 MiB and must be non-empty UTF-8. You enter them through a hidden terminal prompt or standard input, and they're stored in the native OS keyring. For a Claude setup token, paste the raw token with no shell syntax or label. The prompt normalizes line wrapping and ASCII indentation, but it rejects blank, ambiguous, or unsupported input before storing anything. Pasted text is treated as data and is never executed. There is no ordinary command-line flag that takes a secret value.

## Profiles

Profile IDs always look like `claude:name` or `codex:name`. They're display names, and you can rename them. Each profile also gets an immutable `profile_uid` and its own absolute, mutable state directory. No two profiles can share a UID or a state directory. The last component of the directory path is private implementation state and doesn't have to match the profile name.

The dashboard can add profiles for the ordinary supported authentication modes and for Claude WIF. Codex WIF enrollment is more specialized and is CLI-only: the dashboard can't enroll it or edit its authority fields. Profile Edit changes only non-secret identity hints and, for Codex, the credential-store policy. It doesn't change the provider, authentication mode, private state directory, or secret reference. Leaving an Edit field empty keeps the existing hint; entering `-` clears it.

Profile Rename changes the profile ID and updates every context that refers to it. The profile UID, the existing private state directory, and `secret_ref` stay the same. So after a rename, the lifecycle identity, the isolated vendor login state, and the wrapper-held keyring reference are all still attached to the same local account.

Removing a profile from the dashboard doesn't read or delete the keyring item. It removes the profile metadata (which no context may still reference), records the immutable profile UID as retired, and leaves the immutable managed vendor directory detached at the same path. Neither the UID nor the directory gets reused automatically. Be aware that the directory can still hold credentials owned by the vendor. `ctxlane` doesn't clean up orphaned directories for you. You can't tell configured state from detached state by the name of a private `p-*` directory, so never delete one based on its name alone. First check that no configured profile references that exact path.

If you also want to delete a wrapper-held keyring credential, use `profile remove --delete-secret` from the CLI. If the keyring cleanup fails, `ctxlane` tries to restore the profile metadata. If that rollback works, the profile stays configured. If the rollback fails too, the command reports both failures, and the metadata may already be gone. Removing a profile locally never revokes remote credentials.

Every new or upgraded profile has an `automation` policy. The default is deliberately locked down: ineligible, with empty scopes, exclusive, and limited to one prospective lease. The policy is metadata that the operator owns, and not much more than that. The explicit Linux-only `service` boundary is an unqualified integration surface. The local `profile automation enable|disable` command only edits the policy, within fixed bounds. We don't ship a production-qualified automation MCP server, provider harness, or controller runtime.

The distributed default binary leaves out both of those command surfaces. You only get them in a source build with the non-default `unqualified-automation` Cargo feature. Editing `eligible` by hand doesn't create or authorize an automation runtime, and the policy doesn't make ordinary interactive CLI or TUI use depend on one. `doctor` shows you the local policy: it reports disabled or eligible status, with environment, role, and caller scopes reduced to counts. It warns when either the authentication or the isolation exception is acknowledged. These fields describe configuration. They don't say anything about lease readiness.

The set of valid authentication/billing combinations is fixed. When you create a profile, `--auth subscription` is the provider-neutral spelling for both vendors. The older spellings `subscription-token` and `chatgpt-oauth` still work, as described in the command reference. Saved profiles always use the vendor-native values shown in this table.

| Provider/auth | Required metadata | Static secret |
| --- | --- | --- |
| Claude `subscription-token` | optional `--account`, `--organization` | yes |
| Claude `api-key` | optional `--account`, `--organization` | yes |
| Claude `wif` | `--organization-id`, `--federation-rule-id`, `--service-account-id`, `--identity-token-file`; optional `--workspace` | no |
| Codex `chatgpt-oauth` | optional `--workspace`; optional credential-store policy | no, vendor-managed |
| Codex `api-key` | optional `--account`; optional credential-store policy | yes; also materialized through official Codex login |
| Codex `access-token` | required `--workspace`; optional `--account`; optional credential-store policy | yes; also materialized through official Codex login |
| Codex `wif` | `--federation-rule-id`, `--identity-token-file`, normalized `--workspace` and `--principal`, one or more `--environment`, and `--minimum-codex-version`; optional workload labels and structured context | no; enrollment only, while login/run are unavailable and logout refuses the external identity source |

For Claude WIF, the CLI makes the identity-token path absolute. When the file is used, it must be a private regular file. `ctxlane` sets the selector environment variables that Anthropic documents for the official client. It doesn't do the token exchange itself.

The v2 profile model validates a closed Codex WIF record, and CLI `profile add` saves it. The record contains:

- a federation-rule ID;
- an identity-token-file path that is syntactically absolute;
- the expected workspace and principal references;
- allowed environments and workload labels;
- optional structured workload context;
- a minimum Codex version.

Loading the model and config is deliberately pure. It doesn't stat the configured path or prove that the path is still outside a Git worktree. CLI enrollment does its own check of whether the supplied path sits inside a Git worktree, without opening the token file. Explicit credential diagnostics, and the qualified Claude WIF runtime, repeat the repository-location and private-file checks right before they use the file.

The dashboard doesn't offer this enrollment form or edit its authority fields. Codex WIF enrollment only lays down configuration. It doesn't exchange tokens, authenticate Codex, or prove that the declared Codex version is installed and qualified. Until native runtime qualification is implemented, `login`, `logout`, and `run` refuse an enrolled Codex WIF profile. They refuse before inspecting anything on disk based on the token path, before preparing vendor state, and before launching a process. An explicit `credential check` can only tell you whether the identity-token file is available. `doctor` doesn't probe the Codex WIF token path at all; it reports the native runtime as unqualified.

For Claude static credentials, `claude auth status --json` checks the local authentication route and any configured organization evidence. It doesn't make a model request. Treat the first successful model request as the check that the credential works remotely. Neither the local status nor a single request tells you anything about future expiry or revocation.

For Codex, `ctxlane` manages these values in the profile's isolated `config.toml`:

- `forced_login_method = "api"` for API keys, otherwise `"chatgpt"`;
- `cli_auth_credentials_store` from the profile;
- `forced_chatgpt_workspace_id` when configured.
- a wrapper-owned `shell_environment_policy` with `inherit = "core"` and default secret exclusions enabled.

Before a run, Codex API keys and access tokens go through the official stdin login flow. As a result, Codex caches its own second copy, stored according to `cli_auth_credentials_store`. In `file` mode that copy sits in plaintext inside the owner-only isolated `CODEX_HOME`. `keyring` and `auto` are supported too, but how they store and isolate the credential is up to Codex and the operating system. The static credential is not placed in the main Codex child environment. Treat both configured and detached Codex state as material that holds credentials.

## Contexts and bindings

The first context you create becomes the default. A context needs at least one provider, and it can only reference existing profiles for that provider. Context Edit in the dashboard changes the provider selections. You can't rename the active context, so switch to another one first. Once that's done, Context Rename updates the context key, the default selection if it pointed at this context, and every binding that uses the old name.

Bindings are canonical absolute directories, and the nearest ancestor binding wins. They live in global metadata and are set through `ctxlane bind` or the dashboard. Repository configuration can't pick a secret reference, executable, or command. Binding Edit in the dashboard can replace the path, the context, or both, but the new path must exist. Removal matches the saved path directly, so you can still remove a binding after its directory has been deleted.

## Child environment policy

`ctxlane run` clears the child environment and rebuilds it from inherited variables plus the selected profile. Before adding the inputs it chose, it strips out:

- current and legacy wrapper selectors;
- vendor-prefixed variables;
- profile/home selectors;
- controls for injecting a process loader or interpreter;
- proxy and custom CA controls;
- unsafe `PATH` entries.

Claude gets its selected authentication input, plus subprocess scrubbing. Codex static credentials go in through the official stdin login and never appear in the main child environment. If you need corporate routing, configure it in a trusted system or vendor installation. Arbitrary inherited proxy or CA overrides are intentionally unsupported in `0.3.0`.

The child inherits stdio, and forwarded arguments stay an argument vector. No shell ever parses them. The vendor's exit code comes back to you, and on Unix a signal maps to the usual `128 + signal`.

Starting from the current directory and walking up to the Git or home boundary, `ctxlane` inspects:

- Claude project settings (`.claude/settings*.json`, `.mcp.json`);
- agent/skill/command entrypoint frontmatter and project plugin manifests;
- Codex project settings (`.codex/config.toml`) and `.codex/hooks.json`.

It refuses credential or endpoint overrides, executable loaders, and repository command hooks that run at startup. It also checks profile-local settings for competing credential and routing configuration.

There's a gap here you should know about. Later in an interactive session, after Claude reads or edits a nested file, it can discover a `.claude` definition further down the tree. `ctxlane` blocks `--add-dir` and forces Claude's documented subprocess credential scrubbing. It does not recursively freeze or pre-scan an entire repository that keeps changing. Treat those later discoveries as a remaining risk that repository code gets executed. Passing startup validation is not, by itself, a reason to allow untrusted tool use.
