# ctxlane

**Use the right AI coding account, every time.**

`ctxlane` switches and isolates personal, work, and CI accounts for Claude Code and Codex.

The model is small. A profile is one Claude or Codex account, or one way of authenticating to it, and every profile gets its own vendor state directory. A context groups profiles so you can switch both tools at once, or bind that choice to a project directory.

When it launches a vendor CLI, `ctxlane` removes known competing selectors and refuses any inspected repository setting that could change the selected route. Static secrets that the wrapper manages stay in the native OS credential store, not in repository files or shell configuration. Login and model traffic still go through the official vendor CLIs. `ctxlane` doesn't add an API proxy or a remote credential service.

The everyday parts (the CLI, the terminal dashboard, and local account switching) stand on their own. They don't start or need an automation service, controller, MCP server, lease store, or automation-authority file, and they don't depend on ASF or Runmill.

## Quick start

```bash
brew install mikigraf/tap/ctxlane
```

> Used version 0.1? Follow [Migration from v0.1](docs/migration-from-v0.1.md) before setup. `ctxlane` does not import the old local store automatically.

You also need at least one supported vendor CLI: [Claude Code](https://code.claude.com/docs/en/quickstart) or [Codex CLI](https://developers.openai.com/codex/cli/).

### Claude Code

```bash
ctxlane init --guided
ctxlane run --profile claude:personal claude -- \
  -p "explain this repository"
```

The guided setup initializes `ctxlane`, creates `claude:personal` (or reuses it), and runs the official `claude setup-token` flow. It accepts wrapped paste input safely and stores the token in the native OS credential store.

### Codex

```bash
ctxlane init
ctxlane profile add codex personal --auth subscription
ctxlane login codex:personal
ctxlane run --profile codex:personal codex -- \
  exec "explain this repository"
```

`ctxlane login` opens Codex's official ChatGPT OAuth flow.

## Add subscription profiles manually

If you create profiles by hand, both providers take the same neutral option:

```bash
ctxlane profile add claude personal --auth subscription
ctxlane profile add codex personal --auth subscription
```

Codex also accepts a compatibility spelling in place of the second command. Both save the same `chatgpt-oauth` mode:

```bash
ctxlane profile add codex personal --auth subscription-token
```

## Use Claude Code and Codex together

Once both account profiles exist, create a context that ties them together:

```bash
ctxlane context add personal \
  --claude claude:personal \
  --codex codex:personal
ctxlane use personal

ctxlane run claude -- -p "explain this repository"
ctxlane run codex -- exec "run the tests"
```

With a context active, you can drop `--profile` from each run.

Run `ctxlane` with no subcommand to open the terminal context picker.

## Why ctxlane

Claude Code and Codex normally use one default login and state directory. If the same machine has personal, company, customer, or CI accounts, an ordinary command can pick up the wrong cached login or send charges to the wrong billing destination.

`ctxlane` reduces the risk of that kind of account and billing crossover on a single machine. For managed accounts, still confirm the final billing destination in the vendor's account controls.

```text
personal project  -> personal Claude + personal Codex
company project   -> work Claude     + work Codex
CI runner         -> CI account      + separate state
```

What you get:

- Each profile has its own `CLAUDE_CONFIG_DIR` or `CODEX_HOME`, so account state stays separate.
- One context switches your Claude Code and Codex accounts together.
- You can bind a context to a project tree so the right accounts follow the directory.
- Static credentials that the wrapper manages live in the native OS credential store, not in repository files or shell configuration.
- Vendor launches start clean. Known competing selectors are removed, and inspected project settings that can override routing or load commands are refused.
- Claude Code and Codex still handle login, refresh, and model requests themselves.
- Everything is local. `ctxlane` has no API proxy or remote credential service, though the vendor CLIs still talk to Anthropic or OpenAI.

## Install or update from source

Source builds need Rust 1.89 or newer. In an existing checkout:

```bash
git pull --ff-only
cargo install --path . --locked --force
```

From a fresh checkout:

```bash
git clone https://github.com/mikigraf/ctxlane.git
cd ctxlane
cargo install --path . --locked
```

## Why Claude and Codex authenticate differently

The two vendors handle subscription login in different ways:

- `claude setup-token` prints a token but doesn't save it anywhere `ctxlane` can use. Later runs need that token, so `ctxlane` keeps it in Keychain on macOS, Credential Manager on Windows, or Secret Service on Linux. The `ctxlane` configuration holds only a `keyring://...` reference.
- Codex subscription login is a browser OAuth flow that Codex manages itself. Under the default `file` credential-store policy, Codex keeps its login state inside that profile's private `CODEX_HOME`. With the `keyring` and `auto` policies, the behavior is defined by the vendor and the OS. `ctxlane` never asks you to paste or store a ChatGPT OAuth token.

That's why the shared command uses `--auth subscription`, while the saved provider modes stay `subscription-token` for Claude and `chatgpt-oauth` for Codex.

For API keys, WIF, managed access tokens, custom profile names, and other options, see [Authentication support](#authentication-support) and the [Command reference](docs/command-reference.md).

`ctxlane` refuses recognized options and inspected startup settings that can change the selected route, bypass isolated state, or load repository commands. This startup policy is not a sandbox.

## Interactive mode

After `ctxlane init`, run `ctxlane` by itself to open the terminal dashboard (built with [Ratatui](https://ratatui.rs/)):

```bash
ctxlane
```

The dashboard shows contexts, the active and default selections, how directories resolve, profile IDs, authentication modes, and billing domains. You can also manage what's in the selected panel:

| Key | Action |
| --- | --- |
| `a` | Add a profile, context, or binding |
| `e` | Edit the selected item |
| `R` or `F2` | Rename a profile or context; edit a binding path |
| `d` | Remove the selected item after confirmation |

Move with the arrow keys or `j` and `k`. In a form, `Tab` moves between fields, the arrow keys or Space change a choice, `Enter` saves, and `Esc` cancels. Press `Enter` on a context to activate it, `r` to reload, `?` for help, and `q` or `Esc` to leave. By default, changing any selected provider profile asks for confirmation before any state is written, even when both profiles use the same billing type.

Dashboard forms only change local metadata. They never read or delete an OS-keyring credential, and they never start Claude Code or Codex. For authentication and vendor work, use the CLI: `ctxlane login`, `ctxlane logout`, and `ctxlane run`.

Renaming a profile keeps its private vendor state and secret reference, and updates every context that uses it. You can't give a context a new name while it's active; switch to another context first. A permitted context rename also updates the default context where applicable, plus every directory binding that used the old name.

Removing a profile from the dashboard deletes its metadata but keeps its OS-keyring credential. Its immutable vendor-state directory stays at the same path, detached. `ctxlane` won't reuse that directory automatically, and it won't clean it up either. Be careful with these: a private `p-*` name looks the same whether the directory is configured or detached, so never delete one based on its name alone. First check that no configured profile references that exact path.

From the CLI, `profile remove --delete-secret` also tries to delete the keyring item the wrapper holds. If that cleanup fails, `ctxlane` tries to restore the profile metadata. If the rollback succeeds, the profile stays configured. If the rollback fails, `ctxlane` reports that explicitly, and the metadata may already be gone. You can still remove a binding after its directory has been deleted.

The dashboard only opens when standard input and output are terminals. Bare `ctxlane --non-interactive` and redirected use fail instead of entering raw terminal mode. `Ctrl-C` restores the terminal and exits with status `130`. Scripts can still use the non-interactive commands, but browser login, terminal prompts, and native-keyring access fail closed when interaction is disabled.

## Context resolution

The CLI uses these terms:

| Term | Meaning |
| --- | --- |
| Account | A Claude or Codex identity that you use for model requests |
| Profile | One provider account or authentication path configured in `ctxlane` |
| Context | A named selection containing a Claude profile, a Codex profile, or both |
| Binding | The context selected for a directory tree |
| Vendor home | The separate login and configuration state directory for a profile |
| Installation UID | The immutable, non-secret identity generated for one v2 metadata store |
| Profile UID | The immutable, non-secret identity that stays with a profile when its display ID is renamed |
| Billing domain | The subscription, workspace, or API route that `ctxlane` intends to select. Vendor account controls remain authoritative |

Configuration schema v2 adds the installation and profile UIDs. Removing a profile retires its UID, and neither that UID nor the detached vendor home is reused automatically. New and upgraded profiles also get an operator-owned automation-policy record with `eligible = false`. That record is reserved foundation work. It doesn't turn an ordinary local profile into an automation identity.

A context can point to one Claude profile, one Codex profile, or both:

```text
personal -> claude:personal + codex:personal
work     -> claude:work     + codex:work
```

For each run, `ctxlane` takes the first of these that's available:

1. `--profile`
2. `--context`
3. the nearest directory binding
4. the active context
5. the default context

`ctxlane use work` only updates the small mutable state file. It doesn't copy credentials or rewrite vendor homes. The output shows the selected global context. If a directory binding takes precedence where you are, it also shows the context and provider profiles actually in effect in the current directory.

If a checkout should always use the same context, bind its directory tree. This example assumes `claude:work` and `codex:work` already exist:

```bash
ctxlane context add work \
  --claude claude:work \
  --codex codex:work
ctxlane bind . work
ctxlane bindings
```

Bindings live in global user metadata. Repository `.ctxlane.toml` files are ignored.

## Authentication support

Use `--auth subscription` to create a subscription profile for either Claude or Codex. For Claude, the provider-native spelling is `subscription-token`, and that's also the mode that gets saved. For Codex, the provider-native spelling is `chatgpt-oauth`, and `subscription-token` still works as a compatibility alias. Whichever of the three spellings you use, Codex saves it as `chatgpt-oauth`.

| Provider | Mode | Configured billing domain | Credential handling |
| --- | --- | --- | --- |
| Claude | `subscription-token` | Claude subscription | native OS keyring, with optional official `setup-token` generation |
| Claude | `api-key` | Anthropic API | native OS keyring |
| Claude | `wif` | Anthropic API | upstream identity-token file, with exchange and refresh owned by Claude |
| Codex | `chatgpt-oauth` | ChatGPT subscription or workspace | official login inside an isolated `CODEX_HOME` |
| Codex | `api-key` | OpenAI API | native OS keyring, then official stdin login into the isolated vendor store |
| Codex | `access-token` | ChatGPT subscription or workspace | native OS keyring, then official stdin login, with workspace and trusted-runner rules |
| Codex | `wif` | ChatGPT workspace | strict enrollment and config validation only; no native login or run support in this release |

Codex WIF enrollment records the complete, closed metadata shape. It doesn't authenticate or start Codex:

```bash
ctxlane profile add codex ci \
  --auth wif \
  --federation-rule-id idpm_production \
  --identity-token-file /run/ctxlane/codex-identity.jwt \
  --workspace chatgpt-workspace:engineering \
  --principal service-account:ctxlane-ci \
  --environment production \
  --minimum-codex-version 0.148.0
```

The dashboard doesn't offer this enrollment flow and doesn't edit Codex WIF authority fields. Config loading validates the closed metadata shape, including absolute path syntax, without probing the configured file or its filesystem location. CLI enrollment adds a separate check: it rejects an identity-token path beneath Git-worktree ancestry, without opening the token. After enrollment, `ctxlane login`, `ctxlane logout`, and `ctxlane run` refuse the Codex WIF profile. They refuse before inspecting token-path-derived metadata, preparing vendor state, or starting Codex. An explicit `credential check` may inspect whether the file is available, but that is not native runtime qualification. `doctor` skips the Codex WIF token probe and reports the profile as runtime-unqualified rather than ready.

Static secrets that `ctxlane` manages are stored in the native OS keyring. The configuration contains only a reference:

```text
keyring://service/account
```

Paste only the raw Claude setup token. The hidden prompt accepts wrapped paste input. It rejects common shell wrappers and ambiguous whitespace or control characters, and it never executes what you paste. Secrets are never accepted as ordinary command-line arguments.

If Claude rejects a stored token, replace your local copy:

```bash
ctxlane logout claude:personal
ctxlane init --guided
```

If Claude creates a setup token but capturing it or storing it in the keyring fails, revoke that remote token in your Claude account settings under **Settings > Claude Code** before you retry. Replacing the token locally or logging out does not revoke a remote token that has already been created.

Codex API-key and access-token login can store a second, vendor-owned copy of the credential. Under the default `file` policy, that copy is plaintext inside the private, isolated `CODEX_HOME`. Treat configured and detached Codex state as credential-bearing data. Other Codex store policies follow vendor and operating-system behavior.

[Configuration](docs/configuration.md) lists every supported profile field and auth combination.

## Common commands

| Command | Purpose |
| --- | --- |
| `ctxlane init --guided` | Set up the personal Claude subscription profile and credential |
| `ctxlane` | Open the interactive dashboard and manage local metadata |
| `ctxlane status --verbose` | Show resolved profiles and non-secret identity metadata |
| `ctxlane current` | Print the context selected for the current directory |
| `ctxlane use <context>` | Change the global active context |
| `ctxlane profile list` | List provider profiles |
| `ctxlane context list` | List contexts |
| `ctxlane credential check --all` | Check credential availability without printing values |
| `ctxlane doctor [--provider <provider>] [--json]` | Check metadata, permissions, binaries, unsafe settings, and per-profile authentication readiness |
| `ctxlane logout <profile>` | Clear supported local authentication state |

See the full [Command reference](docs/command-reference.md).

Wrapper errors keep stable exit categories. When a safe recovery step is known, `ctxlane` prints a short `Hint:` line. During profile or context resolution, a close misspelling also gets a safe `did you mean ...?` suggestion. The installed binary is the source of truth, so use `ctxlane --help` and `ctxlane <command> --help` for current syntax and examples.

If setup fails before a login or token prompt appears, run `ctxlane doctor --provider claude` or `ctxlane doctor --provider codex`. `ctxlane` refuses vendor executables on unsafe writable paths. Reinstall the official CLI or fix the reported permissions; don't try to bypass that check.

In interactive mode, `doctor` may inspect configured static credentials through the OS keyring and check vendor-owned login state. It always reports a successful local Claude route check as a warning, because it neither makes nor records a model request. A successful model request is separate evidence of remote validity. With `--non-interactive`, `doctor` skips static OS-keyring reads and reports a warning rather than risk an unlock or consent prompt.

`doctor` also reports each profile's automation policy as disabled or eligible, reduces environment, role, and caller scopes to counts, and warns when either explicit exception is acknowledged. That's configuration visibility, not lease or runtime readiness. `--json` returns a top-level `ok` value and a `checks` array, and every check has `level`, `name`, and `detail`. Warnings alone don't make `ok` false.

## Shell integration

Install small forwarding functions so that `claude` and `codex` still run through `ctxlane`:

```bash
# Bash
eval "$(ctxlane shell-init bash)"

# Zsh
eval "$(ctxlane shell-init zsh)"

# Fish
ctxlane shell-init fish | source
```

PowerShell:

```powershell
Invoke-Expression (& ctxlane shell-init powershell | Out-String)
```

Review the generated shell code before you add it to a startup file. The shims pin the canonical `ctxlane` path and any explicit `--root`, so regenerate them if either path moves.

For supported runnable profiles, `ctxlane env` emits only non-secret selectors. It refuses a resolved context that selects Codex WIF, or a profile fenced by unresolved automation lease state, because exporting `CODEX_HOME` or `CLAUDE_CONFIG_DIR` must not bypass either boundary. Be aware of what you give up if you evaluate a successful output and then run a vendor directly: you skip environment cleaning, repository checks, lifecycle locks, workspace setup, and static-secret delivery. Use `ctxlane run` or a generated shim for authenticated work.

## Automation

Every config-v2 profile carries a validated automation policy, but it's disabled by default with `eligible = false`. The default binary exposes only read-only views: `ctxlane automation status`, `ctxlane automation doctor`, and the secret-free `ctxlane profile show <profile> --automation`. The unqualified control commands (`exec`, `leases`, `mcp`, `service`, and `profile automation enable|disable`) require the non-default `unqualified-automation` Cargo feature, and distributed default builds don't include them. Repository content, MCP, and automation workers can't edit policy, and an active unresolved profile fence blocks edits.

This metadata surface doesn't qualify or start the unqualified automation service, and execution remains fail-closed. Several pieces remain unqualified and production-disabled: the Linux-only, owner-private authenticated lease service and listener, the crate-internal automation MCP dispatcher, the optional `ctxlane mcp serve --stdio` connector, and the credential-free fixed-fake execution bridge. ASF and Runmill remain optional, controller-neutral integration examples.

The Rust library exposes pure, controller-neutral domains for policy evaluation and the lease lifecycle. The crate-private Linux service now composes those domains with the sealed lease store, the authenticated listener, MCP projections, the lifecycle journal, and conservative fixed-fake execution admission. Its production entrypoint has no provider activation adapter, so unresolved or unqualified work is still refused. Ordinary CLI and dashboard paths still don't connect to a controller.

A separate sealed checkpoint provides crate-internal authority loading, strict Ed25519 work-order verification primitives, and platform-specific caller evidence. Its loader is read-only and recognizes exactly one file: a closed version-1, owner-private regular `config/automation-authority.toml` of at most 1 MiB. The loader binds that file to the installation and the configured host identity. From it, the loader prepares exact service limits, plus controller key, tenant, profile, provider, environment, role, repository, workspace, lifetime, exception, rate, and capacity limits. Keys and signatures must use strict canonical encodings, weak Ed25519 public keys are refused, and every proof failure is redacted. This is an internal contract only. No supported command creates, edits, displays, or consumes the file, and the verifier is not a public library or CLI API.

On macOS, the internal adapter is explicitly opt-in, restricted to the exact `local-development` environment, and always classified as unqualified development evidence.

On Linux, the adapter requires kernel `SO_PEERPIDFD` support (upstream Linux 6.5 or a qualified backport). It keeps the live pidfd and checks peer credentials, process identity, the allowlisted native executable and its digest, and protected unified-cgroup/systemd placement. Connection-origin evidence on its own is never eligible for the verifier.

The sealed record receiver is strict about what it accepts. It requires a close-on-exec Unix `SOCK_SEQPACKET` channel, and it enables and verifies `SO_PASSCRED`. It accepts one bounded record with exactly one non-truncated `SCM_CREDENTIALS` item, and it rejects or closes every ancillary descriptor. It matches PID/UID/GID against the retained opener and revalidates that opener around receipt. The explicit service uses this receiver only on its qualified Linux path, and only that payload-bound message evidence can reach Linux work-order verification.

Windows and other unsupported targets refuse this authority boundary before deriving or reading its filesystem path.

There is also an internal, sealed schema-v4 lease-store foundation. The explicit Linux service composes it, and it remains available to qualified development seams on Linux and macOS. Its owner-private SQLite journal atomically records requests, replay bindings, refusals, lease lifecycle transitions, four-dimensional capacity reservations, process journaling, and audit events. It persists lossless, monotonic high-water and interval-anchor state. On exact replay, it reconstructs every schema-valid lease status and validates the event chain. It exposes only redacted, non-resumable recovery candidates. It supports guarded terminal recovery and audited retention pruning, and unresolved state blocks readiness.

The service exposes only crate-private authenticated lifecycle and capability-free MCP projections. The shipped production entrypoint has no provider activation adapter, so acquisition and launch are refused whenever current readiness can't be qualified. There is no production-qualified provider harness and no public service API. Windows and other unsupported targets reject this store boundary before any filesystem access. The journal is qualified only for a local, owner-controlled filesystem. Network filesystems such as NFS are not supported, and we don't claim they're safe.

Ordinary commands and the terminal dashboard never discover, create, or open either sealed boundary. Their standalone tests check this deliberately: they put invalid bytes at both the would-be authority path and the database path, then prove that normal CLI and TUI behavior still succeeds without changing, locking, repairing, or depending on either file.

The only signal from the service to standalone mode is a deterministic marker in the existing profile-lock directory. When a profile has unresolved automation state, these operations fail closed for that profile without opening SQLite or the service: use, environment export, credential inspection, migration, and metadata mutation. During live recovery, the opaque recovery guard can hold the marker's representative alias together with validated same-provider current and historical aliases. All of them stay exclusive until that UID's blockers are cleared. Metadata-only views, context selection, and unrelated profiles remain independent.

The authenticated listener, the fixed socket acceptance path, the lease-authority checks, the MCP connector, and the fixed-fake execution bridge are connected to these foundations, but they remain unqualified and production-disabled. The fixed bridge can launch only a credential-free `/bin/sleep` process through crate-private admission. It is not a provider harness, and it is not a production isolation claim. The sealed authenticated-record receiver grants no lease authority by itself.

Linux deployment also still depends on a protected local filesystem, a suitable kernel/procfs/cgroup/systemd environment, a trusted operator configuration and signing-key system, and a qualified controller executable. The current process evidence does not attest dynamic loaders or libraries, environment or arguments, in-memory mutation or ptrace, or unusual filesystem semantics. An already-connected descriptor passed from a different opener is rejected on purpose, because its opener and per-message credentials don't match. All of these assumptions must be narrowed and qualified before any production claim.

The direct CLI controls below predate that future identity plane. Neither `--non-interactive` nor `--trusted-runner` changes `eligible`, creates a lease, or grants production automation authority.

Use `--non-interactive` in CI. It fails before a browser, prompt, terminal dashboard, or OS-keyring unlock can appear, and static credential reads from the native keyring aren't available in this mode. For Claude, prefer WIF where your Anthropic account supports it. Use a pre-authorized Codex OAuth profile only on a controlled private runner.

Long-lived Claude subscription tokens, cached Codex OAuth, and Codex access tokens require `--trusted-runner` in CI or non-interactive mode. Static-token profiles still can't read the native keyring in `--non-interactive` mode. For example, a pre-authorized Codex OAuth profile can run on a controlled private runner like this:

```bash
ctxlane --non-interactive run \
  --profile codex:ci \
  --trusted-runner \
  codex -- exec "review this change"
```

`--trusted-runner` records an operator assertion. It does not attest the runner. The GitHub pull-request environment check adds an extra refusal layer, but your workflow permissions and secret gating remain the security boundary.

Read [CI and automation](docs/ci.md) before you add credentials to a workflow.

## Security boundary

`ctxlane` keeps secret values out of wrapper metadata, command arguments, normal status output, and shell startup files. Before credentials reach a vendor process, it rebuilds the vendor child's environment, rejects repository-local executables, applies platform-specific path checks, and scans supported repository settings.

The boundary has limits:

- Local logout clears supported local state. It does not prove remote revocation.
- Switching Claude's own native macOS Keychain login state is outside version `0.3.0`. This is about Claude's login state, not the setup tokens that `ctxlane` stores in Keychain.
- Isolation for the Codex `keyring` and `auto` stores is defined by Codex and the operating system.
- Startup repository checks are not a sandbox. Claude can discover some descendant `.claude` definitions later in an interactive session.
- Same-user malware, a compromised vendor CLI, and administrator or root access are outside the protection boundary.
- On Windows, vendor executables must be native `.exe` files. Script launchers such as `.cmd` and `.bat` are refused.

Static Claude checks use the official local `claude auth status --json` output to verify the selected method and, optionally, organization evidence. That's local routing evidence. It doesn't make a model request, and it doesn't prove remote validity, expiry, or revocation. The first successful model request is the remote validity check at that point in time. WIF reaches the official Claude client through documented selectors, and `ctxlane` does not exchange or refresh WIF tokens.

Codex WIF metadata validation is not equivalent to that Claude runtime path. Codex WIF `login`, `logout`, and `run` stay fail-closed, before any configured token-path traversal, until the official native flow and its identity, workspace, token-file, and version checks are implemented and qualified.

Read the [Threat model](THREAT_MODEL.md) and [Security policy](SECURITY.md) before an enterprise rollout.

## Validation status

> [!IMPORTANT]
> The local wrapper flow is tested end to end against compiled native fake-vendor executables. These tests cover context selection, state isolation, argument forwarding, credential routing, policy refusals, and exit codes without contacting Claude or Codex. Live accounts, Claude WIF, native keyrings, billing, Windows deployments, and platform-native code signing still need deployment qualification. Codex WIF has enrollment tests only, because its native runtime is not implemented. See [Testing](docs/testing.md) and [Compatibility and validation status](docs/compatibility.md).

Local and CI checks come in layers: unit tests, public CLI lifecycle tests, Unix runner contracts, native fake-vendor E2E tests, PTY tests, MSRV checks, and native Linux/macOS/Windows jobs. CI also checks formatting, Clippy, documentation, dependency policy, secret history, packaging, and coverage, with region/function/line floors of 75%/60%/70%. A configured workflow only counts as evidence after it runs successfully on a committed revision.

For [v0.2.0](https://github.com/mikigraf/ctxlane/releases/tag/v0.2.0), the source and release workflows passed for the tagged commit. The published archives, checksums, CycloneDX SBOM, Sigstore bundles, and GitHub provenance attestations were verified against that release.

These checks still need evidence from real deployments:

- Claude and Codex login, one harmless request, logout, and re-login with approved versions
- Claude WIF exchange and refresh against the real identity provider
- Codex WIF native integration and qualification after that runtime is implemented
- Billing and workspace identity for managed accounts
- Native keyring behavior, including locked stores and consent prompts
- Native Windows ACL and `.exe` launcher behavior
- Linux 6.5-or-newer (or qualified-backport) `SO_PEERPIDFD`, protected procfs/cgroup v2/systemd placement, native `SOCK_SEQPACKET`/`SO_PASSCRED` authenticated-record behavior, and private-channel deployment before automation authority is enabled
- Authenticode, Apple code signing, and macOS notarization where required

[Testing](docs/testing.md) describes the exact automated layers, commands, coverage method, and where the evidence stops. The deployment checklist is in [Compatibility and validation status](docs/compatibility.md).

`ctxlane` remains fully standalone. The normal CLI, TUI, login, profile, context,
and supported run workflows don't start or require ASF, Runmill, MCP, an
automation service, or any controller. The automation identity-plane material
describes a controller-neutral capability that is not yet supported. ASF and
Runmill are only examples; no integration with either ships in the current
binary.

## Project documentation

- [Configuration](docs/configuration.md)
- [Command reference](docs/command-reference.md)
- [CI and automation](docs/ci.md)
- [Automation identity plane (Phase-0 contract)](docs/automation-identity-plane.md)
- [Automation JSON schemas](schemas/README.md)
- [Testing](docs/testing.md)
- [Compatibility and validation status](docs/compatibility.md)
- [Migration from v0.1](docs/migration-from-v0.1.md)
- [Threat model](THREAT_MODEL.md)
- [Security policy](SECURITY.md)
- [Contributing](CONTRIBUTING.md)
- [Changelog](CHANGELOG.md)

## Development

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --all-features --locked -- -D warnings
cargo test --all-targets --all-features --locked
cargo test --doc --locked
```

The committed lockfile is part of the application build. Please read [CONTRIBUTING.md](CONTRIBUTING.md) before sending a change, and report security issues through [SECURITY.md](SECURITY.md) rather than a public issue.

[Testing](docs/testing.md) covers the full test architecture and focused commands. Automated tests use temporary state and synthetic vendor fixtures, so they never need a real account or host keyring.

## License

Apache-2.0. See [LICENSE](LICENSE).
