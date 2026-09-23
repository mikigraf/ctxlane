# Command reference

This page is a summary of the current commands. The installed binary is the source of truth, so run `ctxlane --help` or `ctxlane <command> --help` when you need the exact parser output.

By default, `ctxlane` stands on its own. Everyday CLI and dashboard use, switching profiles and contexts, authentication, and supported vendor runs never start or need a service, controller, MCP server, ASF, or Runmill. Default builds include only two automation pieces: the read-only automation status/doctor commands and the secret-free profile automation projection. The unqualified `exec`, `leases`, `mcp`, `service`, and profile-automation mutation commands exist only in a source build with `--features unqualified-automation`. The binaries we distribute don't include them. In a build with that feature, `ctxlane mcp serve --stdio` is a bounded client connector to an authenticated service socket that the operator owns. It does not treat unauthenticated stdin as caller authority.

You can pass these global options along with any subcommand:

- `--root <ABSOLUTE_PATH>`: use an isolated application root outside the current repository;
- `--claude-bin`, `--codex-bin`: pick a trusted absolute executable outside the current repository for this one invocation;
- `--non-interactive`: fail rather than open a browser, prompt, or unlock/consent to an OS keyring;
- `--quiet`: hide informational banners (security warnings and errors still print);
- `--help`, `--version`.

## Interactive dashboard

```text
ctxlane
```

Once you've initialized, running `ctxlane` with no subcommand opens the terminal dashboard. It lists contexts, profiles, and directory bindings. It doesn't read credentials or start a vendor CLI to do so. The header shows three separate values: the global active context, the default context, and the context that resolves for the current directory.

Keys on a dashboard panel:

| Key | Action |
| --- | --- |
| `a` | Add an item |
| `e` | Edit the selected item |
| `R` or `F2` | Rename the selected profile or context; open binding Edit with the path selected |
| `d` | Remove the selected item after confirmation |
| `Enter` or `u` | Activate the selected context |
| `r` | Reload metadata |
| `Tab`, Left, or Right | Change panels |
| `?` or `h` | Show help |
| `q` or `Esc` | Exit |

Inside a form, `Tab` and `Shift-Tab` move between fields, Left/Right or Space change a choice, `Enter` saves, and `Esc` cancels. Text fields support the usual cursor keys plus Home, End, Backspace, and Delete. If validation fails, the form stays open so you can fix it.

The forms only touch metadata. They never read or delete a keyring credential, and they never start a vendor CLI. Profile Add records the authentication mode you chose and, if one is needed, a generated keyring reference. It doesn't store a credential. Profile Edit changes non-secret account or organization/workspace metadata and the Codex credential-store policy. It leaves the provider, authentication mode, private vendor state, and secret reference alone. The dashboard can't enroll Codex WIF or edit its authority fields. For credentials and vendor work, use `ctxlane login`, `ctxlane logout`, and `ctxlane run` outside the dashboard.

Profile Rename keeps the existing private vendor-state directory and secret reference, and updates every context that pointed at the old profile ID. Removing a profile from the dashboard keeps its keyring credential and leaves its immutable managed vendor state detached at the same path. You can't remove a profile that a context still uses.

Context Edit changes which Claude and Codex profiles a context uses. Changing the account selection goes through the same confirmation policy as `ctxlane use`. You can't rename the active context; switch away first. After that, Context Rename updates the default context if it was the one renamed, and every directory binding that used the old name. An active or bound context still can't be removed.

Binding Edit can change the directory path, the context, or both. The new path has to exist so it can be canonicalized. Removing a binding uses the saved canonical path, so it still works after the directory is gone.

Interactive mode needs a terminal for both input and output. Bare `ctxlane --non-interactive`, piped input, or redirected output fails with exit code `14` before raw mode is turned on. `Ctrl-C` works anywhere in the dashboard, including forms and dialogs: it restores the terminal and exits with `130`.

## Initialization and OS keyring

```text
ctxlane init [--guided] [--fresh]
```

`init` creates config-schema-v2 metadata, mutable-state-schema-v1 metadata, and the secure application directories. Version 2 gives the installation one immutable UID, gives each profile its own immutable UID, and gives each profile an automation policy that is disabled by default. A valid config-schema-v1 file is upgraded in place during a coordinated normal load. Any other configuration version is refused. Running `init` again doesn't replace existing metadata. Static secrets go in the native OS keyring.

`ctxlane init --guided` is the quickest way to set up a personal Claude subscription. It runs these steps in one invocation:

1. Initialize or validate the existing metadata.
2. Create `claude:personal` with `subscription-token` authentication, or reuse it only when it is already compatible.
3. Run the official `claude setup-token` process.
4. Read the pasted token and store it in the profile's OS-keyring item.
5. Print an explicit `ctxlane run --profile claude:personal ...` command.

Guided setup needs terminal input and output, and it doesn't create or change a context. It refuses, without overwriting anything, when the metadata is malformed, when an existing `claude:personal` profile is incompatible or conflicts by case, or when input/output is redirected or `--non-interactive` is set. If the vendor or credential step gets interrupted, the compatible profile stays in place, so you can just run the same command again. If a wrapper-held credential already exists, `ctxlane` asks before replacing it. Replacing it doesn't revoke the old token on the remote side.

If legacy v0.1 metadata exists at the default platform path and there's no target store yet, ordinary startup won't import it automatically. Either use the migration commands below, or pass `--fresh` to create a separate empty store. `--guided --fresh` is the explicit way to do a fresh guided setup. When you pass a global `--root`, `ctxlane` never goes looking for another store.

## Migration from v0.1

```text
ctxlane migrate aictx [--dry-run]
ctxlane migrate recover
ctxlane --root <NEW_ROOT> migrate aictx --from-root <OLD_ROOT> [--dry-run]
ctxlane --root <NEW_ROOT> migrate recover --from-root <OLD_ROOT>
```

Migration only copies, and only when you ask for it. `--dry-run` validates the whole source and reports non-secret counts without creating any target files. A completed migration rewrites managed profile state paths but keeps existing keyring references. Profile metadata, vendor state, and credentials are never moved or deleted, though migration may create or normalize private advisory profile locks in the old state directory. Because a preserved keyring reference points at the same OS credential from both tools, changing a credential later in `ctxlane` can affect a rollback to the old tool. If you give an explicit target root, you also need `--from-root`.

If an interrupted migration leaves a journal behind, every ordinary command refuses to use the target. `migrate recover` either rolls back the partial data that the transaction owns or finalizes a target that was already verified. See [Migration from v0.1](migration-from-v0.1.md).

## Profiles

```text
ctxlane profile add <claude|codex> <name> --auth <mode> [options]
ctxlane profile list
ctxlane profile show <provider:name>
ctxlane profile remove <provider:name> [--delete-secret]
ctxlane profile automation enable <provider:name> [policy options]
ctxlane profile automation disable <provider:name>
```

Add `--automation` to `profile show` to see the non-secret operator policy
projection: eligibility, allowed scope counts, roles, caller count, lease
limits, concurrency mode, whether workload identity is required, and any
acknowledged exceptions. It never reads or prints a credential, token path,
vendor home, or lease capability.

Profile options:

- `--secret-ref <keyring://service/account>`
- `--account <label>`
- `--organization <label-or-id>` for Claude
- `--workspace <id>` for Codex or optional Claude WIF workspace selection
- Claude WIF: `--organization-id`, `--federation-rule-id`, `--service-account-id`, `--identity-token-file`
- Codex WIF required fields: `--federation-rule-id`, `--identity-token-file`, `--workspace`, `--principal`, one or more `--environment`, and `--minimum-codex-version`
- Codex WIF optional attribution and constraints: repeatable `--workload-label <KEY=VALUE>`, `--workload-instance-id`, `--workload-display-name`, and repeatable `--workload-context-label <KEY=VALUE>`
- Codex: `--codex-credential-store <file|keyring|auto>`

`subscription` is the provider-neutral auth name and works for both Claude and Codex. The older names still work: `subscription-token` for both providers (including the equivalent Codex command), and `chatgpt-oauth` for Codex. What gets saved in the profile is the vendor-native mode, `subscription-token` for Claude and `chatgpt-oauth` for Codex. `api-key` and `wif` exist for both providers, each in a provider-specific form. `access-token` is Codex-only. Options that belong to the other provider are rejected, and so is incomplete WIF or access-token metadata.

In this release, Codex WIF is enrollment-only. The command below validates and saves the closed metadata record. It does not authenticate, and it does not qualify the Codex runtime:

```text
ctxlane profile add codex ci --auth wif \
  --federation-rule-id idpm_production \
  --identity-token-file /run/ctxlane/codex-identity.jwt \
  --workspace chatgpt-workspace:engineering \
  --principal service-account:ctxlane-ci \
  --environment production \
  --minimum-codex-version 0.148.0
```

The value formats are strict. `--workspace` must be `chatgpt-workspace:<id>`. `--principal` must be `user:<id>` or `service-account:<id>`. The minimum version must be canonical `x.y.z` and at least `0.148.0`. You can repeat `--environment` and either label option. The optional display name and context labels require `--workload-instance-id`. When config is loaded, only the path syntax is checked; the configured filesystem location isn't probed. CLI enrollment does one extra check: it rejects an identity-token path that sits inside a Git worktree, and it does this without opening the token file. The dashboard doesn't offer this enrollment form or edit its authority fields. Login, logout, and run stay unavailable, as described below.

You can rename a profile ID such as `codex:personal`, but its non-secret `profile_uid` never changes. A rename keeps the UID, the vendor home, and the secret reference. You can't remove a profile while a context still references it. Removal happens under a per-profile lock: it drops the metadata, retires the UID, and leaves the immutable managed vendor directory detached at the same path. Creating a profile always allocates a new UID and a new private state directory, so recreating a profile with an old name won't pick up detached state. That detached state may still hold credentials cached by the vendor, so protect it until you deliberately delete it. `ctxlane` doesn't clean up orphans automatically. You also can't tell configured state from detached state by looking at a private `p-*` directory name, so never delete one based on the name alone. Check first that no configured profile references that exact path. Remote credentials are not revoked.

If a profile has a durable, unresolved automation fence, edit, rename, and removal are refused. The same per-profile signal blocks commands that would use, export, migrate, or inspect credentials or vendor state in its vendor home. Recovery may keep the marker's representative alias, plus validated current or historical aliases for the same provider, all held exclusively until the UID is clear. This check only uses the existing profile-lock directory. It never opens or starts an automation service, authority file, or lease database. Metadata-only `profile list`/`profile show`, ordinary status, context listing and `use`, and unrelated profiles keep working.

`ctxlane automation status` is an explicit, read-only diagnostic for the automation boundary. It
tells you whether the operator authority file and durable lease-store path exist, and it always
reports the current composition as not production-qualified. `--json` gives you the same
fields for scripts. The command doesn't create directories, open the authority file or the
SQLite store, look for sockets, or start automation. Ordinary standalone commands don't depend on it.

`ctxlane automation doctor [--profile <provider:name>] [--json]` goes one step further and adds a bounded
projection of operator policy counts and the health of the existing lease store. On Linux or macOS it
validates the store read-only, if there is one, and reports provider identity, trusted-harness,
credential-isolation, and execution readiness as separate results. On unsupported platforms, a missing
store reports zero leases, and a store path that does exist is refused without being opened. This command
never turns metadata into authority, starts a provider, or changes a lease.

The operator can inspect the durable lease journal without opening the service authority:

```text
ctxlane leases list [--active] [--json]
ctxlane leases inspect <lease-id> [--json]
ctxlane leases revoke <lease-id> --reason <reason>
```

List and inspect validate the store before reading it, and return only non-secret
projections that carry no capabilities. The standalone revoke command currently refuses
because it has no authenticated service binding. It never makes up a caller identity or
changes the database. Revoking through the authenticated service is still the authoritative path.

Without `--delete-secret`, removing a profile keeps any wrapper-held OS-keyring item. With `--delete-secret`, `ctxlane` also tries to delete that item. If the keyring cleanup fails, it tries to put the profile metadata back. When that rollback works, the profile stays configured and the command returns the cleanup error. If the rollback fails too, the command reports both failures, and the metadata may already be gone. For a profile with a wrapper-held keyring reference, `--non-interactive` refuses the cleanup before touching any metadata.

New profiles, and profiles upgraded from config v1, carry an operator-owned automation policy with `eligible = false`. The local operator can change that policy explicitly:

```text
ctxlane profile automation enable <provider:name> \
  --environment <name> --role <implementer|local-reviewer|pr-reviewer> \
  --caller-subject caller:<id> [policy limits]
ctxlane profile automation disable <provider:name>
```

Repeating `--environment`, `--role`, or `--caller-subject` replaces the whole scope set for that option. The limits are `--lease-ttl-seconds`, `--max-session-seconds`, `--max-concurrent-leases`, `--concurrency-mode`, and, for shared mode, `--shared-state-isolation-requirement`. Workload identity is required by default. To change that, use `--workload-identity required|optional` or the explicit `--require-workload-identity` / `--no-require-workload-identity` flag. Any option you leave out keeps its current value, and the full policy is validated before it's committed. Invalid combinations are still refused. That includes missing scopes, over-broad exceptions, a non-WIF production policy without its explicit authentication acknowledgement, and shared mode with no declared isolation shape.

These commands change local metadata and only the local operator can run them. They take the profile and lifecycle locks, and they refuse while the profile has an active unresolved automation fence. Repository content, repository-local configuration, MCP requests, and automation workers have no way to edit the policy. Turning the policy on doesn't qualify the unqualified service or start anything. The lease and execution paths stay fail-closed.

## Contexts and selection

```text
ctxlane context add <name> [--claude claude:name] [--codex codex:name]
ctxlane context list
ctxlane context show <name>
ctxlane context remove <name>
ctxlane use <name> [--yes]
ctxlane current
```

A new context needs at least one provider. You can't remove a context that is active or bound to a directory. `use` asks for confirmation any time the exact provider-profile selection changes, even if the old and new profiles share a billing domain. In non-interactive use, you need `--yes` to make that change. The receipt `use` prints keeps the global selection separate from any directory binding that applies in the current directory. `current` prints the context that resolves for the current directory.

## Authentication

```text
ctxlane login <provider:name> [--device] [--generate] [--trusted-runner]
ctxlane logout <provider:name>
```

What `login` does depends on the profile:

- Claude subscription token: `--generate` needs a terminal. It runs the official `claude setup-token`, then reads the raw token through a hidden prompt. Paste only the token. Don't paste an `export` command, a label, a quoted value, or any other shell text. The parser doesn't rely on an undocumented vendor prefix, length, or character set. If the paste is line-wrapped, ASCII spaces and tabs at the start and end of each line are stripped and the nonblank lines are joined. Before anything reaches the keyring, the parser rejects blank or ambiguous lines, whitespace or control characters inside the token, common labels or shell wrappers, and extra queued input. Pasted text is never executed. Without `--generate`, login reads from the hidden prompt or from standard input. If the keyring item already exists, interactive login asks before replacing it, and replacing it doesn't revoke the old remote credential. If token generation succeeds but capturing or storing it fails, revoke the generated token in your Claude account settings under **Settings > Claude Code** before you try again.
- Claude API key: reads the key and stores it through the selected secret reference.
- Codex API key: reads and stores the key, then passes it over stdin to the official `codex login --with-api-key`. That way both interactive and `exec` modes use the isolated vendor login state.
- Claude WIF: checks that the configured identity-token file is available. There's no browser login and no static secret.
- Codex WIF: if a validated config-v2 enrollment record exists, login refuses before it inspects anything on disk based on the token path, and before it prepares vendor state, because native runtime qualification isn't enabled.
- Codex ChatGPT OAuth: runs the official `codex login` in the isolated profile home. `--device` uses its device authorization option.
- Codex access token: reads the token and passes it over stdin to the official `codex login --with-access-token`.

If the inherited `GITHUB_EVENT_NAME` says `pull_request` or `pull_request_target`, login and use of static credentials and cached Codex OAuth are refused before any credential is touched. Treat this as defense-in-depth. It is not reliable event attestation, and your workflow/job permissions and secret gating are still the real security boundary. Non-interactive login for a Claude subscription token, Codex OAuth, or a Codex access token also needs `--trusted-runner`, which carries the same private-runner assertion and the same limits as it does for `run`.

`logout` runs the official Codex logout for OAuth, API-key, and access-token profiles, and removes a wrapper-held OS-keyring item where there is one. It refuses WIF profiles, because the identity source lives outside `ctxlane`. Disable or revoke WIF identity sources upstream. A local logout doesn't prove that anything was revoked on the server.

## Run

```text
ctxlane run [--context <name> | --profile <provider:name>] [--trusted-runner] <claude|codex> -- [vendor arguments...]
```

The selected profile has to match the provider argument. Everything after `--` is passed through as operating-system arguments. Nothing is assembled into a shell command.

Before it spawns anything, `ctxlane` rejects vendor options that could:

- replace endpoints or configuration;
- load executable plugins or MCP definitions;
- extend the inspected Claude project root or change Codex project roots;
- activate repository hooks;
- ignore the forced isolated config;
- detach work beyond the lifecycle lock.

For Codex, that covers `--config`/`-c`, `--enable`, `--disable`, `--profile`/`-p`, `--cd`/`-C`, hook-trust bypass, and remote/local-provider controls. For Claude, it covers `--settings`, `--add-dir`, MCP/plugin loaders, `--debug`, `--remote-control`, `--bg`/`--background`/`--tmux`, and `agents`. Leading vendor options go through a fail-closed allowlist. That means a brand-new vendor option may be refused until we've requalified its argument grammar. It's a bit annoying when a vendor ships a new flag, but it means an unknown option can't slip past the checks. Apart from that, the official vendor process inherits stdin/stdout/stderr, and its exit status is passed back to you.

For a configured Codex WIF profile, `run` fails closed before it inspects anything on disk based on the token path, prepares the vendor home, resolves the executable, or launches Codex. Saved enrollment metadata is not evidence that a native runtime is qualified.

`--trusted-runner` applies to long-lived automation that uses a Claude subscription token, cached Codex OAuth, or a Codex access token. It's your assertion that the runner is private and trusted. It can't override the defense-in-depth refusal when the inherited GitHub event variable says `pull_request` or `pull_request_target`. It isn't attestation. It doesn't change a profile's `eligible` policy, it creates no lease, and it grants no production automation authority. Back it up with external workflow/job and secret policy.

## Status and diagnostics

```text
ctxlane status [--context <name>] [--verbose]
ctxlane credential check <provider:name>
ctxlane credential check --all
ctxlane doctor [--provider claude|codex] [--json]
```

Plain `status` shows profiles, authentication, billing, masked account/identity pins, and setup-token limitations. `--verbose` adds state directories, secret references (never the values), and availability. In non-interactive mode, an availability check that would hit the OS keyring fails with exit `14` rather than risk an unlock or consent prompt.

`credential check` exits `11` when a requested credential isn't available. For Claude API-key and setup-token profiles, it runs the official `claude auth status --json` with only the selected credential and requires the expected first-party auth method. If you set an optional `--organization` pin, it must match the reported `orgId` or `orgName`. If the installed Claude build reports neither field, a pinned profile fails closed. Even when this local route check passes, the Claude credential stays `unverified` and `credential check` exits `13`, because no model request was made. `run` is gated by the same local route check. Treat the first successful model request as evidence that the credential worked remotely at that moment. It says nothing about later expiry or revocation. Codex API keys only get an availability check. Codex subscription and access-token checks use the official login status and forced configuration. If you explicitly check a Codex WIF profile, `ctxlane` rechecks the repository-location and private-file boundary and reports availability only. It never qualifies the missing native runtime.

`doctor` checks whether each profile is ready to authenticate, on top of metadata, permissions, binaries, keyring availability, and unsafe settings. If you ask about a provider that has no configured profile, it's reported as not ready. For Codex WIF, doctor deliberately skips probing the token path and file, and reports the native runtime as unqualified. Use the explicit `credential check` command if you only need to know whether the file is available.

Doctor also shows each profile's automation policy: disabled automation is a `PASS`, eligible metadata is a `WARN`, and environment, role, and caller scopes appear only as counts. It adds a separate `WARN` when the authentication or isolation exception is acknowledged. This is there so you can see the configuration. It never claims a lease or the runtime is ready.

In interactive mode, checks may read configured static credentials from the OS keyring. When a static Claude credential is stored and its local route matches, `doctor` always reports `WARN`, not `FAIL`, because it doesn't make or record model requests. With `--non-interactive`, static keyring reads are skipped and also show up as warnings. `--json` emits an `ok` boolean and a `checks` array whose entries contain `level`, `name`, and `detail`. Look over paths and identifiers before you share a report. The command exits `1` if it reports a failure and `0` otherwise, so warnings alone don't fail it. It never repairs the layout.

## Directory bindings

```text
ctxlane bind <existing-directory> <context>
ctxlane unbind <existing-directory>
ctxlane bindings
```

Targets are canonicalized and must already exist as directories. Binding a path again replaces its previous context.

## Shell support

```text
ctxlane env [--context <name>] --shell <bash|zsh|fish|powershell>
ctxlane shell-init <bash|zsh|fish|powershell>
ctxlane completions <bash|elvish|fish|powershell|zsh>
```

For supported runnable profiles, `env` prints quoted, non-secret selectors and nothing else. It refuses a resolved context that selects Codex WIF, because exporting `CODEX_HOME` would open an unsupported way to prepare execution around the native-runtime refusal. Keep in mind that `env` output doesn't apply any of the run-time policy for environment, repository, locks, workspace, or credentials. If you evaluate it and then call a vendor directly, you skip those protections. `shell-init` prints forwarding functions pinned to the current canonical `ctxlane` path and to any explicit global `--root`, so regenerate them if you move either. `completions` writes static completion definitions to stdout.

## Exit codes

Errors that come from `ctxlane` itself use these stable categories:

| Code | Meaning |
| ---: | --- |
| `0` | success |
| `2` | usage, invalid configuration, local I/O/locking, cancellation, or another general wrapper error |
| `10` | profile or context not found |
| `11` | credential store unavailable |
| `12` | credential expired (reserved by the current error model) |
| `13` | authentication route or organization/workspace identity is unverified/mismatched |
| `14` | interaction required |
| `15` | security policy refused execution |
| `16` | vendor CLI unavailable/incompatible or could not be spawned |

For `run` and for login/logout flows handled by the vendor, a vendor CLI that started successfully can return its own exit code. On Unix, termination by a signal shows up as `128 + signal`.
