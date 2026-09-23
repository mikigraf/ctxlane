# Compatibility and validation status

This page separates what `ctxlane` implements from the evidence each deployment still has to collect for itself. It does not promise compatibility with every past or future Claude Code or Codex release.

The default builds we distribute are safe to run standalone. They leave out the unqualified `exec`, `leases`, `mcp`, `service`, and profile-automation mutation commands. Those experimental commands only exist in a source build with the non-default `unqualified-automation` Cargo feature. The read-only automation diagnostics and the secret-free profile automation projection are available by default.

## Build baseline

| Area | Declared baseline | Repository validation |
| --- | --- | --- |
| Rust | MSRV 1.89; edition 2024 | CI compiles/tests 1.89 on Linux and pinned Rust 1.97.1 on Linux, macOS, and Windows |
| Metadata | config schema v2; mutable-state schema v1 | strict locked config-v1-to-v2 upgrade; unknown versions/fields and invalid relationships are rejected |
| Linux | current GitHub-hosted Ubuntu image; upstream Linux 6.5+ for `SO_PEERPIDFD` authority evidence | unit, CLI, Unix runner, native fake-vendor, and PTY tests in CI; the Linux job separately requires the native peer-pidfd test to pass |
| macOS | current GitHub-hosted macOS image | unit, CLI, Unix runner, native fake-vendor, and PTY tests in CI |
| Windows | current GitHub-hosted Windows image | unit, CLI, native fake-vendor, and PTY tests in CI; Unix shell-fixture contracts are disabled |
| Automation store | store schema v4; SQLite WAL on an owner-private local filesystem; Linux service target and macOS development only | exact frozen-v1/v2 qualification and forward transactional migration, lossless clock snapshots, all-status replay, store-private lifecycle/capacity/retention/process-journal writers, and audit/recovery-gate tests on Linux/macOS; Windows and other unsupported targets reject before filesystem access; NFS and other network filesystems are unqualified |
| Automation authority/service checkpoint | crate-internal authority plus explicit Linux-only service/listener, MCP dispatcher, and STDIO connector; closed version-1 owner-private `config/automation-authority.toml` of at most 1 MiB; macOS local development, unsupported elsewhere | strict loader/Ed25519/scope/redaction negatives, service command refusal/diagnostics, native macOS development proof, Linux compile and native peer-pidfd plus `SOCK_SEQPACKET`/`SO_PASSCRED` record coverage; the service/listener and MCP surfaces are implemented but hard-gated fail-closed and not production-qualified; private Linux lifecycle journaling exists, while public MCP remains refusal-only and provider execution is still unwired |
| Terminal UI | Ratatui with Crossterm | renderer/state tests plus native PTY resize, exit, refusal, and restoration checks; deployment terminals still need qualification |
| Coverage | regions/functions/lines | CI floors are 75%/60%/70%; see [Testing](testing.md) for the measured baseline and interpretation |

The CI configuration describes the validation matrix we intend to run. It proves nothing about a given commit until that commit's workflow run is green. The OS matrix runs on native GitHub-hosted runners, and it does not qualify every architecture, distribution, terminal host, or vendor release. See [Testing](testing.md) for the exact commands and the limits of each test layer.

The config-v2 automation policy is groundwork owned by the operator, and it defaults to `eligible = false`. Much of the automation work is still open, so this section is precise about what exists today.

This release contains three service-side pieces: an explicit Linux-only `ctxlane service start/status/stop` boundary, a crate-private authenticated MCP dispatcher, and an optional Linux-only `ctxlane mcp serve --stdio` connector. As composed in code, they open the owner-private coordinator/listener only on a qualified Linux service path. They stay fail-closed for unqualified authority, stale markers, and unsupported targets. We make no claim of production authority.

The release also contains a crate-internal SQLite store foundation (schema v4, Linux/macOS). It covers request/replay, lifecycle mutation, four-dimensional capacity, process journaling, audit, retention pruning, lossless lease snapshots, redacted recovery enumeration, and terminal-only prior-generation recovery. Separately, there is a sealed checkpoint for authority/configuration, canonical Ed25519 proof, and caller evidence.

The current execution bridge accepts only a credential-free fixed fake harness, and it reports `production_qualified = false`. Native provider execution is still open. A live service polls the fake children it retains. If one exits unexpectedly, the service durably records it as worker-failed before releasing its fence and capacity. Controlled shutdown still uses the same commit-before-signal path.

Frozen schema-v1 stores are still migrated through v2. A synthetic resolved v1 row fails closed, because v1 never persisted a trustworthy monotonic high-water mark or renewal anchor that authority could be rebuilt from. The store's mutation API is private to its module. It proves nothing about current config or readiness, or about how fresh the authority or controller epoch is.

Still open: complete lease lifecycle wire operations, native provider-harness execution, protected live deployment, and host-reboot qualification. The MCP connector only carries transport and remains unqualified. Journaled lifecycle mutations still require fresh policy/resolver context, and execution requests get redacted refusals.

None of this touches everyday use. Ordinary CLI/TUI account switching and supported local vendor workflows stay standalone. They have no dependency on ASF, Runmill, a service, a controller, MCP, a lease store, or an authority file, unless an operator explicitly chooses the service boundary. ASF and Runmill are optional examples of the controller-neutral interfaces planned for the future.

## Evidence classes

We talk about three kinds of evidence:

- **Automated contract evidence** uses temporary state, synthetic credentials, and fake vendor programs. It is safe for public CI.
- **Revision evidence** is a green CI and release run for the exact commit or tag you're evaluating.
- **Deployment qualification** uses approved real accounts, native OS services, and release identities. Keep this evidence in a protected system.

The compiled native fake-vendor suite gives process-level E2E evidence for `ctxlane` itself. It is not a live Claude or Codex test.

### v0.2.0 release evidence

Source CI and the release workflow passed for the commit tagged [v0.2.0](https://github.com/mikigraf/ctxlane/releases/tag/v0.2.0). We verified the published platform archives, checksums, CycloneDX SBOM, Sigstore bundles, and GitHub provenance attestations against that release. Authenticode, Apple Developer ID signing, and macOS notarization are separate deployment requirements for organizations that need them.

## Vendor contracts

`ctxlane` relies on the vendors' documented public process contracts. We'd rather do that than pin vendor CLI versions based on guesses.

| Contract | Automated coverage | Production qualification still required |
| --- | --- | --- |
| direct argument forwarding and exit-code propagation | fake executable tests | current official binaries on each deployment OS |
| competing credential/base-URL/loader removal and trusted child `PATH` | environment construction and fake executable/interpreter tests | validate billing/account using vendor-supported status UI/command |
| Claude `CLAUDE_CONFIG_DIR` isolation | fake executable tests | Linux/Windows official Claude behavior; native macOS subscription login is excluded |
| Guided Claude setup, setup-token capture, and auth-route preflight | CLI/native fake-vendor, input-validation, static environment, and `auth status` contract tests | official setup-token generation, native keyring behavior, first remote model request, expiry/rotation, feature limitations |
| Claude API key and auth-route preflight | environment and `auth status` contract tests | real API account, remote validity, billing attribution, and whether optional org pins expose `orgId`/`orgName` |
| Claude WIF selectors/identity-token file | unit tests/private-file checks | real IdP federation and official client exchange/refresh |
| isolated Codex `CODEX_HOME` | fake executable/config tests | browser and device OAuth on each deployment OS |
| Codex forced login/workspace/credential-store config | config tests | managed workspace enforcement in the organization's current Codex CLI |
| Codex API key stdin login and secret-free main child | runner contract tests | real API account, vendor credential-store behavior, and billing attribution |
| Codex access-token stdin login and CI refusal policy | runner policy/contract tests | eligible managed workspace (currently documented for ChatGPT Enterprise) and private runner |
| Codex WIF enrollment metadata and fail-closed boundary | pure model/config validation, CLI ancestry/persistence, login/logout/run/env refusal, explicit credential-file checks, and doctor runtime-unqualified tests | native Codex WIF runtime is not implemented; after implementation, qualify identity/workspace binding, token-file safety, official version, exchange, refresh, expiry, and revocation |
| native OS keyring | reference parsing, injected-secret routing, fail-before-access policy, and diagnostics | real store/read/delete, locked-store behavior, consent UI, and ACLs on each OS |

On Windows, the configured Claude and Codex executables must resolve to native `.exe` files. `.bat` and `.cmd` launchers are refused. Windows runs them through `cmd.exe`, and that would break the guarantee that no shell ever parses forwarded arguments.

`ctxlane` doesn't parse token claims or undocumented credential-cache formats. Account labels are just configured hints, shown masked. Claude organization pins are compared with the fields that the official local auth-status command exposes. Codex workspace pins are enforced through official configuration. Neither one is independent cryptographic or remote-service verification. A successful Claude auth-status result only shows the local route. The first successful model request is the check that the credential works remotely, and only at that moment.

## Known boundaries

### Sealed automation authority checkpoint

The read-only authority loader is internal infrastructure for a future service.
It is not a supported configuration feature. It validates:

- a closed, bounded version-1 file that is an owner-private regular file on a
  trusted path;
- the expected installation UID and configured host identity;
- exact lowercase, non-weak Ed25519 public keys;
- exact service limits;
- exact controller
  tenant/key/profile/provider/environment/role/repository/workspace scopes,
  plus TTL/session, authentication/isolation exception permissions, rate, and
  four-dimensional capacity ceilings.

The verifier uses the published canonical signature message, canonical 64-byte
unpadded base64url signatures, and strict Ed25519 verification. Its result is
bound to the configuration, caller evidence, assurance, key, message, and
authorization, and nothing outside the sealed module can construct one.

Errors and views leave out public-key material, signatures, executable paths,
and tenant/profile/repository/workspace scope values. The redacted view shows
the non-secret installation/host identities and counts. Each controller entry
shows only its subject, assurance, and scope counts.

On macOS, this path requires an acknowledged configuration and a separate
runtime opt-in. It accepts only the exact `local-development` scope and is
always classified as development-unqualified.

On Linux, it requires atomic `SO_PEERPIDFD` (upstream Linux 6.5 or a qualified
backport). It attests the process that opened the connection using peer
credentials, a retained live pidfd, stable process identity, an allowlisted
non-writable single-link native executable and its digest, and protected
unified-cgroup/systemd placement. Evidence from the connection alone is not
eligible for the verifier. The sealed receiver requires a close-on-exec Unix
`SOCK_SEQPACKET` channel, and it enables `SO_PASSCRED` and reads it back. It
accepts only one bounded record, carrying one non-truncated matching
`SCM_CREDENTIALS` item and no retained ancillary descriptors. It binds the exact
payload to the revalidated opener before Linux verification.

Windows and other targets refuse to load authority before they derive or read
the path.

The explicit Linux service/listener and the crate-private MCP dispatcher now
compose this authority checkpoint in code, on the qualified service path. They
are implemented integration checkpoints. They are not a production authority
qualification. The optional STDIO connector only carries transport. Public MCP
lifecycle mutation only ever refuses, while the private Linux service route is
sealed behind the authenticated native channel and the durable journal. The
current provider bridge is only a credential-free fixed fake harness.

The code observes procfs, cgroup v2/systemd placement, executable ownership and
metadata, and pidfd state. Those observations still need native
protected-deployment qualification. The trusted computing base still includes
the kernel, local filesystem semantics, the authority owner, the signing system,
and the controller executable. The loader and libraries, environment and
arguments, and memory/ptrace are not attested. If an already-connected
descriptor is handed to a different writer, the opener/message PID match rejects
it. The new cryptography and Linux socket dependencies compile at the Rust 1.89
MSRV and stay target-gated where that applies. Native behavior still needs the
matching OS job.

### Claude on macOS

`CLAUDE_CONFIG_DIR` is set for every Claude profile. However, Claude stores native subscription logins in the macOS Keychain, and full switching of those logins is not implemented or claimed. Use setup-token/API/WIF profiles instead. If you need native logins fully separated, use separate OS identities.

### Codex keyring and auto modes

Each profile's separate `CODEX_HOME` directory gives explicit separation for the file store. With `cli_auth_credentials_store = "keyring"` or `"auto"`, how credentials are namespaced and isolated is up to the vendor and the OS. Qualify these modes before you put multiple sensitive identities on one account.

### Interactive keyrings

Native keyrings may prompt for unlock or consent. Rather than assume a keyring call will be silent, `--non-interactive` refuses to read, write, or delete credentials in the keyring at all. Headless Claude jobs should use WIF where it's available.

### Guided setup

`ctxlane init --guided` supports exactly one path: the `claude:personal` subscription-token profile. It validates existing metadata and refuses to reuse an incompatible profile. It then runs the official setup-token process, checks the input with bounded safety checks that don't depend on an undocumented token prefix or length, and stores the captured credential in the OS keyring. It does not create a context. The public tests use synthetic input and a native fake vendor. They don't run a live Claude login, write to the host keyring, or make a model request.

### Repository settings

To stop a selected credential from being rerouted or exfiltrated, runs reject competing credential/endpoint settings and any inspected repository command hooks that run at startup. The trade-off is that a repository which deliberately uses a custom provider, MCP command, hook, or notification may not work with `ctxlane run`. There is no bypass in `0.3.0`. During a live session, Claude may still discover `.claude` definitions deeper in the tree after it navigates to or edits those paths. Blocking `--add-dir` and scrubbing subprocess credentials reduce that remaining code-execution risk, but they don't eliminate it.

### Schema migration

The configuration schema is currently version `2`, and `state.toml` is still version `1`. The first coordinated normal load or mutation upgrades a valid config-schema-v1 file while holding the exclusive metadata/config locks, and replaces it atomically. The upgrade creates one immutable installation UID. It derives immutable profile UIDs from that installation UID, the provider, and each immutable managed state leaf identity. It also adds a validated automation policy with `eligible = false` to every profile. A read that is only for diagnostics can validate a non-authoritative in-memory projection without writing it. Unknown schema versions and invalid or unknown fields fail closed.

The format change only goes one way. There is no config-v2-to-v1 downgrade, and once the upgrade has happened, you must not use an older binary that only understands config schema v1. The explicit, copy-only `ctxlane migrate aictx` application-store flow is a separate thing; see [Migration from v0.1](migration-from-v0.1.md). Legacy metadata and vendor state stay in the source store so you can roll back. Coordinating the migration may create or normalize advisory profile lock files there.

## Qualification checklist

This checklist covers only the supported interactive wrapper. It does not
enable or qualify the sealed automation checkpoint. That would need a future
listener, lifecycle integration, an execution boundary, and the protected Linux
evidence listed above.

Before you enable a new combination of OS and vendor version:

1. Install official vendor CLIs through your approved channel.
2. Run `ctxlane doctor --json` interactively, review the report, and record it without any secrets. In `--non-interactive` mode, static OS-keyring reads are skipped with a warning, so that run is not evidence that static credentials are ready.
3. For each supported auth mode that can run, go through login, status, one harmless request, logout, and login again. Codex WIF is enrollment-only; leave it out until its native runtime is implemented and qualified.
4. Confirm the expected vendor account/workspace and billing domain using vendor-supported status/account controls.
5. Set parent environment variables that deliberately conflict, and verify that the selected identity still wins.
6. Test a locked native keyring and a missing or denied keyring item.
7. Run two different profiles at the same time and verify their state stays separate.
8. Validate remote revocation and employee/offboarding procedures outside `ctxlane`.
9. For CI, prove that fork or untrusted triggers can't reach the job that holds credentials.
10. On Windows, test the installed native vendor `.exe`, user ACLs, console/PTY restoration, and process exit behavior.
11. For a release, verify checksums, SBOM, Sigstore bundle, and provenance. Qualify Authenticode, Apple signing, and macOS notarization separately where required.

Record the vendor version you tested and the date in your deployment evidence. We don't hard-code a speculative compatibility range on this page.

## Upstream references

- [Claude Code authentication and credential precedence](https://code.claude.com/docs/en/authentication)
- [Anthropic Workload Identity Federation reference](https://platform.claude.com/docs/en/manage-claude/wif-reference)
- [OpenAI Codex authentication and credential storage](https://developers.openai.com/codex/auth/)
- [OpenAI Codex developer commands](https://developers.openai.com/codex/cli/reference/)
- [OpenAI Codex configuration reference](https://developers.openai.com/codex/config-reference/)
