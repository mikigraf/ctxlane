# Testing

This page covers what the repository's tests actually prove, and what still has to be qualified privately in a real deployment.

## Evidence model

We rely on three kinds of evidence for `ctxlane`:

1. Automated tests exercise the wrapper with synthetic data, temporary directories, and fake vendor programs. They never touch the network or a real credential.
2. CI results show that one committed revision passed the configured jobs. Having a workflow file doesn't prove anything on its own; only a recorded run does.
3. Deployment qualification checks real accounts, operating-system services, and release controls in the environment where `ctxlane` will run. This evidence is private and manual, unless an organization supplies its own protected test system.

When we say “automated end to end” here, we mean something narrow: the compiled `ctxlane` binary starts a compiled native fake-vendor process, and the test checks selected local contracts across the operating-system process boundary. No test contacts Claude or Codex. The ordinary CLI/TUI suites are standalone. They don't start or need a service, controller, MCP server, ASF, or Runmill.

## Automated layers

| Layer | Location | What it checks |
| --- | --- | --- |
| Unit | `src/**` test modules | parsing, config-v2 installation/profile UID and automation-policy invariants, Codex WIF enrollment validation, resolution, activation, environment construction, policy scanners, shell quoting, error rendering, and deterministic TUI state, rendering, and form-input checks |
| Automation wire contracts | `src/automation/contracts/**`, `schemas/**` | strict Rust serialization and validation, Draft 2020-12 schemas, schema/Rust parity, authority-field sensitivity, stable status/reason matrices, secret-surface exclusions, canonical request hashing, and the public Ed25519 signing vector |
| Sealed automation authority/service | `src/automation/authority/**`, `src/automation/attestation/**`, `src/automation/service/**`, `src/automation/mcp.rs`, `src/automation/mcp_tests.rs`, `src/automation/execution.rs` | bounded owner-private authority-file loading, installation/configuration binding, exact trust roots/controller scopes/rates/capacities, strict canonical Ed25519 verification and redaction, unforgeable proof binding, macOS explicit local-development/unqualified evidence, Linux connection-origin parser/matcher/snapshot negatives plus native `SO_PEERPIDFD`, `SOCK_SEQPACKET`, `SO_PASSCRED`, exact per-record credential, truncation, ancillary-rights, payload-binding checks, typed read-only MCP profile-list/health/refusal responses, strict execution-admission refusal tests, and unsupported-platform zero-filesystem refusal; the Linux listener/service and internal MCP route are explicit but unqualified integration surfaces, not production authority |
| Automation policy/lease domain | `src/automation/policy/**`, `src/automation/lease/**`, `tests/automation_domain.rs`, `tests/automation_domain/**` | profile/request/controller intersection and no-widening, effective-policy digest and capacity binding, replay handling, issuance and monotonic deadlines, fencing, renewal acknowledgement, and terminal-state invariants; the service consumes acquisition only, with no provider credential access or process execution |
| Automation store/service foundation | `src/automation/store/**`, `src/automation/service/**` | owner-private SQLite creation, defensive connection settings, exact frozen-v1/v2 qualification and forward schema-v4 migration, schema and installation binding, service locking, recovery typestate, atomic request/replay/lifecycle/process-journal/audit mutation including commit-on-domain-error, lossless monotonic high-water snapshots, four-dimensional capacity, exclusive/shared resource-guard compatibility, all-status replay, audit-chain semantics, redacted keyset recovery evidence, terminal-only prior-generation recovery, bounded replay retention, audited pruning, corruption and crash-retry handling, extension denial, explicit Linux lease/error projection, and unsupported-platform zero-filesystem refusal; the private Linux lifecycle route is journal-backed but unqualified, public MCP lifecycle remains refusal-only, and provider harness/readiness/production qualification remain open |
| Profile automation fence | `src/config/profile_fence.rs`, `src/config/profile_fence/**`, `src/config/storage/tests.rs` | durable canonical marker creation and recovery, exact identity/content/inode binding, symlink/hardlink/mode refusal, close-on-exec descriptors, nonblocking lifecycle conversion, representative/current/historical same-provider alias-set retention, retryable contention versus hard deferred holders, injected pre/post-unlink cleanup failures, exclusive/shared per-lease resource-lock compatibility, and unsupported-target zero-filesystem behavior |
| Config v2 foundation | `tests/config_v2_foundation.rs`, `tests/fixtures/v0_2_0_schema_v1/**` | frozen config-v1 upgrade, diagnostic-only projection, stable installation/profile UIDs, default-disabled policy, active/retired UID disjointness, required v2 automation blocks, and redacted malformed-config errors |
| Metadata management | `tests/management_service.rs` | temporary-root profile, context, and binding Add/Edit/Rename/Remove lifecycles, immutable profile-UID preservation and retirement, default-disabled policy, reference rewrites, active-context rename refusal, stale snapshots, collision guards, immutable private state, secret-reference preservation, detached-state retention without reuse, and missing-path binding removal |
| CLI lifecycle | `tests/cli_workflow.rs`, `tests/error_contract.rs`, `tests/standalone_automation_boundary.rs` | the public binary, plain initialization, non-interactive guided refusal, profile/context lifecycle, strict Codex WIF enrollment and unqualified-runtime refusal, bindings, status, doctor readiness/JSON and count-only automation-policy visibility, shell output, completions, stable exit categories, recovery hints, locking, local filesystem policy, ordinary-command independence from invalid would-be authority and automation-store files, and crash-marker refusal for selected profile use/export/mutation without SQLite access while metadata-only and unrelated-profile operations remain available |
| v0.1 migration | `tests/migration_core.rs`, `tests/migration_cli.rs`, `tests/migration_locking.rs`, `tests/migration_recovery.rs`, `tests/migration_windows.rs`, `tests/v01_migration_compat.rs` | frozen v0.1 input, explicit dry run/copy/recovery, path rewriting, keyring-reference preservation, source-data preservation with advisory lock coordination, simultaneous startup, collisions, symlinks/reparse points, journals, and every interrupted recovery transition |
| Branding contract | `tests/branding_contract.rs` | current product naming across tracked files and an exact allowlist for required v0.1 migration literals |
| Unix runner contracts | `tests/runner_contract.rs` | argument and exit propagation, environment cleaning, lifecycle locks, process signals, repository-policy refusals, and injected-secret routing through temporary shell fixtures |
| Native fake-vendor E2E | `tests/native_vendor_contract.rs`, `tests/setup_token_pty.rs`, `tests/fixtures/native_vendor.rs` | a compiled fake vendor executable on the host OS, including guided Claude setup-token invocation/failure, Claude WIF selectors, Codex OAuth preflight, static Claude route checks, isolated state, secret absence, and vendor exit status |
| Terminal/PTY | `tests/tui_pty.rs`, `tests/setup_token_pty.rs` | dashboard startup beside invalid would-be authority and automation-store files, resize, scripted profile Add/Edit/Rename/Remove with persisted-state checks and secret-reference non-disclosure, `Ctrl-C`/normal exit, output synchronization, and terminal restoration; plus guided setup-token preflight preservation, protected wrapped-paste handling, queued-input draining into a next-shell check, cancellation, signals, and bracketed-paste cleanup |
| Toolchain and OS matrix | `.github/workflows/ci.yml` | Rust 1.89 check/tests on Linux and pinned Rust tests on native Linux, macOS, and Windows runners; the Linux job separately requires working `SO_PEERPIDFD` rather than accepting the old-kernel skip |
| Security and release gates | `.github/workflows/ci.yml`, `.github/workflows/release.yml` | formatting, Clippy, rustdoc tests, package creation, dependency policy, full-history secret scanning, checksums, SBOM generation, Sigstore bundles, and GitHub provenance |

The Unix runner suite depends on shell fixtures, so it's disabled on Windows. The native fake-vendor and CLI suites give process coverage there without a shell fixture. Platform-gated code still needs a native job on the operating system it targets.

The deterministic TUI tests cover editor input, the ordinary supported profile-auth forms, the Claude WIF form, form navigation, and non-disclosure of stored identity metadata. The dashboard deliberately has no Codex WIF enrollment and no authority-field editing. Separate temporary-root lifecycle tests cover the metadata mutations without reading a host keyring or starting a vendor CLI.

The real dashboard PTY suite takes a metadata-only profile through Add, Edit, Rename, and Remove. After every transition it reloads the persisted configuration. It also proves the profile's secret reference is never rendered and checks that the terminal is restored. It never calls login, logout, a vendor process, or a native keyring.

The Claude static-auth contracts prove that the selected credential reaches the expected local `claude auth status --json` route. They don't make a model request, so the public suite can't tell you whether the credential is valid remotely. That evidence only starts with a successful request in the protected qualification environment.

The Codex WIF contracts prove only a narrow set of things: strict metadata enrollment and validation, immutable persistence, fail-closed `login`, `logout`, `run`, and `env` boundaries, and doctor's runtime refusal without a Codex token probe. They keep three things apart: pure config-shape validation, the Git-worktree-ancestry check done at enrollment, and the explicit credential-check file probe.

The login/logout/run paths refuse before any filesystem inspection derived from the token path, and before any vendor launch. `env` refuses before it would export an unsupported `CODEX_HOME`. None of this proves a native Codex WIF environment contract, token exchange, principal/workspace verification, or workload qualification. That runtime doesn't exist in this release.

The automation wire/schema tests and the pure policy/lease-domain tests prove data shape, authority intersection, replay, deadline, fencing, renewal, and state-machine invariants. The sealed authority tests go further. They prove the strict file/configuration boundary, the canonical Ed25519 proof primitive, exact controller scoping, and the platform-specific evidence classifications.

On macOS, the end-to-end internal proof path needs both a configuration acknowledgement and a runtime opt-in, and it signs an exact `local-development` authorization. It is always development-unqualified.

On Linux, native CI exercises kernel peer credentials and requires atomic `SO_PEERPIDFD`. Pure parser and matcher negatives cover duplicate process IDs, exact live states, credential changes, changes to the executable's path, digest, device, or inode, unified-cgroup syntax, and the exact configured path. A separate one-field-at-a-time test covers every retained executable metadata field. Connection-only evidence is still not eligible for the verifier. The Linux record tests require:

- a close-on-exec `SOCK_SEQPACKET` channel
- verified `SO_PASSCRED`
- exactly one matching, non-truncated `SCM_CREDENTIALS` item
- closure and rejection of `SCM_RIGHTS`
- bounded payloads
- a proof binding specific to the payload

The native Windows job tests the shared zero-filesystem refusal path for unsupported targets. Other unsupported targets are not qualified.

The sealed-store tests are separate. On supported local filesystems they prove the internal durable request/replay and lifecycle transaction boundary, persistence of mutations made on the error path, capacity accounting, resource-lock compatibility, bounded retention and pruning, and a conservative terminal-only recovery gate.

They don't prove that the policy or authority input is fresh. The raw mutation methods stay private to the store. Renewal, close, and revoke are exposed only through journaled service facades, and those still need a current resolver/policy context. Even taken together, these foundations don't give you a production-qualified provider harness, a controller, cross-generation resume, or complete crash recovery. The authenticated service/MCP checkpoint is bounded and unqualified. Its projections never expose execution handles, row versions, or credentials.

Store tests run in temporary local roots, so they say nothing about SQLite WAL on NFS or any other network filesystem. Before it opens the production service, Linux deployment code will eventually have to verify that it's on a supported local filesystem. macOS stays development-only. Windows and the other unsupported store stubs must fail before they touch the filesystem.

Doctor policy-view tests may assert disabled/eligible levels, warnings for either explicit exception acknowledgement, and environment/role/caller counts. They must not render the underlying scope values. Passing them says nothing about lease readiness.

## Run the checks

These are the same local quality checks CI runs:

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --all-features --locked -- -D warnings
cargo test --all-targets --all-features --locked
cargo test --doc --locked
```

CI also builds an isolated, pinned Python environment from the hash-locked
`schemas/tests/requirements.txt` file and runs:

```bash
python3 schemas/tests/validate_contracts.py
```

That gate checks every published example and negative invariant against the
real Draft 2020-12 schemas, and verifies the public Ed25519 signing vector.

`--all-features` turns on the compiled `ctxlane-test-vendor` fixture. Default builds and installs leave it out. The feature exists only for repository tests. Don't use `cargo install --all-features --bins` for a production install, because that command builds the fixture target too.

While you're developing, you can run a single integration layer:

```bash
cargo test --locked --test cli_workflow
cargo test --locked --test error_contract
cargo test --locked --test config_v2_foundation
cargo test --locked --test automation_domain
cargo test --locked --test management_service
cargo test --locked --test migration_core
cargo test --locked --test migration_cli
cargo test --locked --test migration_locking
cargo test --locked --test migration_recovery
cargo test --locked --test v01_migration_compat
cargo test --locked --test branding_contract
cargo test --locked --test runner_contract
cargo test --locked --features test-fixtures --test native_vendor_contract
cargo test --locked --test tui_pty
cargo test --locked --features test-fixtures --test setup_token_pty
```

To run the sealed authority suites directly:

```bash
cargo test --locked --lib automation::authority
cargo test --locked --lib automation::attestation
```

If you're on a native Linux host whose kernel has to qualify for the future
deployment floor, require `SO_PEERPIDFD` rather than allowing the old-kernel
test skip:

```bash
CTXLANE_REQUIRE_SO_PEERPIDFD=1 cargo test --locked --lib \
  automation::attestation::linux::tests::native_socket_peer_credentials_are_kernel_derived \
  -- --exact
```

Upstream `SO_PEERPIDFD` needs Linux 6.5 or newer. If a deployment relies on a
vendor backport, that exact kernel has to be qualified. Also run the Linux-only
authenticated-record tests:

```bash
cargo test --locked --lib \
  automation::attestation::linux::channel::tests
```

On that host, these tests prove that the socket option is available, that the
pidfd identity is retained, and that the sealed `SOCK_SEQPACKET`/`SO_PASSCRED`
record checks hold. They don't prove private socket placement, listener
behavior, service composition, or production authority.

On Windows, also run `cargo test --locked --test migration_windows` for the native junction/reparse-point contract. `runner_contract` and `setup_token_pty` are Unix-only, so on Windows they contain no tests. Don't read those empty results as Windows coverage for the runner or the setup-token terminal. The native fake-vendor, migration, and CLI suites do still run there.

Check the minimum supported Rust version on its own:

```bash
rustup toolchain install 1.89.0
cargo +1.89.0 check --all-targets --all-features --locked
cargo +1.89.0 test --all-targets --all-features --locked
```

The repository toolchain is pinned in `rust-toolchain.toml`. The CI OS matrix runs on native GitHub-hosted runners. That's what it covers; it isn't a promise about every architecture, distribution, terminal, or vendor release.

## Coverage

CI measures region, function, and line coverage using Rust 1.97.1, `llvm-tools-preview`, and `cargo-llvm-cov` 0.9.0:

```bash
rustup component add llvm-tools-preview --toolchain 1.97.1
cargo install cargo-llvm-cov --version 0.9.0 --locked
CI=true GITHUB_EVENT_NAME=push cargo +1.97.1 llvm-cov \
  --all-targets --all-features --locked --summary-only \
  --fail-under-lines 70 \
  --fail-under-functions 60 \
  --fail-under-regions 75
```

One data point: on 2026-08-21, for commit `d28a8a7` on macOS arm64, the exact command above (Rust 1.97.1, `cargo-llvm-cov` 0.9.0) ran 159 tests and recorded 79.47% region coverage, 63.81% function coverage, and 76.59% line coverage. The enforced floors are 75%, 60%, and 70%, respectively. Platform gating changes the test count and the compiled lines on Windows and Linux. For final release evidence, use the hosted CI and coverage reports for the exact published revision.

Treat coverage as a map of which Rust code ran. It isn't a security score, and it isn't a claim about provider compatibility. A host-only report leaves out code that only compiles for another operating system. Every final published measurement should record the revision, OS, architecture, Rust version, command, and tool version. Stable Rust's region instrumentation can't give a reliable branch percentage, so don't present an empty branch column as full branch coverage.

## P0 negative-security evidence

This matrix is the current local evidence for the identity-plane P0 security
and reliability cases. “Local” means synthetic, offline, and bounded. It is not
evidence about a protected production deployment.

| P0 case | Current local evidence | Status |
| --- | --- | --- |
| Replayed, conflicting, expired, revoked, cross-run, or stale-generation authority | Contract, lease-domain, store replay, process-journal, and fixed-harness binding negatives | Local refusal proven; native controller replay remains unqualified |
| Crash at lease/process boundaries | Store transaction rollback, commit-ambiguity, recovery-gate, process-journal, and terminal-only reconciliation tests | Local durable refusal/retry semantics proven; live service restart/failure injection remains open |
| Repository configuration or arguments widening authority | Runner tests reject provider routing, hooks, credential helpers, arbitrary executable paths, loader overrides, and bypass flags before vendor launch | Local refusal proven |
| Explicit profile selection versus active context and directory binding | Service regression selects the signed profile explicitly, varies ambient context/binding metadata, and tolerates corrupt mutable state without consulting it | Local independence proven; protected controller qualification remains open |
| Secret/log/evidence disclosure | Strict public DTOs, MCP projection tests, redacted errors/debug implementations, fake-harness empty environment, and Runmill evidence/telemetry tests | Local synthetic-secret absence proven; native provider memory/process-tree qualification remains open |
| Control/execution socket isolation | Linux pathname snapshot negatives cover regular files, symlinks, unsafe modes, writable parents, and replacement; Runmill stream transport is explicitly unqualified | Local path hardening proven; actual tool-sandbox denial requires protected Linux execution |
| Native provider principal/workspace and credential isolation | Codex WIF metadata/token evidence is fail-closed; provider adapter and fixed harness report unqualified where native proof is absent | Not achieved locally; protected provider qualification required |

A “local refusal proven” row does not mean production-ready, so don't promote
it to that. The protected qualification gate has to run the native Linux
socket, process, sandbox, provider, and crash tests on the exact deployment
image, and record only non-secret evidence references.

## What remains private or manual

The public automated suite has to stay offline and free of credentials. Everything below needs a protected qualification environment instead:

| Area | Required qualification |
| --- | --- |
| Live Claude and Codex | login, status, one harmless request, logout, and re-login with approved official CLI versions and disposable test identities |
| Native OS keyring | store, read, delete, missing item, locked store, consent prompt, and access control on each supported OS |
| Claude WIF | real identity-provider issuance, official Claude exchange and refresh, expiry, rotation, denied exchange, and upstream revocation |
| Codex WIF | first implement the native runtime boundary; then qualify token-file race resistance, official version, identity and workspace verification, exchange/refresh, expiry, rotation, denial, and revocation |
| Linux automation authority | qualify the already-composed sealed authenticated-record receiver, listener, and service facade on Linux 6.5+ or the approved backport, including private socket placement, protected procfs/cgroup v2/systemd deployment, root/operator-managed authority and executable paths, executable and filesystem semantics, descriptor-delegation refusal, loader/environment/ptrace assumptions, and controller sandbox exclusion; the composed path remains unqualified until these gates pass |
| Billing and workspace | confirm the selected account, organization/workspace, and billing destination through vendor-supported account controls |
| Windows runtime | native `.exe` discovery, ACL behavior, console/PTY restoration, argument handling, process exit/signal behavior, and installed vendor launchers |
| Release signing | Authenticode, Apple Developer ID signing, and macOS notarization when required; the public workflow currently supplies checksums, Sigstore bundles, SBOMs, and GitHub provenance |

Live qualification output stays out of the repository. Record only the date, OS, architecture, official vendor version, auth mode, result, and the approved evidence location. Never commit account identifiers, token material, vendor state, keyring references, raw environment dumps, or billing records.

See [Compatibility and validation status](compatibility.md) for the deployment checklist and known limits.

## Adding tests

Start at the lowest layer that can prove the behavior. Add a process-level test when the boundary itself matters.

- Put deterministic parsing and state transitions in unit tests.
- Use an explicit temporary `--root` for CLI tests. Do not read a developer home directory.
- Use injected secrets or synthetic markers. Do not open the host keyring.
- Keep guided-login tests synthetic. Prove initialization, the exact setup-token process call, wrapped-paste normalization, and malformed-input rejection without storing a real credential.
- Use the native fake vendor when executable discovery, stdin/stdout, environment, state, or exit status is part of the contract.
- Use a PTY only for terminal behavior. Always set a short timeout and verify terminal restoration.
- Keep TUI CRUD rules in deterministic form and metadata-store tests. Add only a small real-PTY journey, and don't claim it until it passes on the native CI targets.
- Add native platform coverage for platform-gated behavior. A cross-compile check can't prove runtime permissions or process behavior.
- Test the refusal path before the credential-access or vendor-spawn marker.
- Assert that diagnostics, records, and debug output do not contain the synthetic secret.

If you change a vendor contract, also update [Compatibility and validation status](compatibility.md) and say which live qualification has to be repeated.
