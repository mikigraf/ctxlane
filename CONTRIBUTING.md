# Contributing

Contributions are welcome, as long as they keep the security boundary small. `ctxlane` selects and isolates credentials for the official vendor CLIs. It is not an alternate API or OAuth client.

Please report security vulnerabilities through the private process in [SECURITY.md](SECURITY.md), not in a public issue or pull request.

## Development setup

Install Rust 1.89 or newer. The checked-in toolchain file picks the repository's development toolchain for you.

From a source checkout:

```bash
cargo build --locked
cargo test --all-targets --all-features --locked
```

Tests must not depend on real Claude/Codex accounts, keyrings, tokens, network access, or anything in your personal home directory. Use `tempfile`, `--root`, and the explicit fake-vendor executable flags instead.

If you're changing a process, credential, terminal, or platform boundary, read [Testing](docs/testing.md) first. It explains the automated test layers and the separate deployment-qualification process.

## Required checks

Run these before you submit:

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --all-features --locked -- -D warnings
cargo test --all-targets --all-features --locked
cargo test --doc --locked
```

If you have `cargo deny` installed, run it too:

```bash
cargo deny --all-features --locked check
```

CI repeats these checks across the declared matrix. It also runs dependency-policy checks, full-history secret scans, and coverage floors of 75% regions, 60% functions, and 70% lines. Lockfile changes should be intentional and reviewed. If you need to weaken a security or coverage gate, explain why and review the evidence it affects.

These focused commands are handy while you work:

```bash
cargo test --locked --test cli_workflow
cargo test --locked --test error_contract
cargo test --locked --test runner_contract
cargo test --locked --features test-fixtures --test native_vendor_contract
cargo test --locked --test tui_pty
```

The native fake-vendor suite is the offline, process-level E2E layer. It proves local wrapper contracts, not live provider compatibility. The Unix runner suite is disabled on Windows, so a zero-test result there tells you nothing about Windows.

## Change design

Prefer a narrow adapter around a documented, official vendor contract. Before adding any of the following, a proposal needs an explicit threat analysis:

- a provider or credential storage mechanism;
- OAuth, WIF, or credential-cache parsing;
- repository-local configuration or trust exceptions;
- custom endpoints/model providers;
- command hooks or plugin execution;
- remote services, telemetry, self-update, or credential synchronization;
- unsafe Rust.

A few hard rules. Don't add fallbacks that silently switch authentication modes, endpoints, accounts, or billing domains. Don't accept credentials in ordinary arguments. Don't use a shell to compose vendor commands. And don't inspect undocumented token internals just to make display output nicer.

## Testing expectations

Security-sensitive changes should test the failure case, not only the happy path. Depending on scope, cover:

- hostile argument preservation;
- environment sanitization and selected-secret isolation;
- output/debug redaction;
- invalid auth/billing/config combinations;
- symlink, ownership, mode, and path-search rejection;
- repository settings inspection;
- interrupted/parallel metadata updates and profile locking;
- vendor nonzero exit and signal propagation;
- non-interactive and untrusted-CI refusal.

Pick the lowest test layer that proves the rule. When the public process boundary is part of the behavior, add a CLI, fake-vendor, or PTY test. Platform-gated behavior needs a native job on that platform, because compiling alone can't prove ACL, terminal, or process semantics.

Validation against real vendors is manual or private, and it must use a disposable test account or an organizational test workspace. The public suite doesn't test live Claude/Codex login, remote WIF exchange, billing attribution, native OS-keyring prompts, Windows deployment behavior, Authenticode, Apple signing, or macOS notarization. Record versions and results in the approved private evidence system, and don't commit account output or state. Never put real credentials in fixtures.

Coverage measures which code ran. It says nothing about security or compatibility. Don't lower a coverage number by excluding hard modules, and don't add shallow assertions just to push it up. When you report coverage, include the revision, host, toolchain, exact command, and the region/function/line values.

## Documentation and compatibility

When behavior changes, update the command/configuration docs and the changelog. Don't claim an OS, vendor flow, keyring mode, signing mechanism, or release channel is tested unless the evidence exists. Deployment-specific results belong in qualification evidence, and please don't guess vendor version ranges.

Schema changes need a migration/downgrade plan and an update to `SCHEMA_VERSION`. A release must never silently reinterpret older metadata.

## Pull requests

Keep changes focused. In the description, explain:

- the problem and the intended behavior;
- the security/trust-boundary impact;
- the tests you ran, including OS limitations;
- the automated layer, and any private qualification that has to be repeated;
- documentation or migration impact;
- any vendor contract you rely on.

By submitting a contribution, you agree that it may be distributed under the Apache License 2.0.
