# Changelog

Notable changes to `ctxlane` go here. Once releases are tagged, the project follows [Semantic Versioning](https://semver.org/).

## Unreleased

No changes yet.

## 0.3.0 - 2026-08-30

### Added

- Added interactive dashboard forms for profile, context, and binding metadata. Press `a` to add, `e` to edit, and `d` to remove. `R` or `F2` renames a profile or context, or edits a binding path.
- Published closed Phase-0 JSON schemas, with matching Rust wire contracts, for signed work-order authorization, identity-lease requests and responses, readiness, stable refusal codes, and credential-isolation classification.
- Added pure, controller-neutral domains for automation policy intersection and the identity-lease lifecycle. They cover no-widening authority checks, replay binding, deadlines, fencing, renewal acknowledgement, and terminal-state invariants. These are library APIs only: they don't persist anything, access credentials, manage processes, or start a service.
- Added configuration schema v2. It introduces immutable, non-secret installation and profile UIDs, tracks the UIDs of retired profiles, and adds a validated per-profile automation policy that defaults to `eligible = false`. Valid config-schema-v1 stores are upgraded while holding the coordinated metadata locks.
- Added strict Codex WIF metadata enrollment in the CLI, plus pure config-shape validation. The dashboard doesn't expose the enrollment or authority fields. CLI enrollment checks Git-worktree ancestry without opening the token. Availability checks belong to the explicit credential diagnostics, and doctor skips the token probe. This release only covers enrollment: `login`, `logout`, `run`, and runtime readiness stay fail-closed before token-path traversal until a native Codex WIF runtime is implemented and qualified.
- Added a sealed, crate-internal SQLite foundation for the lease store and recovery gate on Linux and macOS. It atomically records initial requests, replay bindings, refusals, and append-only audit events. It is not a service. It doesn't activate leases or manage processes yet, and it makes no claim of production recovery. Windows and other unsupported targets refuse this store boundary before touching the filesystem.
- Moved the sealed lease store to schema v2. This adds exact frozen-v1 qualification, lossless monotonic snapshots of the high-water mark and renewal anchor, replay reconstruction across all eight statuses, semantic audit-chain validation, and redacted recovery evidence with keyset pagination. Cross-generation resume and lifecycle mutation are still deliberately unavailable.
- Moved the sealed store to schema v3. It adds store-private transactional activation, renewal acknowledgement, close/revoke/error/expiration, four-dimensional capacity, terminal-only recovery of prior generations, and audited pruning with seven-day retention. When a domain error fails closed, its resulting clock or terminal transition is still committed. None of this is wired up yet. It doesn't authenticate a caller, prove the current policy or controller is fresh, reconcile or launch processes, resume an old generation, or expose service authority.
- Added a durable per-profile automation fence. It is placed before unresolved requests, keeps the legacy alias and UID lifecycle locks, and holds one resource lock per active lease (exclusive, or shared where that has been rigorously qualified). Ordinary standalone use or mutation of a fenced profile is refused without opening the automation database. Unrelated and metadata-only workflows are unaffected.
- Added a separate sealed, crate-internal checkpoint for `config/automation-authority.toml`. It includes a strict, closed version-1 loader that is read-only, owner-private, and capped at 1 MiB; installation/host binding; exact service and controller scopes and ceilings; canonical Ed25519 primitives for verifying work orders; redacted views; macOS local-development evidence; and Linux connection-origin process/deployment attestation. It isn't wired up and exposes no operator command, listener, lease authority, or public API. Unsupported targets refuse before any filesystem access on the authority path.
- Added an explicit Linux-only automation service checkpoint, a crate-private authenticated MCP dispatcher, an optional STDIO connector, and schema-v4 process journaling and recovery. The mutating and execution surfaces are only available in an explicit source build with the `unqualified-automation` feature. They stay fail-closed and make no claim of production qualification.
- Added a credential-free execution bridge to a fixed fake harness, for qualifying the lifecycle with synthetic runs. Native provider execution is still unavailable, and `production_qualified` is still false.

### Changed

- Moved the Homebrew, Claude Code, and Codex first-run paths to the top of the README, and made the v0.1 migration and verified release evidence clearer.
- Package description, command help, and the dashboard now all describe the tool the same way: local account isolation.
- Added exact selected-profile recovery hints for missing credentials without exposing opaque keyring handles.
- Completed argument descriptions and copyable examples on the remaining high-value CLI help surfaces.
- Documented the automation identity-plane architecture, authority matrix, platform boundary, fencing and renewal rules, fixed-harness boundary, and the seven-day audited-retention contract. The current binary is still explicitly unqualified for production automation.
- Profile Rename now keeps private vendor state and the secret reference, and updates context links. Context Rename refuses to change the name of the active context. For any other context, it updates the default and directory-binding references. Binding Edit can change both the path and the context.
- Made it explicit that ordinary CLI/TUI account switching and supported local vendor workflows are standalone. They don't depend on a service, controller, MCP, ASF, or Runmill. This tranche ships no lease-service, controller, or automation-MCP runtime. ASF and Runmill appear only as optional examples of future integrations.
- Added standalone boundary regression tests. They run ordinary CLI flows and real dashboard PTY flows next to deliberately invalid would-be authority and lease-store files, and prove those files neither affect standalone operation nor get changed by it.
- Doctor now reports whether automation policy is disabled or eligible, warns when either explicit exception is acknowledged, and shows environment, role, and caller scopes only as counts. It tells you what the policy is. It says nothing about lease readiness.

### Fixed

- Hardened the bounded service transport, request deadlines, child custody and reaping, drain/finalization, and process-journal recovery. When cleanup is uncertain, that is now reported explicitly and fails closed.
- Qualified platform-gated automation code on Linux, macOS, and Windows, and fixed race handling in native CI. The supported runtime surface did not grow.

### Security

- Dashboard forms only touch metadata. They never read or delete keyring credentials, and never start a vendor CLI. Removing a profile from the dashboard keeps its keyring credential. Its immutable managed vendor state is left detached in place, and is never automatically reused or cleaned up.
- If keyring cleanup fails during `profile remove --delete-secret`, the profile metadata is now restored when rollback succeeds. If rollback fails too, both failures are reported explicitly.
- Defined the signed work-order and lease wire surfaces so that none of these can appear as contract fields: credentials, credential paths, vendor homes, reconstructed environments, prompts, source, tool input, or model output.
- Linux peer/process evidence stays ineligible for the verifier and is classified as connection-origin attestation only. The runtime requires atomic `SO_PEERPIDFD` support. Before a Linux request can carry authority, any future listener must add `SO_PASSCRED` and matching per-frame `SCM_CREDENTIALS`. macOS remains explicitly opt-in and development-unqualified.
- Profile lifecycle and vendor-home locks are now bound to immutable profile UIDs, so they hold across renames. UIDs of removed profiles are retired and can't be reused.
- `ctxlane env` now refuses contexts that select Codex WIF, so an exported `CODEX_HOME` can't be used to get around the unqualified native-runtime boundary.
- On Linux, the fixed-harness child's descriptor table is now sealed before `exec`, and post-exec `/proc` attestation is kept. Ambient supervisor descriptors can no longer leak into the credential-free harness.

## 0.2.0 - 2026-08-21

### Changed

- Renamed the package, library, executable, platform application identity, new keyring service, shell selector, release artifacts, and documentation from `aictx` to `ctxlane` for version 0.2.0.
- Added explicit, copy-only `ctxlane migrate aictx` and recovery commands. Legacy metadata, vendor state, and credential references are left unchanged. Advisory lock files may be created or normalized while the copy is coordinated.
- Added `ctxlane init --fresh` and `ctxlane init --guided --fresh` for when v0.1 metadata is detected but you want a separate, empty store anyway.
- Reworded the public product description around account selection and profile separation. `profile` is still the name of the CLI and configuration object.

## 0.1.0 - 2026-08-20

### Added

- Initial Rust implementation of the `aictx` CLI.
- Versioned profile, context, active-state, and canonical directory-binding metadata.
- Claude subscription setup-token, API-key, and WIF profile modes.
- Codex isolated ChatGPT OAuth, API-key, and managed-workspace access-token profile modes.
- Native OS-keyring storage for static credentials.
- Clean child-environment construction, direct argument forwarding, profile locks, atomic metadata writes, and owner/permission checks.
- Billing-domain banners and confirmation on context changes.
- Ratatui terminal dashboard for context selection, profile and binding inspection, and safe active-context changes.
- Status, credential availability, doctor, shell shims, non-secret environment selectors, and shell completion generation.
- Provider-neutral `--auth subscription` for profile creation. Vendor-native configuration and the compatibility auth spellings still work.
- Guided first-run setup for the `claude:personal` subscription profile through `aictx init --guided`.
- Homebrew installation through the `mikigraf/tap` third-party tap.
- Actionable error hints, close-name suggestions, command help examples, and machine-readable `doctor --json` readiness reports.
- Unit, CLI lifecycle, native fake-vendor, Unix runner, and PTY contract tests plus coverage-gated cross-platform CI and release scaffolding.

### Security

- Reject credential/endpoint routing and repository command hooks that could get around profile selection or exfiltrate a credential.
- Reject insecure/symlinked sensitive paths on supported Unix checks, executable self-recursion, and repository-local bare executable resolution.
- Refuse to use static secrets or cached Codex OAuth when inherited GitHub event metadata identifies a pull-request workflow. In CI or non-interactive runs, long-lived subscription/OAuth/access-token automation requires an explicit trusted-runner assertion.
- Produce keyless Sigstore bundles, checksums, an SBOM, and GitHub provenance for release assets, and scan repository history for committed secrets in CI.
- Put bounds on the local vendor version and authentication-status preflights, so a broken executable can't hang diagnostics or a run forever.
- Normalize safe line wrapping and indentation in raw setup-token pastes. Reject shell-style or ambiguous input before it reaches the keyring. Never execute pasted credential text.
- Keep local evidence about the Claude authentication route separate from remote validity. Remote validity only starts with a successful model request.
