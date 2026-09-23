# Automation identity plane

## Status and release boundary

The distributed default binary is standalone-safe. It omits the unqualified `exec`, `leases`, `mcp`, `service`, and profile-automation mutation commands. Those experimental command surfaces need a source build with the non-default `unqualified-automation` Cargo feature. The read-only automation diagnostics and the secret-free profile automation projection remain available by default.

This document is the Phase-0 security and architecture contract for evolving `ctxlane` into a local automation identity plane. Phase 0 defines authority, isolation, lifecycle, and integration ownership. The repository contains sealed implementation checkpoints and an explicitly unqualified service checkpoint. It does not yet qualify a production authority path.

The current `ctxlane` code is still a local account-isolation CLI and TUI plus an explicitly unqualified service checkpoint. It does not yet provide a supported production MCP server, complete durable lease recovery, readiness qualification, or a lease-enforced structured provider harness.

What the repository does contain:

- A sealed, crate-internal authority checkpoint. It validates an operator-owned file, implements strict canonical Ed25519 work-order proof verification, and produces platform-specific caller evidence.
- A separate sealed schema-v4 SQLite foundation. On Linux/macOS local filesystems it implements store-private request/replay, lease-lifecycle, four-dimensional capacity, audit, retention-pruning, process journaling, and recovery mechanics.
- The explicit Linux-only `ctxlane service start/status/stop` surface. It now composes the owner-private authority/store/listener only on a qualified service path. Stale markers, unqualified authority, and unsupported targets remain fail-closed. Its bounded MCP dispatcher, authenticated record receiver, and STDIO connector are implemented in the service composition, but remain unqualified.
- An explicit operator-owned activation-resolver seam for authenticated acquisition. The shipped runtime has no resolver. Instead of exposing an unresolved lease as authority, it atomically terminalizes an otherwise valid request as `profile-not-ready`.
- A crate-private fixed-fake harness boundary. It accepts only the existing sealed store admission token, preserves `Prepared` versus `AlreadyJournaled`, and binds service/fencing/policy/request digests. It rejects stale or mismatched evidence and supports deterministic in-process cancellation.
- The fixed-fake bridge. It launches only a credential-free `/bin/sleep` process with a cleared environment and null stdio, and retains it through controlled shutdown. It polls unexpected child exits into a worker-failed terminal record and reports no production qualification. It is not a production provider harness or sandbox.
- The optional `ctxlane mcp serve --stdio` command. It is only a transport connector to a future operator-owned authenticated socket. It is not an authority source and does not grant lease, lifecycle, or provider authority.

Production use of the automation identity plane is blocked until the later implementation phases pass, along with their Linux-native, controller-integration, failure-injection, recovery, credential-search, and negative-security tests.

The current checkpoint also contains a Linux-only fixed-process qualification
boundary and a store-private adapter that records non-secret birth evidence.
That child is deliberately a fixed `/bin/sleep` process, not a provider
harness. No service path can launch it without a future readiness and
operation-replay proof.

The production contract is:

> A coding-agent invocation receives exactly the provider identity authorized for its run and role, for no longer than the approved lease, with verifiable attribution and no dependence on global profile state.

The companion [threat model](../THREAT_MODEL.md) distinguishes current mitigations from these future requirements.

## Standalone operation and optional integrations

`ctxlane` is a standalone product. ASF and Runmill are optional integrations,
not runtime, build, configuration, or authentication dependencies.

- **Standalone interactive mode:** `ctxlane init`, profiles, contexts,
  directory bindings, login/logout, `ctxlane run`, and the terminal dashboard
  work without starting the automation service or configuring a controller,
  signer, authority file, lease store, or MCP client.
- **Future standalone automation mode:** any operator-trusted local controller
  may use the future service, execution gate, and MCP contracts when it
  satisfies the same authenticated-channel, signed-work-order, and policy
  requirements. No ASF or Runmill component is required.
- **Optional ASF/Runmill integration:** ASF may produce signed work orders and Runmill
  may act as a trusted controller and credential-free tool executor. This is
  one possible integration of the controller-neutral interfaces; none ships in
  the current binary.

Ordinary standalone commands never discover, auto-start, or depend on the
automation service, authority file, or lease database. There is one
intentional signal across that boundary: a deterministic per-profile fence in
the existing profile-lock directory. While unresolved automation state owns
that fence, commands that would use, export, migrate, edit, rename, or remove
that profile fail closed. Metadata-only listing, status, and context selection
stay standalone and available. No ordinary command opens or repairs automation
service or lease-database state.

The authority checkpoint has a separate read-only path,
`config/automation-authority.toml`. `ctxlane automation status` may report only
whether that path is present. It never reads or displays the contents. The
crate-internal loader is used only by the explicit, unqualified service
checkpoint and has no production-qualified call site. The loader:

- accepts only its closed version 1 and at most 1 MiB;
- requires an owner-private regular file and a trusted path, and refuses links
  and unsafe mutation;
- binds the prepared state to the expected installation UID and configured
  host identity;
- validates strict signing keys plus exact service limits, non-empty
  controller scopes, authentication/isolation exception permissions, rates,
  capacities, and lifetime ceilings.

No supported CLI/TUI command creates, edits, displays, or consumes this file.
This document intentionally does not define an operator-facing file syntax.

The internal store foundation keeps that boundary by construction. Only a
future explicit automation-service entry point may create or open
`state/automation/lease-store.sqlite3`. Metadata loading, profile and context
commands, login/logout, normal runs, doctor, and the dashboard do not. Its WAL
mode is qualified only for an owner-private local filesystem. NFS and other
network filesystems have no safety claim, and future deployment preflight must
reject them. On Windows and other unsupported targets, opening the automation
store fails before filesystem access, and ordinary interactive behavior is
unchanged.

## Published Phase-0 wire contracts

The closed JSON Schema 2020-12 contracts are published with the source and
release archives:

- [Signed work-order authorization v1](../schemas/ctxlane.work-order-authorization.v1.schema.json)
- [Identity-lease request v1](../schemas/ctxlane.identity-lease-request.v1.schema.json)
- [Identity lease v1](../schemas/ctxlane.identity-lease.v1.schema.json)
- [Capability-free MCP lease view v1](../schemas/ctxlane.lease-view.v1.schema.json)
- [Lease inspect parameters v1](../schemas/ctxlane.identity-lease-inspect.v1.schema.json)
- [Lease renew parameters v1](../schemas/ctxlane.identity-lease-renew.v1.schema.json)
- [Lease renew acknowledgement v1](../schemas/ctxlane.identity-lease-renew-acknowledgement.v1.schema.json)
- [Lease revoke parameters v1](../schemas/ctxlane.identity-lease-revoke.v1.schema.json)
- [Lease close parameters v1](../schemas/ctxlane.identity-lease-close.v1.schema.json)
- [Automation readiness v1](../schemas/ctxlane.automation-readiness.v1.schema.json)
- [Automation error v1](../schemas/ctxlane.automation-error.v1.schema.json)

[Schema rules](../schemas/README.md) define canonical request hashing, signed
work-order bytes, compatibility, and the secret boundary. Publishing the
contracts makes them reviewable. The sealed verifier now checks the canonical
signed authorization primitive, and the current authenticated service serves
bounded projections. That does not turn a verified proof into
production-qualified lease or execution authority.

## Product boundary

### ctxlane owns

- Claude and Codex profile definitions.
- Provider-specific authentication metadata.
- Isolation of provider-owned state.
- Automation eligibility for each profile.
- Caller authentication for identity requests.
- Identity lease issuance, renewal, fencing, revocation, expiration, and closure.
- Safe construction of the trusted provider-harness environment.
- Non-secret identity attribution and audit events.
- Provider identity preflight and runtime identity verification where supported.

### ctxlane does not own

- Backlog intake, task selection, planning, dependencies, or scheduling.
- Repository, GitHub, Linear, deployment, or cloud credentials.
- Agent prompts, tool policy, verification, review, PR creation, merge, or deployment.
- Durable delivery workflows.
- General-purpose secret storage.
- Arbitrary command execution exposed as an MCP tool.
- Model-driven profile creation, login, profile editing, or trust-policy changes.

### Controller-neutral ownership

| Concern | Owner | ctxlane interaction |
| --- | --- | --- |
| Work obligation and closure target | Trusted work-order signer | Included as signed references in a lease request |
| One delivery attempt | Authenticated trusted controller | Requests, uses, renews, and closes identity leases |
| Model-provider identity | ctxlane | Authoritative |
| Repository or delivery credential | Controller or external orchestrator | Never stored or issued by ctxlane |
| Backlog credential | External orchestrator | Never enters ctxlane or an agent process |
| Tool execution sandbox | Controller-owned credential-free executor | Must exclude ctxlane control channels and provider credentials |

For a future optional ASF/Runmill integration, ASF would be the work-order
signer and external orchestrator, while Runmill would be the trusted controller
and tool executor. A standalone deployment would supply those roles
independently.

## Target architecture

```text
Trusted work-order signer
      │ signed Work Order
      ▼
Authenticated local controller
      │ MCP control requests
      ▼
ctxlane MCP adapter ───────► ctxlane lease service
                                  │
                                  ├── secure metadata and lease journal
                                  ├── provider identity validation
                                  └── local execution gate
                                           │
                         fixed trusted provider harness
                                           │ structured tool requests
                                           ▼
                           credential-free tool executor
```

The MCP adapter may run over STDIO for local development and single-host BYOC deployment. The production lease service must have a durable journal and a local authenticated execution channel. On Linux, the preferred channel is a private Unix-domain socket with peer credentials. The socket must not be visible inside the repository sandbox.

The provider harness is trusted and may receive the model-provider credential. Tool execution is separate. Model-proposed tool calls go to the controller-owned executor, which runs them in a credential-free sandbox. Runmill could supply that executor in a future optional ASF integration. Existing direct vendor CLI execution remains a local-development backend. It is not what the production credential-isolation claim rests on.

### Phase-0 topology decisions

- The existing `ctxlane` binary hosts the explicit service and MCP adapter modes. Phase 0 does not introduce a separate service executable. The current service startup gate remains fail-closed.
- One future host service must support multiple independently authenticated controllers. Every controller receives its own caller identity and authorization scope. Controller concurrency never falls back to the global active context or directory bindings.
- Linux is the only production automation platform. macOS is supported for local development and contract testing only. On Windows and all other unsupported targets, the automation service, MCP, lease, and execution entry points must refuse before credential access, harness launch, network activity, or authority-bearing state mutation. Existing interactive behavior remains separate.
- Production STDIO MCP is framing, not authentication. The allowlisted adapter must open the fixed operator-owned service channel itself after exec, or connect immediately before exec without changing PID. A supervisor-created connected descriptor delegated from a different opener is rejected, because the opener and record credentials differ. No delegation protocol exists. The adapter must not discover an ambient untrusted socket, trust environment-supplied identity, infer authority from parentage, or fall back to an unauthenticated in-process lease service.
- The service channel and all provider state remain outside repository and tool-execution sandboxes.

## Authority matrix

This is the target service authority matrix. The current sealed authority and
attestation values are evidence objects only:

- Linux connection-origin evidence is verifier-ineligible.
- Only the sealed payload-bound authenticated-message evidence is
  verifier-eligible.
- macOS evidence is explicitly development-only and unqualified.

The explicit Linux service opens the listener only after the owner-controlled
authority and Linux peer-policy checks pass. Its service and MCP composition
remains an unqualified integration checkpoint. Private Linux lifecycle mutation
is journal-wired behind the authenticated channel. Public MCP lifecycle remains
refusal-only. No lease-enforced provider harness is provided.

| Actor or input | Authentication or trust basis | Permitted authority | Explicitly denied authority |
| --- | --- | --- | --- |
| Platform operator | Local operator identity plus owner-controlled CLI and metadata permissions | Create and maintain profiles; enable automation; edit caller, role, environment, concurrency, harness, and signing-key policy; inspect and revoke leases | Supplying credential values through MCP; delegating policy editing to a model, repository, or coding worker; changing the fixed Phase-0 retention |
| Trusted work-order signer | Signature verifiable by an operator-configured Ed25519 public key | Authorize the canonical work-order digest reference and its bounded tenant, run, attempt, role, repository, profile, and validity claims | Direct service access unless separately authenticated as a controller; widening operator policy; receiving a provider credential |
| Trusted local controller | Authenticated Linux service channel bound to peer UID/GID, trusted executable path and digest, and expected service-manager/cgroup identity | Submit an explicit profile and signed work-order reference; list permitted non-secret profile readiness; acquire, inspect, renew, close, or revoke leases within its scope; start the fixed harness through an opaque execution handle | Editing profiles, policy, signing keys, or credentials; using active context or bindings for selection; receiving secret or vendor-home paths; arbitrary host execution |
| Production STDIO MCP adapter | Inherited already-authenticated service channel; STDIO itself grants nothing | Translate the bounded MCP schemas to the service and return non-secret results | Authenticating a controller, computing policy, opening a service channel for an arbitrary caller, storing credentials, or becoming a lease authority |
| `ctxlane` lease service | Operator-owned configuration, authenticated channels, verified signed references, durable state, and runtime checks | Compute effective policy; issue, fence, renew, revoke, expire, and close leases; gate the fixed harness; resolve the credential internally; emit non-secret attribution | Scheduling work, issuing GitHub/backlog tokens, exposing credentials or paths, accepting client policy as authoritative, or running arbitrary commands |
| Fixed provider harness | Operator-configured executable and structured protocol, launched by the service for one lease and generation | Receive exactly one selected provider identity and its lease-isolated state; communicate with the provider; emit structured tool requests; acknowledge renewal generations | Choosing a profile, editing policy, acquiring another lease, continuing on a stale generation, exposing credentials to tools, or executing arbitrary client-supplied programs |
| Tool sandbox and coding agent | Untrusted workload constrained by the controller-owned executor | Execute structured tool requests under controller policy without provider credentials | Reaching service or execution channels; reading provider credentials or vendor homes; selecting identity; invoking the harness directly; editing ctxlane state |
| Repository content, unsigned request fields, active contexts, and directory bindings | Untrusted or ambient input | Narrow execution only where an operator policy explicitly permits a repository constraint | Granting, selecting, extending, or widening automation identity authority |
| CLI `--trusted-runner` assertion | Human- or workflow-supplied compatibility flag | Satisfy the documented assertion requirement for existing non-production CLI flows | Authenticating a production controller, enabling an automation profile, overriding policy, or authorizing a lease or harness |

Authority requires both authenticated transport identity and authorized workload intent. A valid controller without a valid signed work-order reference is refused. A valid signature that arrives through an unauthenticated or mismatched controller is also refused.

## Caller authentication and channel binding

The sealed Linux checkpoint attests the process that opened a Unix-domain
socket. It requires `SO_PEERCRED` and atomic `SO_PEERPIDFD` (upstream Linux 6.5
or a qualified backport). It retains the pidfd and fails closed when that
facility is unavailable. It then verifies:

- the pidfd's kernel-reported PID and liveness;
- stable process PID, start time, and all real/effective/saved/filesystem
  UID/GID values;
- the configured canonical native executable path, bounded SHA-256 digest,
  device/inode, and retained metadata snapshot;
- one protected unified cgroup v2 path whose final component is the configured
  systemd service unit;
- a stable boot identity.

The attestation binding includes the authority configuration digest and the
host, subject, process, executable, and deployment observations. All of them
are revalidated.

That result is named connection-origin attestation. It is not production
caller authority. A connected descriptor can be inherited or delegated to
another writer, so the verifier rejects connection evidence.

A sealed receiver works at the message level instead. It:

- requires a close-on-exec Unix `SOCK_SEQPACKET` channel;
- enables and reads back `SO_PASSCRED`;
- receives one bounded kernel record;
- requires exactly one non-truncated `SCM_CREDENTIALS` item whose PID/UID/GID
  match the retained, still-live opener;
- rejects missing, duplicate, changed, or unknown ancillary data;
- closes and rejects every delivered `SCM_RIGHTS` descriptor;
- revalidates the opener before and after receipt.

Its non-cloneable evidence owns the exact payload and binds that payload digest
to the retained connection evidence. Only this message evidence is Linux
verifier-eligible. The receiver remains crate-internal. Its explicit service
consumer is implemented and admits the listener only after the configured
checks pass. It remains an unqualified integration checkpoint rather than
production authority.

Every future production controller channel must additionally satisfy all of
these checks:

1. A private Linux Unix-domain service channel supplies kernel peer credentials whose UID and GID match operator policy.
2. The peer process resolves to the operator-allowlisted canonical executable path, and the executable content matches its trusted digest.
3. The peer process belongs to the expected systemd unit and cgroup recorded for that controller deployment.
4. The socket and inherited channel are absent from the repository and tool sandboxes.

A missing, unreadable, unsupported, or mismatched attribute fails closed. No single attribute is enough on its own:

- UID/GID alone is insufficient because another same-user process may share it.
- Path alone is insufficient because content can be replaced.
- Digest alone is insufficient because a copied executable can run outside the supervised deployment.

Connection-origin attestation also does not cover dynamic loaders or libraries, environment or arguments, in-memory mutation or ptrace, unusual or network-filesystem semantics, or a writer using a delegated connected descriptor. Protected deployments must qualify those residual trusted-computing-base assumptions. They must not treat this checkpoint as a general process-integrity proof.

The future service must support multiple controllers concurrently. Each allowlist entry has a stable caller subject, independent lease scope, and independent rate and capacity accounting. Client-supplied caller names are diagnostic only and never override the authenticated subject.

For production STDIO, the allowlisted adapter must open the fixed private service channel itself after exec, or connect immediately before exec while keeping the same PID. Passing a supervisor-opened connected descriptor to a distinct adapter process is not supported. `SO_PEERCRED` identifies the opener while `SCM_CREDENTIALS` identifies the writer, and the receiver rejects the mismatch. The adapter refuses when channel or record identity is absent or invalid. Stdin and stdout carry MCP frames only. Possession of those streams, process parentage, environment variables, and `--trusted-runner` do not authenticate the caller.

## Signed work orders and effective policy

The sealed authority loader stores only prepared, operator-approved Ed25519 public verification keys. It requires exact lowercase `ed25519:` public-key encoding and rejects weak keys. Every unique key ID must be referenced by at least one exact controller scope. The loader never loads a private signing key. Signing private keys remain with the operator's chosen signing system and never enter `ctxlane`.

A lease request carries a versioned signed work-order digest reference. Its canonical signed envelope binds:

- the signing-key ID and client request ID;
- the tenant, work-order ID and digest, and run and attempt IDs;
- the role, provider, immutable profile UID, and explicit display alias;
- the repository/workspace identity and environment;
- the validity bounds and maximum TTL/session authority;
- the schema version.

Changing any bound value invalidates the signature.

The internal verifier reuses the published canonical signature message. It accepts only the canonical 64-byte unpadded base64url signature form and uses strict Ed25519 verification. It enforces validity plus every configured authorization key/scope and TTL/session ceiling. Key, signature, and authorization failures collapse into one redacted error. The verifier's unforgeable result remains bound to the current authority configuration, authenticated message, host, assurance, and payload-specific attestation binding.

The explicit service consumes this verified result for one bounded acquisition request. It remains crate-private and does not itself provide production lifecycle, execution, or provider authority. The service parses the authorization from those same authenticated payload bytes; passing a separately sourced authorization would break the binding. Two kinds of evidence are verifier-eligible: the explicitly unqualified macOS local-development message and the sealed Linux authenticated-message evidence. Linux connection-origin evidence is rejected.

The parsed top-level `client_request_id` is a service-global replay key. After strict decoding and transport authentication, the service looks it up under the global idempotency lock, before any semantic evaluation.

Replay state lives in two places. The v1-v4 request record durably records its canonical request digest and the authenticated caller and host. The sealed lifecycle-operation journal separately records renew, revoke, and close reservations/results, and refuses pending or conflicting retries.

An exact retry returns the recorded lease or lifecycle receipt, but only when every recorded binding matches. A changed request, or reuse across callers or hosts, returns the pre-lease `idempotency-conflict` error. That error carries no lease ID and discloses nothing about an existing request or lease. Production qualification still requires binding the operation replay record to the current authority/controller configuration epoch before a real provider harness is enabled.

The signed envelope contains the same ID as an authority gate. A fresh top-level ID paired with an envelope that signs another ID can create a durable `work-order-authorization-mismatch` refusal. It cannot create additional authority. These rules are controller-neutral. They would apply equally to future standalone automation and to optional controller integrations.

The signed envelope expresses the maximum requested authority. It does not override local policy. Its `expires_at` value bounds all derived lease authority, not only the window in which the request may be presented. Acquisition refuses a requested TTL that would cross that time. The service sets the lease's maximum expiry to the earlier of two times: the signed expiry, and the issued time plus the signed maximum session. Renewal and launch recheck that bound. The service computes the effective policy as the intersection of:

- operator-owned profile and automation policy;
- the authenticated controller's allowlist and host limits;
- the verified signed work-order constraints;
- current service, provider, role, environment, concurrency, TTL, and isolation limits.

The service serializes that result with a versioned canonical encoding and computes the effective policy digest. A successfully resolved lease persists and returns that digest as non-secret attribution. The service revalidates it at launch and renewal. `REQUESTED` and `REFUSED` responses keep the field null.

A v1 request always includes `policy_digest`. A `null` value means the client makes no equality assertion. A non-null digest must match the server-computed value, or acquisition is refused. In either form, the client field is never authority and cannot widen effective policy.

The explicit service verifies the authenticated request and signed Work Order,
and records global replay state. It then delegates current profile/readiness
and provider identity resolution to an operator-owned activation resolver.
Before the store can activate the lease, the resolver result is checked against
the exact request, authenticated caller, authenticated host, and policy-digest
expectation. If no resolver is installed, or the resolver returns a
non-capacity refusal, the service durably commits a `REFUSED` response
(`profile-not-ready` by default). Capacity remains a store-side atomic recount.
It cannot be supplied as a caller-side refusal. This boundary is deliberately
useful for a future standalone controller or an optional ASF/Runmill
integration. Its default runtime, though, is not a production identity provider
or harness composition.

The current CLI provides a local, operator-only `profile automation enable|disable` surface for validated profile policy edits. Signing-key and authority-file management remain future operator surfaces. No current command creates, edits, displays, or consumes those files, and creating the internal file by hand does not enable a listener or service. MCP, repositories, work orders, controllers, and harnesses may not create, edit, enable, or widen a profile's automation policy. Work-order and repository constraints may only narrow authority.

## Stable profile identity and state isolation

Every profile receives an immutable internal profile UID. The human-readable `claude:name` or `codex:name` reference is a renameable alias. Renaming preserves the UID; removal never permits UID reuse. Leases, policy, audit events, provider-state ownership, principal verification, and concurrency accounting bind to the UID and record the display reference only for diagnosis.

The sealed lifecycle checkpoint implements the profile interlock before any
`REQUESTED` row is published. The sequence is:

1. A new request first performs its global replay lookup. An exact replay or an
   idempotency conflict returns before any profile lookup or fence access.
2. Only an unseen key resolves the current profile, under its legacy
   alias-exclusive and immutable UID-lifecycle-exclusive locks.
3. The service creates and synchronizes the marker, retains the alias lock, and
   converts the lifecycle lock to shared.
4. It then starts a second replay-first transaction, which may insert
   `REQUESTED`.

A syntactically valid request for a missing profile, or one with a provider
mismatch, goes a different way. It is inserted as `REQUESTED` plus terminal
`REFUSED` in one transaction. That leaves neither an unfenced unresolved row nor
an arbitrary marker.

The marker path is
`state/profile-locks/<profile_uid>-automation.fence`. Its closed version-1 text
binds the installation UID, the immutable profile UID, a random fence ID, and
one exact provider/profile alias captured as the representative at publication.
The bytes do not enumerate every alias retained later for recovery.

On Linux and macOS the marker is created with exclusive no-follow semantics and
`0600` mode. It must remain a current-user-owned regular single-link file. It is
bound to its opened inode, exact canonical bytes, and full metadata snapshot.
The file and parent directory are synchronized before `REQUESTED`. Deletion
rechecks that complete binding and synchronizes the parent again. All
service-held marker and lock descriptors are close-on-exec.

New profile lock files are likewise created owner-private and close-on-exec.
Pre-existing lock files that are group/other-accessible, symlinked, or multiply
linked are refused without chmod normalization or target mutation. Operators
must repair or remove an obsolete unsafe lock explicitly, after verifying that
it is not in use.

Any object or ambiguity at that deterministic marker path makes ordinary
profile use fail closed, under the already-held UID lifecycle lock. This covers
vendor runs, login/logout, credential/readiness inspection, doctor vendor-state
inspection, `ctxlane env`, and vendor-state migration. It also covers profile
edit, rename, and removal. The check is local. It never opens the service,
authority file, or lease database. An unrelated profile and metadata-only
commands remain independent. Windows and other targets do not implement the
sealed automation fence and keep ordinary behavior unchanged.

`REQUESTED` and `ERROR` are unresolved. So are active, renewing, quarantined,
recovery-required, and nonterminal reservation/process records. A crash after
marker publication therefore leaves a deliberate false-positive fence.

Readiness recovery scans and validates every marker and rejects an alias
claimed by multiple UIDs. It acquires the complete canonical lock set before
reopening any marker. For each UID, that set includes:

- the marker's representative legacy alias;
- the current same-provider config alias, when one exists;
- the UID lifecycle lock.

While recovering eligible prior-generation `REQUESTED`/`REFUSED` rows, recovery
may nonblockingly extend the live guard with another exact same-provider
historical alias. The marker remains representative and is not rewritten.
Every retained alias stays exclusive until the UID's complete blocker set is
empty. A provider mismatch within one combined UID fence is unsafe. It is not
treated as an extensible alias history. Recovery exposes no vendor-use
authority and never silently adopts or clears an orphan.

Removal is permitted only after a fresh database transaction proves the
complete same-profile blocker set empty while the lifecycle lock is exclusive.
When clearing cannot finish, the result is one of two opaque holders:

- A retryable holder. Ordinary lifecycle-lock contention produces one. After
  the contender exits, the surviving store may retry the zero-blocker clear. A
  transient database-read failure is likewise retryable, but only when a
  validated downgrade restores the ordinary shared guard.
- A hard-deferred holder. Marker, identity, lock, I/O, transaction, unlink, or
  synchronization ambiguity that cannot be safely revalidated produces one. It
  retains every acquired legacy alias and the best available lifecycle/marker
  state until fresh process recovery. In particular, a parent-directory
  synchronization failure after a successful unlink can leave no marker
  pathname. The live holder then retains the lifecycle lock exclusively, as
  well as every alias lock.

If initial startup recovery itself fails before a StoreCore exists, only the
durable marker and the process-down fail-closed boundary remain. There is no
surviving process in which to retain those descriptors. Current binaries still
refuse any object or ambiguity at the marker path. A legacy binary that does
not understand the marker is not excluded after that failed process exits.
This matters most when marker corruption prevents recovery from deriving a
trustworthy representative alias. That cross-version failure case remains
unqualified.

While the service process lives, the retained legacy alias-exclusive lock
drains and excludes v0.2 runners, which know only the renameable alias lock.
This is not yet a crash-continuity claim for old binaries. After a service
`SIGKILL`, an old binary does not understand the durable marker and can reuse
the profile. That mixed-version case remains unqualified until the future
supervisor receives an authenticated duplicate of the legacy alias and
per-lease resource lock open descriptions, and retains them for the child
lifetime. Ordinary child processes do not inherit these close-on-exec
descriptors.

The opaque per-lease resource guard is bound to the resource mode of the
validated effective policy:

- Exclusive policy takes the UID resource lock exclusively.
- Shared policy may take it shared only for two combinations: exactly
  credential-isolated plus stateless state, or per-lease-isolated credentials
  plus per-lease-isolated state. Every lease retains its own guard.
- Copied-credential-development profiles always stay exclusive, including on
  the local-development and PR-review exception paths.

Shared guards may coexist with each other. They exclude every ordinary profile
consumer, which continues to take the UID resource lock exclusively.

The lock mode is a compatibility interlock, not isolation proof. Mutable
concurrent leases still require distinct qualified writable homes, plus proof
that vendor-owned state outside those homes cannot cross leases.

Per-lease state paths remain internal. MCP and controller responses expose neither a vendor-home path nor a credential path. A terminal lease cannot make its mutable state available to a later lease until cleanup and identity checks complete. Detached or quarantined state is never selected by name or silently reused.

## Lease fencing, renewal, and recovery

Each lease binds its immutable profile UID, authenticated caller, signed work-order digest reference, run, attempt, role, repository/workspace, server-computed policy digest, issue and expiry times, maximum lifetime, and fencing generation.

Renewal is a fenced state transition:

1. The service reauthenticates the controller, re-verifies the original signed authority, recomputes current effective policy, and checks the maximum lifetime.
2. It transactionally persists the renewed expiration and a strictly greater generation before returning renewed authority.
3. An attached harness must acknowledge that exact generation over its authenticated execution channel within the bounded acknowledgement window.
4. Until acknowledgement, the renewal is not reported as usable. A missing, late, or mismatched acknowledgement revokes the lease, fences new access immediately, records the reason, and terminates the harness after the bounded grace period.

Once rotation is persisted, the old generation cannot launch, reconnect, or perform another privileged provider operation. Revocation, expiration, service restart, and recovery apply the same fail-closed generation checks.

The current sealed store (schema v4):

- preserves the monotonic high-water and interval anchor needed for lossless snapshots;
- validates the complete per-lease audit chain;
- reconstructs every status on exact replay;
- exposes only redacted, non-resumable recovery evidence;
- refuses readiness while unresolved prior-generation state exists.

Store-private transactional writers cover activation, renewal intent and acknowledgement, close, revoke, error, deadline enforcement, four-dimensional capacity, terminal-only prior-generation recovery, process journaling, and audited pruning. They commit a changed fail-closed snapshot even when the domain operation returns an error.

Those writers do not form an authority boundary by themselves. The only
crate-level service entry points are the authenticated activation wrapper and
the explicit resolver seam. A row version or policy digest does not prove that
operator profile policy, readiness evidence, authority configuration, or a
controller epoch is current. Before returning authority, the resolver must
authenticate and bind each message's verified Work Order, acquire and retain
the profile fence, and evaluate current profile policy and readiness.

Pure policy evaluation must not durably decide capacity from stale
caller-supplied usage. Only the activation transaction's fresh recount may
produce `capacity-exceeded`. The current checkpoint still has no process
lifecycle wire protocol, no lease-enforced provider harness, no
cross-generation execution resume, and no complete CTX-LEASE-007 recovery.

## Fixed structured harness

The production execution gate accepts an opaque lease handle and a bounded structured request for the operator-configured provider harness. It does not accept a shell command, an arbitrary executable path, a caller-controlled environment, a credential reference, a vendor-home path, or an unrestricted argument vector. Executable selection, canonical path, digest, provider compatibility, and allowed structured fields all come from operator-owned policy.

The harness alone may receive the selected model-provider credential. It speaks the provider protocol and emits structured tool requests to the controller-owned executor. That executor runs requests in a credential-free sandbox that cannot reach ctxlane channels or provider state. Runmill could implement this role in a future optional ASF integration. A direct vendor CLI backend is development-only, as is any backend that lets model-controlled subprocesses inherit provider credentials. Neither can support the production credential-isolation claim.

## Audit retention and pruning

Lease and authority events are append-only during their retention window. They exclude credentials, credential paths, prompts, source content, raw model output, and unrestricted command arguments. Events use a monotonic per-lease sequence. They include the immutable profile UID, display reference, authenticated caller, work-order digest reference, run, attempt, role, server-computed policy digest, fencing generation, timestamps, outcome, and a stable reason code where applicable.

Phase 0 fixes local audit retention at seven days. Replay records have an
independent minimum lifetime: the current store retains idempotency material
until the later of issuance plus seven days and signed authorization expiry.
The audit cutoff never permits earlier deletion of replay material. The sealed
pruner is a store transaction, not filesystem deletion by age or name. It must:

- use a recorded UTC cutoff;
- preserve active, renewing, unresolved, quarantined, and recovery-required lease/process records regardless of age;
- delete only eligible terminal history and idempotency material whose signed
  authorization and any longer local replay horizon have expired;
- emit an `audit.pruned` event with the cutoff, counts, time range, service generation, actor, and outcome, without including secrets;
- fail atomically and visibly if the prune event cannot be committed.

Local retention is not tamper-proof archival. A deployment that needs longer evidence, or protection from a privileged host operator, must export non-secret events to an external protected system before the seven-day cutoff. Export design is outside Phase 0.

The service also exposes a generation-local `ctxlane.service-metrics/v1`
diagnostic projection. It contains only aggregate counters for
acquisition/readiness, principal mismatch, caller authentication, and
cumulative latency. It carries no profile, principal, repository, caller,
lease, request, prompt, credential, or execution-handle labels. The projection
is an explicit local operator export seam. It resets after service restart and
is never used as an authority or readiness input. Hosted telemetry and external
audit-export transport remain unimplemented release work.

## Platform contract

| Platform | Phase-0 automation status | Required behavior |
| --- | --- | --- |
| Linux | Sealed opener and authenticated-record checkpoint; production target only after all later release gates pass | Require upstream Linux 6.5 or a qualified `SO_PEERPIDFD` backport; retain and revalidate peer UID/GID, pidfd/process, executable path/digest/snapshot, and protected systemd/cgroup binding; accept authority verification only from the sealed `SOCK_SEQPACKET`/`SO_PASSCRED` payload-bound message evidence; then add listener/service composition, durable process recovery, and native provider qualification |
| macOS | Explicit development-only checkpoint | Require both configured acknowledgement and runtime opt-in, restrict authority scope to exact `local-development`, and always report caller and credential isolation as unqualified |
| Windows and other targets | Authority checkpoint unsupported with zero filesystem access | Refuse authority loading before deriving or reading its path; future automation service, MCP, lease, and execution entry points must also refuse before credentials, harness launch, network activity, or authority-bearing mutation |

This matrix does not remove or downgrade supported interactive CLI and TUI behavior on any platform.

## Implementation and qualification gates

This Phase-0 document is complete when the contracts and threat boundaries are reviewable. That does not make the current binary production-ready. Some pieces already exist: the immutable IDs, the pure policy/digest contracts, the strict canonical verifier primitive, and the sealed authority/attestation checkpoint. They implement part of the first and third items below, without wiring them into authority. Later phases must complete and prove, in dependency order:

1. A supported operator surface for automation policy and trust roots, plus service integration of the existing immutable profile UIDs, canonical signed-work-order verifier, stable refusal codes, and server-computed policy digests.
2. The existing-binary Linux service, complete durable transactional lease/audit transitions, fencing, TTL, renewal acknowledgement, revocation, process recovery, retention, and audited pruning. The current schema-v4 store and explicit service cover acquisition projection, process journaling, recovery mechanics, bounded inspection, journaled renewal/close/revoke, readiness evaluation seams, and conservative fixed-fake execution admission. The production entrypoint has no activation resolver/provider adapter. Native provider execution, readiness qualification, and production qualification therefore remain absent.
3. An authenticated controller listener composed with the existing sealed Linux record receiver, execution channels, multiple-controller isolation, authenticated-channel STDIO MCP, the bounded tool schema, and the fixed structured fake-provider harness. The listener and MCP dispatcher are implemented but remain unqualified acquisition/readiness boundaries. Execution channels and the credential-free fixed-fake bridge are connected only through crate-private qualification seams. They are not a production provider harness.
4. Controller-neutral end-to-end integration proving that coding-agent and tool sandboxes cannot reach service channels, credentials, vendor homes, or unsupported execution surfaces, plus optional Runmill compatibility coverage.
5. Native Claude and Codex provider identity qualification on protected Linux, including principal/workspace verification and per-lease state isolation.
6. Crash-boundary failure injection, clock rollback, replay, signature tamper, caller spoof, executable replacement, cgroup mismatch, stale-generation, renewal-acknowledgement, concurrency, credential-search, pruning, and recovery tests.
7. External security review, operational runbooks, support evidence, and explicit production-readiness sign-off.

Linux production remains refused until every applicable gate passes. macOS remains development-only even after those gates. Windows and all other unsupported automation targets remain refused.
