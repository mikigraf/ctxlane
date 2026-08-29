# PRD: Production Automation Identity Plane

- **Project:** ctxlane
- **Status:** Proposed implementation contract
- **Date:** 2026-08-22
- **Target release:** First production-qualified Linux automation release
- **Owners:** ctxlane maintainers
- **Primary integration:** Runmill as a controller; ASF as an optional Work Order signer

## 1. Executive summary

ctxlane already solves local account selection and vendor-state isolation for Claude Code and Codex. It also contains a substantial but intentionally sealed foundation for automation policy, signed Work Order authorization, caller attestation, lease state, capacity, audit, retention, and profile fencing.

This PRD turns that foundation into a supported, controller-neutral production identity boundary.

The production promise is:

> A coding-agent invocation receives exactly the provider identity authorized for its run and role, for no longer than the approved lease, without exposing provider credentials or provider-home paths to the coding worker or its repository tools.

The first production release is deliberately narrow:

- Linux only;
- one owner-controlled host or BYOC worker;
- Claude Code and Codex only;
- explicit profiles, roles, repositories, environments, and Work Order authorization;
- a private authenticated local service channel;
- short-lived fenced identity leases;
- a fixed, operator-approved provider harness;
- no arbitrary command execution through ctxlane;
- no network-exposed administration service;
- no dependency on ASF or Runmill for standalone local profile switching.

## 2. Why this work is needed

Local profile switching and production workload identity are different security products.

The local tool answers:

> Which account should this human command use?

The automation identity plane must answer:

> Is this exact trusted controller, on this host, authorized by this signed Work Order and current operator policy to run this role under this immutable profile, and can ctxlane keep that authority isolated and fenced for the entire execution?

The repository has already chosen the correct security model: global active context and directory bindings cannot be production authority; repository content cannot widen policy; credentials cannot cross into the tool sandbox; absence, staleness, contradiction, or incomplete recovery fails closed.

The remaining problem is productization and qualification, not invention of another identity model.

## 3. Verified repository baseline

The following statements are verified against the repository as of the document date.

### 3.1 Shipped standalone product

- Profiles isolate Claude and Codex vendor state.
- Contexts and directory bindings select profiles for human-operated local runs.
- Static wrapper-managed credentials use the native OS credential store.
- Known competing selectors are removed before launch.
- Repository settings that can override the selected route are refused.
- Ordinary CLI and TUI paths remain independent of automation state except for the intentional per-profile automation fence.

This standalone product must remain independently usable throughout implementation.

### 3.2 Implemented automation foundations

- Published strict schemas exist for Work Order authorization, lease acquisition, lease state, readiness, and stable automation errors.
- Rust types and tests enforce canonical JSON, Ed25519 signature verification, profile UID binding, policy intersection, TTL limits, refusal semantics, and secret-free public shapes.
- Sealed authority loading and platform-specific caller evidence exist.
- Linux-specific peer-process and payload-bound message evidence is wired to an explicitly unqualified local listener checkpoint.
- A private SQLite lease-store foundation covers durable request/replay records, lifecycle transitions, fencing generations, capacity, audit, recovery gates, and retention.
- Durable profile fences prevent ordinary profile use while unresolved automation state exists.
- The current working tree includes schema-v4/service-start work; current compatibility and testing documentation describes schema v4, while legacy schema-v3 migration code remains internal. The implementation must reconcile that version boundary before any release claim.

### 3.3 Missing production path

The current binary does not expose a production-qualified:

- service startup with a readiness gate;
- authenticated listener with production controller policy;
- MCP adapter with complete lifecycle and execution authority;
- operator policy/trust-root management surface;
- evidence-producing current-policy/readiness service facade;
- credential-isolated fixed provider harness launch gate;
- process writer and reconciler;
- cross-generation execution recovery;
- production-qualified native Claude or Codex workload path.

### 3.4 Current Runmill integration boundary

Runmill's acquisition broker now emits and validates the canonical
`ctxlane.identity-lease-request/v1`, `ctxlane.identity-lease/v1`, and
`ctxlane.automation-error/v1` contracts. The request includes the signed Work
Order authorization and every immutable authority coordinate; the broker also
rejects duplicate JSON members and capability-free or malformed responses.

The remaining release blockers are deliberately narrower and security-relevant:

- the generic Unix stream and operator-pinned STDIO adapters remain explicitly
  development-only/unqualified because they cannot prove the Linux peer,
  process, cgroup, and per-record credential evidence required by ctxlane;
- lifecycle renew/close/revoke still require the private authority-bearing
  channel that carries the execution handle and fencing transition; the
  capability-free MCP lease view cannot be promoted into that authority;
- no protected deployment has yet exercised a native `SOCK_SEQPACKET` client,
  controller policy, provider harness, or crash/restart qualification.

ctxlane remains the canonical owner of identity wire contracts. Runmill may
vendor and parity-test those contracts, but must not maintain parallel
authority protocols or treat the current development adapters as production
authentication.

## 4. Product goals

### G1. Exact, explicit identity selection

Every automation request names an immutable profile UID and its expected display alias. The service never falls back to an active context, default context, or directory binding.

### G2. Authority outside the model

Authority is the intersection of operator policy, authenticated controller identity, signed Work Order authorization, current readiness, runtime isolation evidence, TTL limits, and atomic capacity. No single input can grant authority by itself.

### G3. Credential isolation

Provider credentials and provider-home paths remain inside ctxlane's trusted service/harness boundary. Repository tools operate in a credential-free execution environment.

### G4. Durable fenced leases

Acquisition, renewal, revocation, expiration, closure, and recovery survive controller and service restarts without permitting stale generations to continue.

### G5. Verifiable, non-secret attribution

Controllers receive enough tamper-evident evidence to show that a trusted launcher bound an authorized lease to a specific workload. The product must not claim general cryptographic process attestation unless deployment-specific attestation actually proves it.

### G6. Controller neutrality

Any operator-trusted controller can integrate through the same contracts. Runmill and ASF are reference integrations, not dependencies of the standalone product.

### G7. Preserve local usability

Existing local profile, context, binding, login, logout, run, env, doctor, and TUI behavior continues to work without starting the automation service.

## 5. Non-goals

The first production release will not:

- select backlog work;
- plan tasks or prompts;
- execute repository tools directly;
- issue GitHub, Linear, deployment, or cloud credentials;
- create or mutate ASF Work Orders;
- review, merge, deploy, or close work;
- expose arbitrary shell execution over MCP;
- allow repository content or a coding model to create profiles, edit policy, enable automation, add trust roots, or choose credentials;
- offer a remotely reachable multi-tenant identity SaaS;
- support production automation on macOS or Windows;
- claim deterministic replay of provider execution;
- expose raw lease IDs, execution handles, provider tokens, vendor-home paths, prompts, source, or model output in portable audit artifacts.

## 6. Users and jobs

### Platform operator

Needs to configure profiles, automation eligibility, trusted Work Order signers, trusted controllers, allowed roles/environments/repositories, concurrency, TTL, harnesses, retention export, and emergency revocation.

### Trusted controller

Needs to preflight a profile, acquire a lease for one Work Order role, start the fixed harness, renew or terminate authority, and receive non-secret attribution.

### Security operator

Needs to audit who authorized and used an identity, revoke compromised authority, inspect recovery/quarantine state, and prove that workers did not receive credentials.

### Coding worker

Needs a provider session and repository-tool channel but must not receive, inspect, select, or administer the underlying provider identity.

## 7. Ownership boundaries

| Concern | Owner |
| --- | --- |
| Profile metadata, provider authentication, provider state | ctxlane |
| Automation eligibility and identity policy | ctxlane operator configuration |
| Work obligation and maximum requested authority | Trusted Work Order signer |
| Attempt scheduling, repository tools, verification, PR delivery | Controller such as Runmill |
| Durable cross-attempt obligation and source closure | Orchestrator such as ASF |
| Identity lease lifecycle and provider harness gate | ctxlane |
| Repository/backlog credentials | Controller/orchestrator, never ctxlane |
| Tool sandbox | Controller, credential-free |
| Portable attempt evidence | Controller such as Runmill |
| Closure evidence | Orchestrator such as ASF |

## 8. Target architecture

```text
Operator policy + signer trust roots
                 |
Signed Work Order authorization
                 |
                 v
Authenticated controller process
                 |
      private Linux control channel
                 |
                 v
ctxlane automation service
  |-- authority and current-policy facade
  |-- readiness and provider identity probes
  |-- durable lease/replay/audit store
  |-- profile and resource fences
  |-- process writer and reconciler
  `-- fixed provider harness launcher
                 |
      lease-bound provider session
                 |
                 v
Controller-owned repository tool gateway
  `-- credential-free coding sandbox
```

The ctxlane service channel, provider state, authority configuration, and execution channel must be absent from the coding sandbox.

## 9. Canonical contract strategy

### 9.1 Schema ownership

ctxlane owns and publishes the canonical JSON Schemas for all identity operations. Rust types, examples, tests, and external consumer fixtures must derive from or prove exact parity with those schemas.

The release must keep strict schemas and examples for every public operation.
The current source now publishes the lifecycle parameter, acknowledgement,
capability-free view, and receipt shapes listed below. It also publishes
versioned private Linux lifecycle request/response and fixed-fake execution
request/result envelopes; protected transport/termination paths and production
qualification remain open:

- profile list;
- profile readiness;
- profile resolution;
- lease inspection;
- lease renewal request and acknowledgement;
- lease revocation request and receipt;
- lease closure request and receipt;
- execution start request and receipt;
- execution status/termination;
- service health/readiness;
- authenticated transport request and response envelopes where they are part of the public local protocol.

### 9.2 Compatibility policy

- Unknown required fields and unknown major versions fail closed.
- Adding optional fields requires explicit compatibility tests.
- Authority-bearing semantic changes require a new schema version.
- Canonical digests use RFC 8785/JCS and tagged lowercase SHA-256.
- Timestamp, integer, enum, and nullable-field behavior remains normative and tested.
- Every release archive contains schemas, examples, signing vectors, and a machine-readable manifest of their digests.
- Runmill pins an exact supported contract version and validates ctxlane fixtures in its CI.
- ctxlane validates at least one generated consumer fixture from Runmill in a separate compatibility job without importing Runmill as a runtime dependency.

### 9.3 Work Order binding

The lease request continues to include a detached, canonical Ed25519 Work Order authorization. It must bind:

- client request ID;
- tenant, Work Order, run, and attempt;
- role and provider;
- immutable profile UID and expected alias;
- repository and workspace;
- environment;
- validity interval;
- maximum TTL and session lifetime.

ASF may issue this authorization as part of its Work Order. A standalone controller may use another operator-approved signer. ctxlane never receives the signing private key.

## 10. Functional requirements

### CTX-PROD-001: Operator-controlled activation

Provide an explicit operator surface for:

- creating and validating automation policy;
- enabling or disabling one profile for automation;
- configuring trusted controller identities and exact deployment bindings;
- configuring Work Order signer public keys and validity windows;
- setting role, environment, repository, host, concurrency, TTL, and harness constraints;
- rotating or revoking trust roots;
- inspecting active/recovering/quarantined leases;
- emergency revocation;
- exporting non-secret audit events.

No MCP tool or repository-visible process may call a policy mutation operation. Operator changes must use local owner authority and generate immutable audit records.

### CTX-PROD-002: Explicit service lifecycle

Add an explicit service mode to the existing binary. Proposed command surface:

```text
ctxlane automation service start --config <operator-owned-path>
ctxlane automation service status --json
ctxlane automation service stop
ctxlane automation doctor --production --json
```

Final command names may change, but ordinary `ctxlane run` and the TUI must never auto-start or auto-discover this service.

Startup must:

1. verify Linux production eligibility;
2. validate the local filesystem and reject unsupported/network filesystems;
3. load and bind operator policy and trust roots;
4. acquire the service-generation lock;
5. open and validate the durable store;
6. reconcile every unresolved lease, fence, capacity row, process, and harness;
7. refuse acquisition while recovery is incomplete;
8. publish the private socket only after readiness succeeds.

### CTX-PROD-003: Authenticated local controller channel

The production listener must compose the existing Linux peer and payload-bound evidence into message-scoped authentication.

Required properties:

- private owner-controlled Unix-domain endpoint;
- `SOCK_SEQPACKET` and `SO_PASSCRED` where required by the existing contract;
- peer UID/GID, pidfd, executable path/digest/inode, boot identity, and protected systemd/cgroup binding;
- bounded request and response sizes;
- one authenticated identity per message;
- no ambient socket discovery;
- no authority from environment variables, process parentage, STDIO possession, or `--trusted-runner`;
- exact caller/host/configuration epoch included in replay binding;
- multiple independently scoped controllers without global-profile fallback.

### CTX-PROD-004: Readiness and resolution

The service must expose non-secret profile listing, readiness, and resolution to authenticated controllers.

Readiness must distinguish configuration validity from runtime eligibility and include the eight existing checks. Acquisition and launch must re-evaluate current evidence; a cached `ready: true` response is never authority.

The service must support an optional equality precondition on the effective policy digest. A mismatch produces the existing stable refusal and no authority.

### CTX-PROD-005: Idempotent lease acquisition

Acquisition must:

1. strictly decode the canonical published request;
2. authenticate the controller message;
3. perform the service-global replay lookup before profile disclosure;
4. verify the Work Order authorization against current signer policy;
5. resolve immutable profile UID and expected alias;
6. acquire and retain all profile/resource fences;
7. recompute current policy and readiness;
8. atomically evaluate fresh capacity;
9. persist the exact request, result, policy digest, audit event, and lease generation;
10. return either the exact prior result, a terminal refusal, or an active lease.

An identical replay must return the identical public result. Changed semantics, caller, host, or authority binding under the same request ID must return an opaque idempotency conflict.

### CTX-PROD-006: Fenced lifecycle

Implement supported inspect, renew, close, revoke, expire, and error transitions using the published contracts.

- Renewal persists a higher generation before it can be used.
- A running harness must acknowledge the exact new generation over its authenticated execution channel.
- A stale generation cannot launch, reconnect, or perform a privileged provider operation.
- Missed renewal acknowledgement revokes authority and initiates bounded harness termination.
- Service restart enters recovery and cannot issue new authority until every prior generation is reconciled.
- Terminal cleanup releases capacity only after process termination and provider-state cleanup are proven.
- Ambiguous cleanup produces quarantine/recovery-required state rather than reuse.

### CTX-PROD-007: Fixed provider harness

Implement a fixed structured provider harness selected exclusively from operator policy.

The execution-start request may contain only bounded structured fields required by an approved harness template. It must not accept:

- an arbitrary executable;
- a shell command;
- an unrestricted argument vector;
- caller-supplied environment variables;
- credential references;
- provider-home paths.

The service resolves credentials internally, creates or assigns isolated mutable provider state, starts the approved harness, and returns only an opaque execution-session reference plus non-secret attribution.

The harness must:

- retain provider credentials host-side;
- communicate with the provider;
- send repository tool requests through the controller's credential-free gateway;
- enforce lease generation before privileged provider operations;
- report bounded usage, lifecycle, model/provider attribution, and termination;
- support deterministic cancellation;
- never expose model-provider secrets through environment, arguments, files, logs, errors, tool requests, or portable evidence.

Direct CLI execution with copied credentials remains development-only and cannot satisfy production isolation.

### CTX-PROD-008: Identity attribution receipt

For each harness session, produce a non-secret, canonical attribution receipt that binds:

- tenant, Work Order, run, attempt, and role;
- profile UID and display reference;
- provider, normalized principal, and normalized workspace/organization;
- authenticated controller subject and host identity;
- service generation and lease fencing generation;
- effective policy digest;
- harness executable and configuration digest;
- isolation classification;
- issue, start, renewal, stop, and cleanup times;
- terminal disposition and stable reason;
- digest references to relevant audit events.

The receipt must contain neither the lease capability nor the execution handle. It may be signed by a deployment-specific evidence signer, but the product language must remain:

> Tamper-evident evidence that the trusted ctxlane launcher bound authorized identity to a workload.

It must not claim hardware-backed attestation unless that deployment actually supplies it.

### CTX-PROD-009: MCP adapter

Provide a local STDIO MCP adapter as an optional translation layer. It must connect to the authenticated service and cannot become an authority source.

Trusted-controller tools may include:

- `ctxlane_list_profiles`;
- `ctxlane_check_profile`;
- `ctxlane_resolve_profile`;
- `ctxlane_acquire_identity_lease`;
- `ctxlane_get_identity_lease`;
- `ctxlane_renew_identity_lease`;
- `ctxlane_revoke_identity_lease`;
- `ctxlane_close_identity_lease`;
- `ctxlane_health`.

The privileged MCP server must never be present in the coding worker's tool configuration. No MCP response may include credentials, credential paths, vendor-home paths, raw authority-file content, signing material, or unrestricted execution fields.

### CTX-PROD-010: Audit, retention, and export

- Preserve append-only per-lease lifecycle events for at least the current seven-day local window.
- Preserve replay bindings until both local replay policy and signed authorization expiry permit deletion.
- Never prune active, unresolved, quarantined, or recovery-required state.
- Emit a canonical audited prune event.
- Support bounded export of non-secret events to an operator-configured sink before local expiry.
- Redact raw provider errors into stable codes at the authority boundary.

### CTX-PROD-011: Health and readiness

Health must separate:

- process liveness;
- store availability;
- recovery completion;
- controller-channel readiness;
- policy/trust-root validity;
- profile readiness;
- harness readiness;
- capacity;
- audit/export health.

An empty workload queue is not production readiness. `ready` must be false when any required production authority or isolation gate is absent.

## 11. Security requirements

### Secret boundary

Tests must prove provider credentials are absent from:

- worker environment and arguments;
- repository workspace;
- tool subprocess environment;
- `/proc`-visible command lines and environment where the deployment contract permits inspection;
- inherited file descriptors;
- crash dumps and support bundles;
- MCP requests/responses;
- ordinary logs and metrics;
- portable attribution and evidence bundles.

### Sandbox denial proof

For every production deployment, plant unique canary values or files representing:

- provider credentials;
- ctxlane service socket;
- ctxlane execution channel;
- vendor homes;
- operator policy and trust roots;
- another lease's mutable state.

The test must prove the trusted harness can access only what it needs and the coding/tool sandbox is denied all protected assets.

### Residual trust statement

Documentation must state what is and is not covered by process evidence, including dynamic loaders/libraries, ptrace, in-memory mutation, kernel compromise, privileged host operators, and unusual filesystem semantics.

## 12. Recovery and failure semantics

Every external or process effect follows durable intent -> attempt -> observation -> reconciliation.

Required injected failures include:

- before and after request replay persistence;
- before and after profile-fence publication;
- after capacity reservation;
- before and after active-lease commit;
- before and after harness process spawn;
- after provider request but before response persistence;
- during renewal generation rotation;
- during renewal acknowledgement;
- during revocation and termination;
- after process exit but before cleanup proof;
- during audit export and pruning;
- service `SIGKILL` at every durable checkpoint;
- controller crash and replacement;
- clock rollback and large forward jump;
- socket replacement, executable replacement, caller spoof, cgroup mismatch, signature tamper, and stale generation.

Each case must end in exactly one of:

- a safely active exact generation;
- a terminal cleaned lease;
- an explicit recovery-required/quarantined lease with no reusable identity authority.

## 13. Observability

Export body-free metrics and traces for:

- acquisition/renewal/closure latency;
- refusal counts by stable code;
- active leases and capacity by non-secret dimension;
- stale-generation rejections;
- recovery duration and unresolved count;
- harness start/stop outcome;
- forced termination count;
- credential-denial proof status;
- audit export lag;
- policy and trust-root version digests.

Do not export profiles, principals, repositories, prompts, model output, credentials, lease capabilities, or execution handles as metric labels.

## 14. Qualification plan

### Stage A: Contract freeze

- Publish all missing operation schemas and examples.
- Keep schema-v4 documentation and migrations aligned across the service,
  recovery, and process-journal records.
- Keep internal mappings explicitly behind the published ctxlane v1 wire
  projection; do not introduce another externally visible lease protocol.
- Continue ctxlane/Runmill cross-repository fixture validation, including the
  exact acquisition projection and the public lifecycle shapes. Keep the
  private authority-bearing lifecycle boundary separate until its transport
  and capability-bearing response contract are frozen.
- Freeze exact compatibility and deprecation rules.

### Stage B: Service and lifecycle

- Complete the wiring of authority, authenticated message evidence,
  policy/readiness, store, profile fences, and lifecycle into one private
  service. The current service has an unqualified authenticated acquisition,
  inspection, and readiness projection boundary plus an operator-owned
  activation-resolver seam. Private Linux lifecycle mutation is journal-wired
  behind the authenticated channel, while public MCP lifecycle remains
  refusal-only; provider execution remains unqualified and the default runtime
  refuses without a resolver/provider qualification.
- Ship operator and health surfaces.
- Prove multi-controller isolation and complete recovery with a fake harness.

### Stage C: Trusted harness

- Implement the fixed structured fake-provider harness first.
- Prove credential-free tool execution and generation fencing.
- Add native Claude and Codex harness adapters behind separate qualification flags.

### Stage D: Runmill compatibility

- Runmill sends the exact published request and accepts the exact published lease/error forms.
- One Work Order obtains implementer, local-reviewer, and PR-reviewer leases.
- Every role runs under its explicit profile and fresh reviewer session policy.
- Cleanup closes every lease and produces attribution without disclosing capabilities.

### Stage E: External production qualification

- Protected Linux host matching the documented kernel/systemd/filesystem contract.
- Dedicated non-human provider identities.
- Native provider principal/workspace verification.
- Full crash and credential-search matrix.
- Independent security review.
- Operator runbooks and explicit production-readiness sign-off.

## 15. Acceptance criteria

The production identity plane may be called production-ready only when all of the following are true:

1. Every public operation has a published strict schema, example, and parity test.
2. Runmill consumes the exact ctxlane contracts; no compatibility shim silently drops authority fields.
3. An authenticated controller cannot acquire a lease without a valid signed Work Order authorization and current operator policy.
4. A valid signed Work Order arriving from an unauthenticated or mismatched controller is refused.
5. Global contexts, directory bindings, repository files, environment variables, and `--trusted-runner` cannot select or widen automation identity.
6. Identical retries converge; changed semantics under the same request ID conflict without disclosure.
7. Lease renewal increments and acknowledges the exact generation; stale generations cannot continue provider work.
8. Service and controller crashes at every durable checkpoint do not create two active generations or reusable ambiguous state.
9. The coding worker and every repository tool are proven unable to read provider credentials, ctxlane control channels, vendor homes, or another lease's state.
10. No public response, log, metric, support bundle, or portable receipt contains a credential, credential path, provider-home path, lease capability, or execution handle.
11. Native Claude and Codex identity checks verify the expected principal and organization/workspace where the provider supports it; unknown evidence fails closed.
12. Emergency revocation fences new provider work and terminates the harness within the configured bound.
13. Local profile switching remains independently usable and its existing supported behavior does not require the automation service.
14. Linux production readiness is explicit; macOS remains development-only and unsupported platforms refuse before authority or credential access.
15. A full Runmill integration completes one exact Work Order with three role leases and verifiable cleanup attribution.

## 16. Success metrics

Initial qualification metrics:

- incorrect identity binding: **0**;
- credential leakage to worker/tool environment: **0**;
- duplicate simultaneously active generation for one lease: **0**;
- stale-generation privileged operation accepted: **0**;
- unresolved lease silently reused: **0**;
- exact replay divergence: **0**;
- crash cases ending without a terminal or owned recovery state: **0**;
- cross-contract fixtures passing: **100%**;
- attribution receipts independently validated: **100%**.

Operational metrics should additionally report acquisition latency, renewal failure rate, recovery time, explicit refusal rate, capacity saturation, and external audit-export lag.

## 17. Risks and mitigations

| Risk | Mitigation |
| --- | --- |
| The service is described as cryptographic workload attestation | Use the narrower trusted-launcher attribution claim; require deployment attestation before broader claims |
| Runmill and ctxlane drift again | ctxlane owns schemas; pin digests; validate cross-repository fixtures in both CI systems |
| Direct vendor CLIs expose credentials to tools | Keep direct CLI copied-credential mode development-only; production uses the fixed host-side harness |
| A same-user malicious process impersonates a controller | Bind peer credentials to pidfd, executable identity, systemd/cgroup, boot, policy epoch, and payload credentials |
| Store recovery becomes an implicit authority path | Service remains `recovering`; no acquisition or launch until all prior state is reconciled |
| Product scope consumes the standalone CLI | Separate startup, storage, policy, and commands; maintain standalone boundary tests |
| Native provider APIs cannot prove principal/workspace strongly enough | Report coverage honestly; unknown fails closed for production; document deployment-specific exceptions separately |

## 18. Release claim

Before every acceptance criterion and external qualification gate passes, documentation must say:

> ctxlane provides production-oriented automation identity contracts and tested foundations; the production automation service is not yet qualified.

After sign-off, the allowed claim is:

> ctxlane provides scoped, fenced workload identity and credential isolation for supported coding-agent runs on qualified Linux deployments.

Do not claim universal cryptographic process identity, deterministic model replay, or protection from a compromised privileged host.

## 19. Cross-project dependency sequence

1. ctxlane freezes and publishes the complete operation contracts, including
   the remaining private lifecycle/transport and execution schemas.
2. Runmill consumes the exact ctxlane schemas and keeps its acquisition
   fixtures/parity checks pinned to the published digests.
3. ctxlane ships the authenticated service and fake harness.
4. Runmill ships a first-party production worker composition using that service.
5. Native Claude/Codex paths are qualified.
6. ASF enables dispatch only after Runmill health proves the exact ctxlane contract and attempt-scoped readiness.
7. The three repositories run one shared failure-injection qualification campaign.

ctxlane's production release does not depend on ASF product adoption. The integration is evidence that the controller-neutral identity boundary works under a demanding real consumer.
