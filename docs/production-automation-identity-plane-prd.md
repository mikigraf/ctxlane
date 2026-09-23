# PRD: Production automation identity plane

- **Project:** ctxlane
- **Status:** Proposed implementation contract
- **Date:** 2026-08-22
- **Target release:** First production-qualified Linux automation release
- **Owners:** ctxlane maintainers
- **Primary integration:** Runmill as a controller; ASF as an optional Work Order signer

## 1. Executive summary

ctxlane already handles local account selection and keeps Claude Code and Codex vendor state isolated per profile. It also has a large automation foundation that is deliberately sealed off: automation policy, signed Work Order authorization, caller attestation, lease state, capacity, audit, retention, and profile fencing.

This PRD covers turning that foundation into a supported production identity boundary that works with any controller.

The production promise is:

> A coding-agent invocation receives exactly the provider identity authorized for its run and role, for no longer than the approved lease, without exposing provider credentials or provider-home paths to the coding worker or its repository tools.

We are keeping the first production release narrow on purpose:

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

The local tool answers one question:

> Which account should this human command use?

The automation identity plane has to answer a much harder one:

> Is this exact trusted controller, on this host, authorized by this signed Work Order and current operator policy to run this role under this immutable profile, and can ctxlane keep that authority isolated and fenced for the entire execution?

The repository already uses the right security model. Global active context and directory bindings can't act as production authority. Repository content can't widen policy. Credentials can't cross into the tool sandbox. Anything absent, stale, contradictory, or only partly recovered fails closed.

So we don't need a new identity model. What's left is productizing and qualifying the one we have.

## 3. Verified repository baseline

Everything in this section was checked against the repository as of the document date.

### 3.1 Shipped standalone product

- Profiles isolate Claude and Codex vendor state.
- Contexts and directory bindings select profiles for human-operated local runs.
- Static wrapper-managed credentials use the native OS credential store.
- Known competing selectors are removed before launch.
- Repository settings that can override the selected route are refused.
- Ordinary CLI and TUI paths don't depend on automation state. The one intentional exception is the per-profile automation fence.

The standalone product must stay usable on its own for the whole implementation.

### 3.2 Implemented automation foundations

- Strict schemas are published for Work Order authorization, lease acquisition, lease state, readiness, and stable automation errors.
- Rust types and tests enforce canonical JSON, Ed25519 signature verification, profile UID binding, policy intersection, TTL limits, refusal semantics, and secret-free public shapes.
- Sealed authority loading and platform-specific caller evidence are in place.
- Linux peer-process evidence and payload-bound message evidence are wired to a local listener checkpoint that is explicitly unqualified.
- A private SQLite lease store covers durable request/replay records, lifecycle transitions, fencing generations, capacity, audit, recovery gates, and retention.
- Durable profile fences block ordinary profile use while unresolved automation state exists.
- The current working tree includes schema-v4/service-start work. Current compatibility and testing documentation describes schema v4, while legacy schema-v3 migration code remains internal. The implementation must reconcile that version boundary before any release claim.

### 3.3 Missing production path

None of the following is production-qualified in the current binary:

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
`ctxlane.automation-error/v1` contracts. The request carries the signed Work
Order authorization and every immutable authority coordinate. The broker also
rejects duplicate JSON members, and responses that are malformed or carry no
capability.

The blockers that remain are narrower, and each one matters for security:

- The generic Unix stream adapter and the operator-pinned STDIO adapter stay
  development-only and unqualified. Neither can prove the Linux peer, process,
  cgroup, and per-record credential evidence that ctxlane requires.
- Lifecycle renew/close/revoke still need the private authority-bearing
  channel, because that channel carries the execution handle and the fencing
  transition. The capability-free MCP lease view can't be promoted into that
  authority.
- No protected deployment has exercised a native `SOCK_SEQPACKET` client,
  controller policy, provider harness, or crash/restart qualification yet.

ctxlane stays the canonical owner of the identity wire contracts. Runmill may
vendor those contracts and parity-test against them. It must not maintain
parallel authority protocols, and it must not treat the current development
adapters as production authentication.

## 4. Product goals

### G1. Exact, explicit identity selection

Every automation request names an immutable profile UID and its expected display alias. The service never falls back to an active context, default context, or directory binding.

### G2. Authority outside the model

Authority is the intersection of operator policy, authenticated controller identity, signed Work Order authorization, current readiness, runtime isolation evidence, TTL limits, and atomic capacity. No single input can grant authority on its own.

### G3. Credential isolation

Provider credentials and provider-home paths stay inside ctxlane's trusted service/harness boundary. Repository tools run in an execution environment with no credentials.

### G4. Durable fenced leases

Acquisition, renewal, revocation, expiration, closure, and recovery all survive controller and service restarts, and stale generations can't keep running after one.

### G5. Verifiable, non-secret attribution

Controllers get enough tamper-evident evidence to show that a trusted launcher bound an authorized lease to a specific workload. The product must not claim general cryptographic process attestation unless deployment-specific attestation actually proves it.

### G6. Controller neutrality

Any controller the operator trusts can integrate through the same contracts. Runmill and ASF are reference integrations. The standalone product doesn't depend on either.

### G7. Preserve local usability

Existing local profile, context, binding, login, logout, run, env, doctor, and TUI behavior keeps working without the automation service running.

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

Configures profiles, automation eligibility, trusted Work Order signers, trusted controllers, allowed roles/environments/repositories, concurrency, TTL, harnesses, and retention export. Also owns emergency revocation.

### Trusted controller

Preflights a profile, acquires a lease for one Work Order role, starts the fixed harness, renews or ends that authority, and gets back non-secret attribution.

### Security operator

Audits who authorized and used an identity, revokes compromised authority, inspects recovery/quarantine state, and needs to be able to prove that workers never received credentials.

### Coding worker

Needs a provider session and a repository-tool channel. It must not receive, inspect, select, or administer the provider identity behind them.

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

The coding sandbox must not contain the ctxlane service channel, provider state, authority configuration, or execution channel.

## 9. Canonical contract strategy

### 9.1 Schema ownership

ctxlane owns and publishes the canonical JSON Schemas for all identity operations. Rust types, examples, tests, and external consumer fixtures must either derive from those schemas or prove exact parity with them.

The release must keep strict schemas and examples for every public operation.
The current source already publishes the lifecycle parameter, acknowledgement,
capability-free view, and receipt shapes listed below. It also publishes
versioned private Linux lifecycle request/response envelopes and fixed-fake
execution request/result envelopes. The protected transport and termination
paths, and production qualification, are still open:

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
- Any change to authority-bearing semantics requires a new schema version.
- Canonical digests use RFC 8785/JCS and tagged lowercase SHA-256.
- Timestamp, integer, enum, and nullable-field behavior stays normative and tested.
- Every release archive contains schemas, examples, signing vectors, and a machine-readable manifest of their digests.
- Runmill pins an exact supported contract version and validates ctxlane fixtures in its CI.
- ctxlane validates at least one generated consumer fixture from Runmill in a separate compatibility job, without importing Runmill as a runtime dependency.

### 9.3 Work Order binding

The lease request still includes a detached, canonical Ed25519 Work Order authorization. It must bind:

- client request ID;
- tenant, Work Order, run, and attempt;
- role and provider;
- immutable profile UID and expected alias;
- repository and workspace;
- environment;
- validity interval;
- maximum TTL and session lifetime.

ASF may issue this authorization as part of its Work Order. A standalone controller may use a different signer, as long as the operator has approved it. ctxlane never receives the signing private key.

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

No MCP tool or repository-visible process may call a policy mutation operation. Operator changes must go through local owner authority and must produce immutable audit records.

### CTX-PROD-002: Explicit service lifecycle

Add an explicit service mode to the existing binary. Proposed command surface:

```text
ctxlane automation service start --config <operator-owned-path>
ctxlane automation service status --json
ctxlane automation service stop
ctxlane automation doctor --production --json
```

The final command names may change. Whatever they end up being, ordinary `ctxlane run` and the TUI must never auto-start or auto-discover this service.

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

The production listener must combine the existing Linux peer evidence and payload-bound evidence into authentication that is scoped to each message.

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

Readiness must report configuration validity separately from runtime eligibility, and must include the eight existing checks. Acquisition and launch must re-evaluate current evidence. A cached `ready: true` response is never authority.

The service must support an optional equality precondition on the effective policy digest. On a mismatch it returns the existing stable refusal and grants no authority.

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

An identical replay must return the identical public result. If the semantics, caller, host, or authority binding change under the same request ID, the service must return an opaque idempotency conflict.

### CTX-PROD-006: Fenced lifecycle

Implement the supported inspect, renew, close, revoke, expire, and error transitions using the published contracts.

- Renewal persists a higher generation before that generation can be used.
- A running harness must acknowledge the exact new generation over its authenticated execution channel.
- A stale generation cannot launch, reconnect, or perform a privileged provider operation.
- If a renewal acknowledgement is missed, authority is revoked and bounded harness termination starts.
- On service restart the service enters recovery. It cannot issue new authority until every prior generation is reconciled.
- Terminal cleanup releases capacity only after process termination and provider-state cleanup are proven.
- Ambiguous cleanup leaves the lease in quarantine/recovery-required state. It is never reused.

### CTX-PROD-007: Fixed provider harness

Implement a fixed, structured provider harness. Operator policy is the only thing that selects it.

The execution-start request may contain only the bounded structured fields that an approved harness template needs. It must not accept:

- an arbitrary executable;
- a shell command;
- an unrestricted argument vector;
- caller-supplied environment variables;
- credential references;
- provider-home paths.

The service resolves credentials internally, creates or assigns isolated mutable provider state, and starts the approved harness. It returns only an opaque execution-session reference plus non-secret attribution.

The harness must:

- retain provider credentials host-side;
- communicate with the provider;
- send repository tool requests through the controller's credential-free gateway;
- enforce lease generation before privileged provider operations;
- report bounded usage, lifecycle, model/provider attribution, and termination;
- support deterministic cancellation;
- never expose model-provider secrets through environment, arguments, files, logs, errors, tool requests, or portable evidence.

Running the vendor CLI directly with copied credentials stays development-only. It cannot satisfy production isolation.

### CTX-PROD-008: Identity attribution receipt

For each harness session, produce a canonical, non-secret attribution receipt that binds:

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

The receipt must not contain the lease capability or the execution handle. A deployment-specific evidence signer may sign it, but the product language must stay at:

> Tamper-evident evidence that the trusted ctxlane launcher bound authorized identity to a workload.

It must not claim hardware-backed attestation unless the deployment actually supplies it.

### CTX-PROD-009: MCP adapter

Provide a local STDIO MCP adapter as an optional translation layer. It must connect to the authenticated service, and it cannot become a source of authority itself.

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

The privileged MCP server must never appear in the coding worker's tool configuration. No MCP response may include credentials, credential paths, vendor-home paths, raw authority-file content, signing material, or unrestricted execution fields.

### CTX-PROD-010: Audit, retention, and export

- Preserve append-only per-lease lifecycle events for at least the current seven-day local window.
- Preserve replay bindings until both local replay policy and signed authorization expiry permit deletion.
- Never prune active, unresolved, quarantined, or recovery-required state.
- Emit a canonical audited prune event.
- Support bounded export of non-secret events to an operator-configured sink before local expiry.
- Redact raw provider errors into stable codes at the authority boundary.

### CTX-PROD-011: Health and readiness

Health must report each of these separately:

- process liveness;
- store availability;
- recovery completion;
- controller-channel readiness;
- policy/trust-root validity;
- profile readiness;
- harness readiness;
- capacity;
- audit/export health.

An empty workload queue does not mean the service is production-ready. `ready` must be false whenever any required production authority or isolation gate is missing.

## 11. Security requirements

### Secret boundary

Tests must prove that provider credentials are absent from:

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

For every production deployment, plant unique canary values or files that stand in for:

- provider credentials;
- ctxlane service socket;
- ctxlane execution channel;
- vendor homes;
- operator policy and trust roots;
- another lease's mutable state.

The test must prove two things: the trusted harness can reach only what it needs, and the coding/tool sandbox is denied every protected asset.

### Residual trust statement

The documentation must say what process evidence does and does not cover. That includes dynamic loaders/libraries, ptrace, in-memory mutation, kernel compromise, privileged host operators, and unusual filesystem semantics.

## 12. Recovery and failure semantics

Every external or process effect goes through the same sequence: durable intent -> attempt -> observation -> reconciliation.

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

Each case must end in exactly one of these states:

- a safely active exact generation;
- a terminal cleaned lease;
- an explicit recovery-required/quarantined lease with no reusable identity authority.

## 13. Observability

Export metrics and traces, without request or response bodies, for:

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

Never use profiles, principals, repositories, prompts, model output, credentials, lease capabilities, or execution handles as metric labels.

## 14. Qualification plan

### Stage A: Contract freeze

- Publish all missing operation schemas and examples.
- Keep schema-v4 documentation and migrations aligned across the service,
  recovery, and process-journal records.
- Keep internal mappings explicitly behind the published ctxlane v1 wire
  projection. Don't introduce another externally visible lease protocol.
- Continue ctxlane/Runmill cross-repository fixture validation, including the
  exact acquisition projection and the public lifecycle shapes. Keep the
  private authority-bearing lifecycle boundary separate until its transport
  and capability-bearing response contract are frozen.
- Freeze exact compatibility and deprecation rules.

### Stage B: Service and lifecycle

- Finish wiring authority, authenticated message evidence, policy/readiness,
  store, profile fences, and lifecycle into one private service. Where things
  stand today:
  - The service has an unqualified authenticated boundary for acquisition,
    inspection, and readiness projection, plus an operator-owned
    activation-resolver seam.
  - Private Linux lifecycle mutation is journal-wired behind the authenticated
    channel. Public MCP lifecycle is still refusal-only.
  - Provider execution is still unqualified, and the default runtime refuses
    without a resolver/provider qualification.
- Ship operator and health surfaces.
- Prove multi-controller isolation and complete recovery with a fake harness.

### Stage C: Trusted harness

- Build the fixed structured fake-provider harness first.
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

Operational metrics should also report acquisition latency, renewal failure rate, recovery time, explicit refusal rate, capacity saturation, and external audit-export lag.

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

Until every acceptance criterion and external qualification gate passes, the documentation must say:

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

ctxlane's production release does not depend on ASF product adoption. The integration is there to show that the controller-neutral identity boundary holds up under a demanding real consumer.
