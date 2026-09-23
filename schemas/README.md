# Automation schemas

These JSON Schema 2020-12 documents define the public contracts for ctxlane's
optional automation identity plane. Each one is versioned, and none of them
carries secrets:

- `ctxlane.work-order-authorization/v1`
- `ctxlane.identity-lease-request/v1`
- `ctxlane.identity-lease/v1`
- `ctxlane.lease-view/v1` (capability-free MCP projection)
- `ctxlane.identity-lease-inspect/v1` (MCP inspection parameters)
- `ctxlane.identity-lease-renew/v1` (MCP renewal parameters)
- `ctxlane.identity-lease-renew-acknowledgement/v1` (authenticated harness acknowledgement)
- `ctxlane.identity-lease-revoke/v1` (MCP revocation parameters)
- `ctxlane.identity-lease-close/v1` (MCP closure parameters)
- `ctxlane.identity-lease-lifecycle-private/v1` (authenticated private lifecycle request/response envelopes)
- `ctxlane.automation-readiness/v1`
- `ctxlane.automation-error/v1`
- `ctxlane.profile-list/v1`
- `ctxlane.service-health/v1`
- `ctxlane.service-metrics/v1` (body-free generation-local diagnostics)
- `ctxlane.execution-request/v1` (local fixed-fake admission request)
- `ctxlane.execution-result/v1` (local fixed-fake admission result)

The contracts don't assume any particular controller. Runmill, ASF, or another
trusted controller may integrate with them, but standalone ctxlane depends on
none of them. Existing CLI and TUI use doesn't need the automation service.

Every published v1 object rejects unknown fields and duplicate member names. A
duplicate member is a pre-attribution `invalid-request`. Implementations never
pick the first or the last value. A server refuses an unknown schema version
rather than guess how to read it. Adding a field, changing the required set,
changing what an enum value means, or changing canonicalization all need a new
schema identifier. Changes that affect authority need a new major schema.

## Examples and validation

[`examples/`](examples/) has complete, valid examples of:

- the signed authorization and the lease request
- active and refused leases
- ready and not-ready results, including the explicit development-exception path
- an automation error, a profile list, and a service health result
- lifecycle parameters, lifecycle acknowledgement, and capability-free
  renewal/terminal views
- the bounded fixed-fake execution request/result

Lifecycle receipts reuse `ctxlane.lease-view/v1`. They never add an execution
handle, fencing generation, row version, credential, or path.

The private lifecycle envelope is a separate contract for the authenticated
channel. Its full nested identity lease is rejected before dispatch unless the
Linux per-record credentials and the retained process attestation are
revalidated. The Linux service now checks these envelopes against the durable
lifecycle journal for renew, close, and operator-revoke. The public MCP surface
is still refusal-only, and the private route is still an unqualified
development boundary. The schema on its own never grants authority to mutate
anything.

[`work-order-signing-vector.v1.json`](examples/work-order-signing-vector.v1.json)
contains a public test key, the exact canonical message, the payload digest, the
signature, and the canonical request digest. It has no private key.

To validate the schemas, examples, negative invariants, and signing vector,
run this from the repository root:

```bash
python3 -m pip install --only-binary=:all: --require-hashes \
  --requirement schemas/tests/requirements.txt
python3 schemas/tests/validate_contracts.py
```

The validator dependencies are pinned to exact versions. If Ed25519
verification isn't available, validation fails. CI must not skip the
signing-vector check.

In these contracts, `format: date-time` is normative, not just an annotation.
A conforming decoder must check that the value is a valid RFC 3339 calendar
date and time, on top of the canonical UTC shape and the relational timestamp
checks described below. Generic annotation-only validation isn't enough. The
repository gate registers its own mandatory calendar checker, so validation
doesn't depend on optional `jsonschema` packages.

The execution contracts cover only the private, local fixed-fake admission
request/result that the service implements. Execution status/termination and
the authenticated transport request/response envelopes are still private and
unimplemented. Nothing here implies a public schema for them.

The service-metrics projection is deliberately not a hosted telemetry
protocol. It holds only generation-local counters and cumulative latency totals
for acquisition, readiness, principal mismatch, and caller authentication
outcomes. There are no labels or fields for profiles, principals,
repositories, callers, lease IDs, request IDs, credentials, prompts, model
output, or execution handles. An operator can export it to a local sink if that
sink is explicitly configured. The counters are never an authority input, and
they reset when the service restarts.

## Canonical request digest

The idempotency and authority digest is:

```text
sha256:<lowercase hex SHA-256 of the canonical request JSON bytes>
```

Canonical request JSON follows RFC 8785 (JCS). Numeric fields are schema
integers. A decoder accepts any finite JSON number that is mathematically an
integer and within the field's bound, so `900`, `900.0`, and `9e2` are
equivalent. It decodes the number exactly, without binary floating-point
rounding, and serializes the typed value as an integer token before JCS.
Non-integral numbers are invalid.

The digest covers every request field, including `schema`,
`client_request_id`, and `work_order_authorization`. So an identical request
always has the same digest. Change any field and the digest changes, and
reusing the idempotency key becomes a conflict.

The parsed top-level `client_request_id` is a replay key that is global to the
service. The service strictly decodes and authenticates the transport first.
Then, before any semantic evaluation, it does the lookup under the global
idempotency lock. The first request durably records its canonical request
digest and its authenticated caller/host/authority binding. A retry gets the
same lease result back only if all of those values match exactly. If the
request changed, or another caller or host reuses the key, the service returns
the pre-lease `idempotency-conflict` error with `lease_id: null`. That error
doesn't reveal whether a lease exists.

The signed authorization carries its own `client_request_id`, and the two
values must match. This is an authority gate. Pairing a fresh top-level ID with
an envelope that signs a different ID can produce a durable
`work-order-authorization-mismatch` refusal, but it can't produce any extra
authority. The replay record is kept until the signed authorization expires,
or longer if local policy sets a longer replay horizon. The seven-day audit
retention period never shortens this minimum.

`policy_digest` is required on the wire. Its value is either a digest or
`null`. A non-null value is an equality expectation from the trusted
controller. It never grants policy, and a mismatch is refused. `null` means the
client has no equality precondition, which is what a standalone first
acquisition needs.

ctxlane computes and enforces the effective digest during evaluation. A lease
that resolves successfully stores it and returns it. `REQUESTED` and `REFUSED`
responses keep `effective_policy_digest` null. A refusal evaluation may compute
the digest internally, but it doesn't publish policy attribution before
activation. The canonical request digest includes the explicit null or digest
value.

## Work-order authorization

P0 accepts only Ed25519 detached signatures, and only from public keys the
operator has configured. The signed bytes are these, concatenated:

```text
UTF8("ctxlane.work-order-authorization/v1")
0x00
RFC8785_JCS(work_order_authorization without its signature field)
```

`signature` is the unpadded base64url encoding of a 64-byte Ed25519 signature.

The envelope binds the client request ID, tenant, and work order to the run,
attempt, role, provider, immutable profile UID and display alias, repository,
workspace, environment, validity interval, and maximum TTL/session authority.
Any field that also appears at the top level of the request must match the
signed value exactly.

Semantic validation also requires `not_before < expires_at` and
`maximum_ttl_seconds <= maximum_session_seconds`, and the authorized maximum
session must not outlive the signed interval. A single renewable TTL interval
is capped at 86,400 seconds. Longer work uses fenced renewal, and still has to
stay inside both the signed interval and `maximum_session_seconds`.
Acquisition also requires `issued_at + requested_ttl_seconds <= expires_at`.
The service sets `maximum_expires_at` to whichever comes first: the signed
`expires_at` value or `issued_at + maximum_session_seconds`. Renewal and launch
never go past that bound.

## Normalized references

Lease attribution never copies raw provider or backend output. Instead, the
service maps verified values to typed opaque labels, normalized by the operator
or the transport:

| Field | Wire shape |
| --- | --- |
| `caller_subject` | `caller:<opaque-label>` |
| `host_identity` | `host:<opaque-label>` |
| `worker_identity` | `worker:<opaque-label>` or `null` |
| `principal_ref` | `user:<opaque-label>`, `service-account:<opaque-label>`, or `null` |
| `workspace_ref` | `claude-organization:<opaque-label>`, `chatgpt-workspace:<opaque-label>`, or `null` |

An opaque label is 1-128 characters long. It may contain ASCII letters and
digits, dots, underscores, and hyphens, and must start with a letter or digit.
Paths, backslashes, embedded colons, `@`, and `+` are rejected. Claude leases
use a Claude organization reference. Codex leases use a managed ChatGPT
workspace reference.

For attribution, `REQUESTED` and `REFUSED` leases carry the profile UID and
alias that the structurally decoded request/envelope claims. They keep
`principal_ref`, `workspace_ref`, `worker_identity`, `auth_mode`, and
`isolation` null. A refusal doesn't assert that those workload claims were
cryptographically verified. Caller and host identity come from the
authenticated transport. Workload fields before activation are still only what
the request claims. These responses never claim that runtime identity or
isolation was resolved before activation.

Every resolved lease status, terminal attribution included, requires
`issued_at < expires_at <= maximum_expires_at`. `REQUESTED` and `REFUSED`
leases keep both expiry fields null.

## Authentication modes

In v1 the provider/authentication matrix is closed:

| Provider | Allowed resolved modes |
| --- | --- |
| Claude | `wif`, `subscription-token`, `api-key` |
| Codex | `wif`, `chatgpt-oauth`, `api-key`, `access-token` |

WIF is the normal path for unattended use. In `local-development`, a non-WIF
mode doesn't need an authentication exception. Anywhere else, it can only be
ready under a dedicated authentication exception owned by the operator. This
decision doesn't depend on credential-isolation evidence.

## Isolation classifications

| Value | Meaning |
| --- | --- |
| `credential-isolated` | Provider credentials remain inside the trusted harness and are proven absent from model-controlled tool execution. Mutable vendor state is exclusive while the lease is active. |
| `per-lease-isolated` | The credential boundary above is proven and every concurrent lease has independently isolated writable vendor state. |
| `copied-credential-development` | A credential is copied into a direct vendor backend. It is eligible only for an explicitly acknowledged local-development or PR-review exception. |
| `unproven` | The backend has not proved the credential/state boundary. It is never ready. |

Operator policy can't upgrade a measured classification. Authentication and
isolation exceptions are reported separately:

- `authentication_exception_acknowledged` applies only to a dedicated non-WIF
  authentication policy exception outside `local-development`; it is false for
  WIF and local development.
- `isolation_exception_acknowledged` applies only to
  `copied-credential-development`; it is always false for proven or unproven
  isolation.

`copied-credential-development` can only be `ready: true` when its isolation
exception is acknowledged and either `environment` is exactly
`local-development` or `role` is exactly `pr-reviewer`. It can't make a
production implementer or a local reviewer ready.

## Readiness checks

Every readiness response has exactly eight checks. Each check has only a
`status` and a required, nullable `reason_code`. There's no free-form backend
text field.

| Check | Passing or non-passing result |
| --- | --- |
| `metadata-valid` | `pass`, or `fail` with `metadata-invalid` / `unsupported-platform` |
| `credential-source-available` | `pass`, or `fail` with `credential-source-unavailable` |
| `identity-token-current` | WIF: `pass` or `fail` with `identity-token-stale`; non-WIF: `not-applicable` with `not-applicable` |
| `harness-trusted` | `pass`, or `fail` with `harness-untrusted` / `unsupported-platform` |
| `provider-principal-verified` | `pass`; `unknown` with `principal-unverified` / `probe-not-run`; or `fail` with `principal-mismatch` / `probe-failed` |
| `expected-tenant-verified` | `pass`; `unknown` with `expected-tenant-unverified` / `probe-not-run`; or `fail` with `organization-mismatch`, `workspace-mismatch`, or `probe-failed` |
| `automation-policy-permits` | `pass`; `fail` with `automation-policy-denied` / `authentication-exception-required`; or `warn` with `authentication-exception-acknowledged` |
| `credential-isolation-proven` | `pass`; `fail` with `isolation-exception-required` / `isolation-unproven`; or `warn` with `isolation-exception-acknowledged` |

A `pass` always has `reason_code: null`. `not-applicable` is used only for the
non-WIF identity-token check, and it carries the exact `not-applicable` reason.
Warnings are used only for an explicit, acknowledged exception.

For `ready: true`, the five unconditional checks must pass, plus:

- WIF: authentication exception is false and identity-token and policy pass;
- non-WIF local development: authentication exception is false, identity-token
  is not applicable, and policy passes;
- non-WIF elsewhere: authentication exception is true, identity-token is not
  applicable, and the authentication-exception warning is present;
- proven isolation: the isolation check passes; or
- copied development isolation: the narrowly scoped isolation-exception
  warning is present.

A `ready: false` response must not contain a combination that would be
eligible for ready. `unproven` is never ready. The policy check only covers
static profile eligibility and the requested role/environment shown in this
response. The authenticated caller, signed repository/workspace, TTL, and
atomic capacity are intersected later, by resolve/acquire. This readiness
object makes no claim about them.

`checked_at` is the oldest observation that fed into the result.
`valid_until` is the minimum freshness horizon, derived by the server, and must
be later than `checked_at`. Clients treat `now >= valid_until` as stale.
Readiness is evidence. It is never execution authority, and acquire and launch
revalidate every gate.

Every probe is non-interactive (`probe_interactive` is always false) and has a
hard configured bound of 1-30,000 milliseconds. `probe_timeout_milliseconds`
is that bound, not the time the probe actually took. The cost labels mean:

| `probe_cost` | Meaning |
| --- | --- |
| `none` | No provider request was dispatched. |
| `provider-request-possible` | The bounded path may dispatch a provider request and clients must assume it could incur cost. |
| `provider-request-incurred` | A provider request was dispatched and must be treated as cost-incurring. |

## Refusal and error codes

A refusal code describes a terminal `REFUSED` lease. It is only issued after
strict parsing, controller authentication/authorization, and durable request
attribution, and before any provider work has started. Anything that fails
before the lease and caller can be truthfully attributed uses
`ctxlane.automation-error/v1` and creates no lease.

That's why the Rust request decoder keeps structural decoding separate from
semantic authorization evaluation. A schema-valid signed-field mismatch, an
invalid signed limit, or a disallowed TTL can still be fingerprinted, so it
gets its stable refusal. Malformed grammar, an unsupported schema, or a
provider/profile shape violation fails structural decoding instead.

| Refusal code | Meaning |
| --- | --- |
| `work-order-proof-invalid` | A structurally valid Ed25519 proof fails configured-key, signature, or signed-validity verification. Unsupported algorithms and malformed encodings are pre-attribution automation errors. |
| `work-order-authorization-mismatch` | A top-level selection differs from the signed authorization. |
| `requested-ttl-not-allowed` | Requested TTL exceeds the signed maximum, remaining signed interval, or effective local policy. |
| `policy-digest-mismatch` | Client expectation differs from server-computed effective policy. |
| `profile-not-found` | The immutable UID and alias do not resolve to the same profile. |
| `provider-mismatch` | Provider conflicts with the profile or signed authorization. |
| `profile-not-eligible` | Profile is not enabled for automation. |
| `authentication-exception-required` | The non-WIF mode lacks its dedicated operator exception. |
| `isolation-exception-required` | A copied-credential backend lacks its narrowly scoped operator exception. |
| `environment-not-allowed` | Effective policy excludes the environment. |
| `role-not-allowed` | Effective policy excludes the role. |
| `caller-not-allowed` | Effective policy excludes the authenticated caller. |
| `repository-not-allowed` | Effective policy excludes the signed repository identity. |
| `profile-not-ready` | One or more required readiness gates did not pass. |
| `identity-token-stale` | Runtime-managed workload token is missing or stale. |
| `harness-untrusted` | Fixed harness or deployment identity failed trust validation. |
| `principal-unverified` | Provider principal could not be verified. |
| `principal-mismatch` | Verified principal differs from operator policy. |
| `organization-mismatch` | Verified Claude organization differs from policy. |
| `workspace-mismatch` | Verified managed ChatGPT workspace differs from policy. |
| `isolation-unproven` | Backend does not meet the required isolation classification. |
| `capacity-exceeded` | An atomic profile/provider/caller/host limit would be exceeded. |

The error schema uses only stable `operation` and `code` values. It
deliberately has no free-form `message`, and no `retryable` hint that could
contradict the code. Clients decide what to do from the operation, the code,
and the state they observe. The schema enforces these boundaries:

| Operation group | Non-common errors |
| --- | --- |
| `profile-list`, `service-health` | None |
| `profile-readiness` | Profile not found or provider mismatch |
| `profile-resolve` | Profile, provider, eligibility, exception, role/environment/caller/repository, readiness, identity, harness, principal, tenant, or isolation denial |
| `lease-acquire` | Idempotency conflict only; authenticated policy/readiness/capacity denials are durable `REFUSED` leases |
| `lease-inspect` | Lease not found |
| `lease-renew` | Lease state/binding/generation/session-limit errors |
| `lease-revoke` | Lease not found or not active |
| `lease-close` | Lease state/binding/generation errors |
| `execution-start` | Lease state/binding/generation/session-limit plus runtime readiness/identity/isolation errors |

Common errors can happen on any operation:

| Common code | Meaning |
| --- | --- |
| `invalid-request` | Malformed JSON; a duplicate member; an invalid type or grammar; an unsupported algorithm or malformed proof encoding; or a structural provider/profile violation. |
| `unsupported-schema` | The request has an identifiable but unsupported schema ID or version. |
| `caller-unauthenticated` | Transport identity is absent or cannot be verified. |
| `caller-unauthorized` | An authenticated subject lacks permission for the operation or channel. |
| `rate-limited` | A pre-attribution service or caller rate gate refuses work. |
| `service-recovering` | Durable reconciliation has not completed, so authority cannot be evaluated safely. |
| `unsupported-platform` | The automation operation is unavailable under the platform contract. |
| `store-unavailable` | A required durable read or write cannot be guaranteed. |
| `internal-error` | An unexpected code-only failure closes the operation fail-safe. |

No common error creates a lease, and every one has `lease_id: null`. The same
goes for profile, service, and acquire errors. A non-common lease or execution
error carries the syntactically valid lease ID it refers to. During acquire,
work-order, policy-digest, profile-policy, readiness, isolation, and capacity
denials are refusal codes, not automation errors.

## Lifecycle reason codes

`CLOSED` uses `completed` or `worker-failed`. `EXPIRED` uses `lease-expired` or
`maximum-lifetime-reached`. `REVOKED` uses `operator-revoked`, `policy-revoked`,
`principal-mismatch`, `heartbeat-lost`, `process-unverifiable`,
`generation-superseded`, `renewal-acknowledgement-failed`, or
`service-recovery`. `ERROR` is transitional, not terminal. It uses
`process-unverifiable`, `service-recovery`, or `internal-error`, and must
recover to `REVOKED` or `EXPIRED`. A refusal code and a lifecycle reason never
appear together.

## Secret boundary

These schemas deliberately have no field for a bearer token, identity-token
content, a credential-file path, a vendor-home path, a keyring reference, a
reconstructed environment, a free-form backend message/detail, a prompt,
source code, tool input, or model output. Opaque lease and execution IDs are
routing references, not credentials.
