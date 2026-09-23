# CI and automation

A CI runner sits behind a different trust boundary than a developer laptop. `--non-interactive` only controls prompts. It doesn't make a public runner a safe place for a long-lived credential.

## Credential hierarchy

Pick the least personal credential that still gets the job done:

1. Claude WIF, for supported cloud/CI identity providers. Anthropic's official client can exchange the upstream identity token for short-lived access.
2. A pre-authorized Codex OAuth profile, but only on a tightly controlled private runner, and only where you need the subscription or workspace identity.

Static API keys, subscription tokens, and access tokens live in the native OS keyring. `--non-interactive` refuses to read, write, or delete credentials in the keyring, so these profiles won't work as a headless CI credential path.

Don't copy a developer's vendor credential cache onto a shared runner. `ctxlane` has no cache import/export.

## Non-interactive behavior

With the global `--non-interactive` flag, `ctxlane` refuses any operation that might need:

- browser/device authorization;
- terminal confirmation;
- hidden terminal entry;
- OS-keyring unlock or user consent.

WIF requires the upstream identity-token file to be a private regular file. A cached Codex OAuth profile has to be authorized before the non-interactive job starts, and it must stay isolated on a controlled private runner.

## Codex access-token policy

You have to pass `--workspace` when you create an access-token profile.

If the inherited `GITHUB_EVENT_NAME` is `pull_request` or `pull_request_target`, `ctxlane` refuses wrapper-managed static credentials and cached Codex OAuth before using them. Treat that check as defense in depth, nothing more: code running in the job can change its own environment. The real protection has to come from GitHub job permissions, environment protection, and secret gating, so that untrusted jobs never receive credentials at all.

When `CI` is set or `--non-interactive` is active, Claude subscription-token, Codex OAuth, and Codex access-token runs also need the explicit `ctxlane run --trusted-runner ...` flag. There's deliberately no environment-variable version of that assertion, because the inherited environment isn't a trust boundary.

The flag is something an operator asserts on purpose. It isn't a technical attestation. Only set it once you've checked that:

- the runner is private and access-controlled;
- untrusted forks can't select the credential-bearing job;
- protected branches/environments gate deployment secrets;
- an untrusted trigger can't change workflow files before secrets are injected;
- logs and retained artifacts don't contain environment dumps or vendor state;
- you have a defined process for employee offboarding and credential rotation.

Never use the assertion to make a public or shared runner look trusted.

## GitHub Actions pattern

This repository's own CI doesn't need real vendor credentials. It runs unit tests and fake vendor executables. Workflow actions are pinned to immutable commit revisions, with a comment next to each pin naming the major line it tracks, so updates get a deliberate review.

In a downstream private workflow, initialize metadata at runtime under an ephemeral absolute `--root`, create your profiles and contexts, and let WIF supply a short-lived identity. Don't commit the generated `config.toml` or `state.toml`, identity tokens, or vendor homes.

Here's the rough shape of a protected job:

```yaml
jobs:
  private-review:
    if: github.event_name != 'pull_request'
    runs-on: [self-hosted, private]
    environment: ai-review-production
    permissions:
      contents: read
      id-token: write # only when the upstream identity provider needs OIDC
    steps:
      - uses: actions/checkout@v4
      - name: Run selected official client
        run: >-
          ctxlane --root "${{ runner.temp }}/ctxlane" --non-interactive run
          --profile claude:ci claude -- -p "review this change"
```

We've left out the setup that creates `claude:ci` because it depends on your deployment. Use your WIF policy for it, not an inline credential. In a regulated deployment, pin actions to reviewed commit SHAs and keep those pins current.

## Claude WIF profile

Create the identity-token file with your upstream OIDC/workload identity mechanism and restrict its permissions. Then configure the selectors:

```bash
ctxlane profile add claude ci \
  --auth wif \
  --organization-id "$ANTHROPIC_ORG_ID" \
  --federation-rule-id "$ANTHROPIC_RULE_ID" \
  --service-account-id "$ANTHROPIC_SERVICE_ACCOUNT" \
  --identity-token-file "$RUNNER_TEMP/anthropic-identity.jwt"
```

`ctxlane` hands the selector names and file path to the official Claude client. It never contacts Anthropic's token endpoint, validates JWT claims, or refreshes access tokens on its own. Test this flow with the exact IdP and Claude CLI your organization deploys.

## Failure handling

The wrapper's exit categories, listed in [Command reference](command-reference.md), tell you which failure you hit: missing credentials (`11`), required interaction (`14`), policy refusal (`15`), or vendor incompatibility (`16`). Once a vendor CLI has started, you get its own exit code instead.

Run these checks while qualifying an image:

```bash
ctxlane --non-interactive doctor
ctxlane --non-interactive credential check --all
```

If `doctor` fails only because a provider binary you don't use is missing, narrow it with `--provider`. When you're debugging a credential job, don't dump `env`, vendor state, or config wholesale.

## Rotation and revocation

Local `logout`, where supported, is cleanup. It doesn't guarantee anything was revoked remotely. Disable or revoke WIF sources at the upstream identity provider. Revoke or rotate static credentials through the vendor when:

- a token may have appeared in logs or artifacts;
- a runner or repository is compromised;
- a user changes role or leaves;
- an access policy or workspace assignment changes;
- the configured identity source expires.
