# Security policy

## Supported versions

Until the first stable release, security fixes land only on the latest `0.2.x` line. Before you report a problem, upgrade to the newest patch release in case it's already fixed.

| Version | Supported |
| --- | --- |
| latest `0.2.x` | yes |
| `aictx` `0.1.x` and older builds | no |

Don't treat the current implementation as qualified for a deployment's OS, native keyring, and vendor versions until you've completed the checks in [docs/compatibility.md](docs/compatibility.md).

## Reporting a vulnerability

Don't open a public issue for a suspected vulnerability. Don't put real credentials, vendor state, personal account identifiers, keyring references, or identity-provider details in a report either.

Once the project is published, use the repository's **Security → Report a vulnerability** private-advisory flow. Maintainers must enable private vulnerability reporting before the first public release.

If that private channel isn't available, still don't post exploit details publicly. Contact the repository owner through a private channel listed by the published project and ask for a secure way to report.

Include only sanitized evidence:

- the affected `ctxlane` version/commit and operating system;
- the vendor CLI name/version, without account output;
- the security invariant that failed;
- a minimal reproduction using fake credentials and, ideally, fake vendor executables;
- the expected impact, and whether the issue is already public;
- any mitigation you'd suggest.

Maintainers should acknowledge a complete report within seven calendar days, coordinate the fix and disclosure privately, and credit the reporter if asked. This is a response target. It is not a paid bug-bounty promise.

## High-priority issue classes

- a secret appears in stdout/stderr, wrapper configuration/state, argv, generated shell code, completions, or normal diagnostics, or vendor-cached state escapes its isolated profile directory;
- the wrong profile credential or billing domain reaches a vendor child;
- a repository can select a secret, executable, endpoint, or command hook despite policy;
- a symlink, permission, path-search, or concurrency race crosses profile boundaries;
- a public/fork workflow can bypass access-token policy;
- malformed input causes a fail-open credential fallback;
- release provenance, archive contents, or dependency integrity is compromised.

## Handling accidentally disclosed credentials

If a real credential ends up in an issue, log, screenshot, artifact, or test, treat it as compromised:

1. revoke or rotate it at the vendor or identity provider;
2. remove public artifacts where you can, but assume copies exist;
3. inspect account/audit logs and runner history;
4. replace the affected local vendor state;
5. report the product defect with a synthetic reproduction.

`ctxlane logout` is local cleanup. It is not enough to revoke the credential remotely.

## Release security

The release workflow produces archives, SHA-256 checksums, keyless Sigstore bundles, a CycloneDX JSON SBOM, and GitHub build provenance. Verify the checksum, the Sigstore identity/issuer, and the provenance before you install. None of this implies native Authenticode/Apple code signing or macOS notarization. Don't assume either one exists until it's separately implemented and documented.
