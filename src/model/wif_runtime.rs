//! Runtime validation for workload-identity token files.
//!
//! Enrollment validates the configured path shape, but execution must validate
//! the opened file again. This module deliberately returns only non-secret
//! claims and stable failure categories; it never exposes token bytes, paths,
//! or decoded JWT payloads to callers or `Debug` output.

use std::{
    fmt,
    fs::{self, File},
    io::Read,
    path::Path,
};

use serde::Deserialize;
use sha2::{Digest, Sha256};

use super::{CodexWifTrustConfig, validate_wif_token_location};

use ed25519_dalek::{Signature, Verifier, VerifyingKey};

const MAX_TOKEN_BYTES: usize = 16 * 1024;
const MAX_CLAIM_STRING_BYTES: usize = 512;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum WifRuntimeError {
    InvalidPath,
    UnsafeFile,
    Unavailable,
    MalformedToken,
    VerificationUnavailable,
    NotYetValid,
    Expired,
    PrincipalMismatch,
    WorkspaceMismatch,
}

/// Input to a provider verifier.  The signed bytes are available only inside
/// this crate and are never returned as readiness evidence or formatted by
/// `Debug`.
pub(crate) struct WifVerificationInput<'a> {
    signing_input: &'a [u8],
    signature: &'a [u8],
    algorithm: &'a str,
    subject: &'a str,
    workspace: Option<&'a str>,
    issuer: Option<&'a str>,
    audience: Option<&'a str>,
    expires_at: i64,
}

impl fmt::Debug for WifVerificationInput<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WifVerificationInput")
            .field("signing_input", &"[redacted]")
            .field("signature", &"[redacted]")
            .field("algorithm", &self.algorithm)
            .field("subject_present", &true)
            .field("workspace_present", &self.workspace.is_some())
            .field("issuer_present", &self.issuer.is_some())
            .field("audience_present", &self.audience.is_some())
            .field("expires_at_present", &true)
            .finish()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum WifVerificationError {
    Unavailable,
    Invalid,
}

mod verifier_sealed {
    pub trait Sealed {}
}

/// A deliberately sealed verification seam.  A real implementation must be
/// supplied with the deployment's issuer trust roots and key-rotation policy;
/// claim parsing alone is never promoted to provider identity verification.
pub(crate) trait CodexWifVerifier: verifier_sealed::Sealed + Send + Sync {
    fn verify(&self, input: &WifVerificationInput<'_>) -> Result<(), WifVerificationError>;
}

/// The only verifier available in this release.  It refuses every token so
/// callers cannot accidentally turn an unsigned/unknown JWT into readiness.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct SealedCodexWifVerifier;

impl verifier_sealed::Sealed for SealedCodexWifVerifier {}

impl CodexWifVerifier for SealedCodexWifVerifier {
    fn verify(&self, _input: &WifVerificationInput<'_>) -> Result<(), WifVerificationError> {
        Err(WifVerificationError::Unavailable)
    }
}

/// `EdDSA` verifier backed by an operator-provisioned Ed25519 public key and
/// exact issuer/audience bindings.  The key is parsed once per readiness
/// probe from persisted configuration; malformed trust material fails closed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Ed25519CodexWifVerifier {
    issuer: String,
    audience: String,
    verifying_key: VerifyingKey,
}

impl verifier_sealed::Sealed for Ed25519CodexWifVerifier {}

impl Ed25519CodexWifVerifier {
    pub(crate) fn from_config(config: &CodexWifTrustConfig) -> Result<Self, WifVerificationError> {
        let key_bytes =
            decode_base64url(&config.ed25519_public_key).ok_or(WifVerificationError::Invalid)?;
        let key_bytes: [u8; 32] = key_bytes
            .try_into()
            .map_err(|_| WifVerificationError::Invalid)?;
        let verifying_key =
            VerifyingKey::from_bytes(&key_bytes).map_err(|_| WifVerificationError::Invalid)?;
        Ok(Self {
            issuer: config.issuer.clone(),
            audience: config.audience.clone(),
            verifying_key,
        })
    }
}

impl CodexWifVerifier for Ed25519CodexWifVerifier {
    fn verify(&self, input: &WifVerificationInput<'_>) -> Result<(), WifVerificationError> {
        if input.algorithm != "EdDSA"
            || input.issuer != Some(self.issuer.as_str())
            || input.audience != Some(self.audience.as_str())
        {
            return Err(WifVerificationError::Invalid);
        }
        let signature =
            Signature::from_slice(input.signature).map_err(|_| WifVerificationError::Invalid)?;
        self.verifying_key
            .verify(input.signing_input, &signature)
            .map_err(|_| WifVerificationError::Invalid)
    }
}

/// Non-secret evidence returned after a successful token-file inspection.
#[derive(Clone, Eq, PartialEq)]
pub(crate) struct WifRuntimeEvidence {
    subject: String,
    workspace: Option<String>,
    expires_at: i64,
    token_digest: String,
}

impl fmt::Debug for WifRuntimeEvidence {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WifRuntimeEvidence")
            .field("subject_present", &self.subject_present())
            .field("workspace_present", &self.workspace_present())
            .field("expires_at_present", &true)
            .field("token_digest", &"[redacted]")
            .finish()
    }
}

impl WifRuntimeEvidence {
    #[must_use]
    pub(crate) const fn subject_present(&self) -> bool {
        !self.subject.is_empty()
    }

    #[must_use]
    pub(crate) const fn workspace_present(&self) -> bool {
        self.workspace.is_some()
    }

    #[must_use]
    pub(crate) const fn expires_at(&self) -> i64 {
        self.expires_at
    }

    /// Return a digest suitable for an internal binding, never the token.
    #[must_use]
    pub(crate) fn token_digest(&self) -> &str {
        &self.token_digest
    }

    #[must_use]
    pub(crate) fn subject(&self) -> &str {
        &self.subject
    }

    #[must_use]
    pub(crate) fn workspace(&self) -> Option<&str> {
        self.workspace.as_deref()
    }
}

#[derive(Debug)]
struct Claims {
    exp: i64,
    sub: String,
    workspace: Option<String>,
    issuer: Option<String>,
    audience: Option<String>,
    not_before: Option<i64>,
    issued_at: Option<i64>,
}

impl<'de> Deserialize<'de> for Claims {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        use serde::de::{Error, IgnoredAny, MapAccess, Visitor};

        struct ClaimsVisitor;

        impl<'de> Visitor<'de> for ClaimsVisitor {
            type Value = Claims;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a JWT claims object")
            }

            fn visit_map<M>(self, mut map: M) -> Result<Self::Value, M::Error>
            where
                M: MapAccess<'de>,
            {
                let mut exp = None;
                let mut sub = None;
                let mut workspace = None;
                let mut issuer = None;
                let mut audience = None;
                let mut not_before = None;
                let mut issued_at = None;
                let mut exp_seen = false;
                let mut sub_seen = false;
                let mut workspace_seen = false;
                let mut issuer_seen = false;
                let mut audience_seen = false;
                let mut not_before_seen = false;
                let mut issued_at_seen = false;

                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "exp" => {
                            if exp_seen {
                                return Err(M::Error::custom("duplicate exp claim"));
                            }
                            exp_seen = true;
                            exp = Some(map.next_value()?);
                        }
                        "sub" => {
                            if sub_seen {
                                return Err(M::Error::custom("duplicate sub claim"));
                            }
                            sub_seen = true;
                            sub = Some(map.next_value()?);
                        }
                        "workspace" | "workspace_id" => {
                            if workspace_seen {
                                return Err(M::Error::custom("duplicate workspace claim"));
                            }
                            workspace_seen = true;
                            workspace = Some(map.next_value()?);
                        }
                        "iss" => {
                            if issuer_seen {
                                return Err(M::Error::custom("duplicate iss claim"));
                            }
                            issuer_seen = true;
                            issuer = Some(map.next_value()?);
                        }
                        "aud" => {
                            if audience_seen {
                                return Err(M::Error::custom("duplicate aud claim"));
                            }
                            audience_seen = true;
                            audience = Some(map.next_value()?);
                        }
                        "nbf" => {
                            if not_before_seen {
                                return Err(M::Error::custom("duplicate nbf claim"));
                            }
                            not_before_seen = true;
                            not_before = Some(map.next_value()?);
                        }
                        "iat" => {
                            if issued_at_seen {
                                return Err(M::Error::custom("duplicate iat claim"));
                            }
                            issued_at_seen = true;
                            issued_at = Some(map.next_value()?);
                        }
                        _ => {
                            let _: IgnoredAny = map.next_value()?;
                        }
                    }
                }

                Ok(Claims {
                    exp: exp.ok_or_else(|| M::Error::custom("missing exp claim"))?,
                    sub: sub.ok_or_else(|| M::Error::custom("missing sub claim"))?,
                    workspace,
                    issuer,
                    audience,
                    not_before,
                    issued_at,
                })
            }
        }

        deserializer.deserialize_map(ClaimsVisitor)
    }
}

#[derive(Debug)]
struct Header {
    algorithm: String,
}

impl<'de> Deserialize<'de> for Header {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        use serde::de::{Error, IgnoredAny, MapAccess, Visitor};

        struct HeaderVisitor;

        impl<'de> Visitor<'de> for HeaderVisitor {
            type Value = Header;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a JWT header object")
            }

            fn visit_map<M>(self, mut map: M) -> Result<Self::Value, M::Error>
            where
                M: MapAccess<'de>,
            {
                let mut algorithm: Option<String> = None;
                while let Some(key) = map.next_key::<String>()? {
                    if key == "alg" {
                        if algorithm.is_some() {
                            return Err(M::Error::custom("duplicate alg header"));
                        }
                        algorithm = Some(map.next_value()?);
                    } else {
                        let _: IgnoredAny = map.next_value()?;
                    }
                }
                let algorithm = algorithm.ok_or_else(|| M::Error::custom("missing alg header"))?;
                if algorithm.is_empty() || algorithm == "none" {
                    return Err(M::Error::custom("unsigned JWTs are not accepted"));
                }
                Ok(Header { algorithm })
            }
        }

        deserializer.deserialize_map(HeaderVisitor)
    }
}

struct ParsedToken {
    evidence: WifRuntimeEvidence,
    signing_input: Vec<u8>,
    signature: Vec<u8>,
    algorithm: String,
    issuer: Option<String>,
    audience: Option<String>,
}

impl ParsedToken {
    fn verification_input(&self) -> WifVerificationInput<'_> {
        WifVerificationInput {
            signing_input: &self.signing_input,
            signature: &self.signature,
            algorithm: &self.algorithm,
            subject: &self.evidence.subject,
            workspace: self.evidence.workspace.as_deref(),
            issuer: self.issuer.as_deref(),
            audience: self.audience.as_deref(),
            expires_at: self.evidence.expires_at,
        }
    }
}

/// Open and validate one WIF token file without following the final symlink.
/// `now_unix_seconds` is sampled by the trusted service clock, not read from
/// token transport or caller input.
pub(crate) fn inspect_token_file(
    path: &Path,
    expected_subject: &str,
    expected_workspace: Option<&str>,
    now_unix_seconds: i64,
) -> Result<WifRuntimeEvidence, WifRuntimeError> {
    Ok(parse_token_file(path, expected_subject, expected_workspace, now_unix_seconds)?.evidence)
}

/// Verify one token through an explicitly supplied provider verifier.  The
/// default sealed verifier always returns `VerificationUnavailable`; this
/// function exists so a future deployment can add trust-root-backed JWT or
/// SPIFFE verification without weakening the structural parser.
pub(crate) fn inspect_token_file_with_verifier<V: CodexWifVerifier>(
    path: &Path,
    expected_subject: &str,
    expected_workspace: Option<&str>,
    now_unix_seconds: i64,
    verifier: &V,
) -> Result<WifRuntimeEvidence, WifRuntimeError> {
    let parsed = parse_token_file(path, expected_subject, expected_workspace, now_unix_seconds)?;
    verifier
        .verify(&parsed.verification_input())
        .map_err(|error| match error {
            WifVerificationError::Unavailable => WifRuntimeError::VerificationUnavailable,
            WifVerificationError::Invalid => WifRuntimeError::MalformedToken,
        })?;
    Ok(parsed.evidence)
}

/// Verify a token against persisted Codex WIF trust material.  Missing trust
/// material remains an explicit refusal rather than a claim-only success.
pub(crate) fn inspect_token_file_with_trust(
    path: &Path,
    expected_subject: &str,
    expected_workspace: Option<&str>,
    now_unix_seconds: i64,
    trust: Option<&CodexWifTrustConfig>,
) -> Result<WifRuntimeEvidence, WifRuntimeError> {
    let Some(trust) = trust else {
        return Err(WifRuntimeError::VerificationUnavailable);
    };
    let verifier = Ed25519CodexWifVerifier::from_config(trust).map_err(|error| match error {
        WifVerificationError::Unavailable => WifRuntimeError::VerificationUnavailable,
        WifVerificationError::Invalid => WifRuntimeError::MalformedToken,
    })?;
    inspect_token_file_with_verifier(
        path,
        expected_subject,
        expected_workspace,
        now_unix_seconds,
        &verifier,
    )
}

fn validate_path(path: &Path) -> Result<(), WifRuntimeError> {
    if !path.is_absolute()
        || path.to_str().is_none()
        || path.components().any(|component| {
            matches!(
                component,
                std::path::Component::CurDir | std::path::Component::ParentDir
            )
        })
    {
        return Err(WifRuntimeError::InvalidPath);
    }
    let canonical = fs::canonicalize(path).map_err(|_| WifRuntimeError::Unavailable)?;
    // The final component is opened below with NOFOLLOW.  Do not require the
    // textual path to equal its canonical spelling: supported Unix systems
    // commonly expose `/var` through `/private/var`, and rejecting that
    // harmless system alias would make every protected token unusable.  The
    // canonical target is still checked for the repository boundary, while
    // the no-follow open and metadata checks protect the actual file.
    if validate_wif_token_location(
        &"codex:runtime"
            .parse()
            .map_err(|_| WifRuntimeError::InvalidPath)?,
        &canonical,
    )
    .is_err()
    {
        return Err(WifRuntimeError::InvalidPath);
    }
    Ok(())
}

fn validate_metadata(metadata: &fs::Metadata) -> Result<(), WifRuntimeError> {
    if !metadata.is_file() || metadata.len() == 0 || metadata.len() > MAX_TOKEN_BYTES as u64 {
        return Err(WifRuntimeError::UnsafeFile);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if metadata.nlink() != 1
            || metadata.uid() != rustix::process::getuid().as_raw()
            || metadata.permissions().mode() & 0o077 != 0
        {
            return Err(WifRuntimeError::UnsafeFile);
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        // This boundary has no portable owner/ACL proof.  Unsupported
        // platforms must not turn a readable token into readiness evidence.
        Err(WifRuntimeError::UnsafeFile)
    }
}

fn parse_token_file(
    path: &Path,
    expected_subject: &str,
    expected_workspace: Option<&str>,
    now_unix_seconds: i64,
) -> Result<ParsedToken, WifRuntimeError> {
    validate_path(path)?;
    if expected_subject.is_empty() || expected_workspace.is_some_and(str::is_empty) {
        return Err(WifRuntimeError::MalformedToken);
    }

    let file = open_nofollow(path)?;
    let metadata = file.metadata().map_err(|_| WifRuntimeError::Unavailable)?;
    validate_metadata(&metadata)?;
    let mut bounded = file.take((MAX_TOKEN_BYTES + 1) as u64);
    let mut bytes = Vec::with_capacity(MAX_TOKEN_BYTES);
    bounded
        .read_to_end(&mut bytes)
        .map_err(|_| WifRuntimeError::Unavailable)?;
    if bytes.is_empty() || bytes.len() > MAX_TOKEN_BYTES || bytes.iter().any(|byte| *byte > 0x7f) {
        return Err(WifRuntimeError::MalformedToken);
    }

    let token = std::str::from_utf8(&bytes).map_err(|_| WifRuntimeError::MalformedToken)?;
    let token = token.strip_suffix('\n').unwrap_or(token);
    let mut segments = token.split('.');
    let (Some(header), Some(payload), Some(signature), None) = (
        segments.next(),
        segments.next(),
        segments.next(),
        segments.next(),
    ) else {
        return Err(WifRuntimeError::MalformedToken);
    };
    if header.is_empty() || payload.is_empty() || signature.is_empty() {
        return Err(WifRuntimeError::MalformedToken);
    }
    let header_bytes = decode_base64url(header).ok_or(WifRuntimeError::MalformedToken)?;
    let payload_bytes = decode_base64url(payload).ok_or(WifRuntimeError::MalformedToken)?;
    let signature_bytes = decode_base64url(signature).ok_or(WifRuntimeError::MalformedToken)?;
    if signature_bytes.is_empty() {
        return Err(WifRuntimeError::MalformedToken);
    }
    let header_segment = header;
    // Keep this field consumed so a future verifier cannot accidentally omit
    // the algorithm check when it is added to this parser.
    let header: Header =
        serde_json::from_slice(&header_bytes).map_err(|_| WifRuntimeError::MalformedToken)?;
    let claims: Claims =
        serde_json::from_slice(&payload_bytes).map_err(|_| WifRuntimeError::MalformedToken)?;
    validate_claim_string(&claims.sub)?;
    if let Some(workspace) = claims.workspace.as_deref() {
        validate_claim_string(workspace)?;
    }
    if let Some(issuer) = claims.issuer.as_deref() {
        validate_claim_string(issuer)?;
    }
    if let Some(audience) = claims.audience.as_deref() {
        validate_claim_string(audience)?;
    }
    if claims.exp <= now_unix_seconds {
        return Err(WifRuntimeError::Expired);
    }
    if claims
        .not_before
        .is_some_and(|not_before| not_before > now_unix_seconds)
        || claims
            .issued_at
            .is_some_and(|issued_at| issued_at > now_unix_seconds)
    {
        return Err(WifRuntimeError::NotYetValid);
    }
    if claims.sub != expected_subject {
        return Err(WifRuntimeError::PrincipalMismatch);
    }
    if expected_workspace.is_some_and(|expected| claims.workspace.as_deref() != Some(expected)) {
        return Err(WifRuntimeError::WorkspaceMismatch);
    }

    let signing_input = format!("{header_segment}.{payload}").into_bytes();
    let digest = Sha256::digest(bytes);
    Ok(ParsedToken {
        evidence: WifRuntimeEvidence {
            subject: claims.sub,
            workspace: claims.workspace,
            expires_at: claims.exp,
            token_digest: format!("sha256:{digest:x}"),
        },
        signing_input,
        signature: signature_bytes,
        algorithm: header.algorithm,
        issuer: claims.issuer,
        audience: claims.audience,
    })
}

fn validate_claim_string(value: &str) -> Result<(), WifRuntimeError> {
    if value.is_empty()
        || value.len() > MAX_CLAIM_STRING_BYTES
        || value.chars().any(char::is_control)
    {
        Err(WifRuntimeError::MalformedToken)
    } else {
        Ok(())
    }
}

fn open_nofollow(path: &Path) -> Result<File, WifRuntimeError> {
    #[cfg(unix)]
    {
        let fd = match rustix::fs::open(
            path,
            rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::CLOEXEC | rustix::fs::OFlags::NOFOLLOW,
            rustix::fs::Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(error) if error == rustix::io::Errno::LOOP => {
                return Err(WifRuntimeError::InvalidPath);
            }
            Err(_) => return Err(WifRuntimeError::Unavailable),
        };
        Ok(File::from(fd))
    }
    #[cfg(not(unix))]
    {
        File::open(path).map_err(|_| WifRuntimeError::Unavailable)
    }
}

pub(crate) fn decode_base64url(value: &str) -> Option<Vec<u8>> {
    let mut output = Vec::with_capacity(value.len() * 3 / 4);
    let mut accumulator = 0u32;
    let mut bits = 0u8;
    for byte in value.bytes() {
        let digit = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        };
        accumulator = (accumulator << 6) | u32::from(digit);
        bits = bits.saturating_add(6);
        while bits >= 8 {
            bits -= 8;
            output.push(u8::try_from(accumulator >> bits).ok()?);
            if bits > 0 {
                accumulator &= (1 << bits) - 1;
            } else {
                accumulator = 0;
            }
        }
    }
    if bits >= 6 || (bits > 0 && accumulator != 0) {
        return None;
    }
    (encode_base64url(&output) == value).then_some(output)
}

pub(crate) fn encode_base64url(value: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(value.len().div_ceil(3) * 4);
    let mut accumulator = 0u32;
    let mut bits = 0u8;
    for byte in value {
        accumulator = (accumulator << 8) | u32::from(*byte);
        bits += 8;
        while bits >= 6 {
            bits -= 6;
            out.push(TABLE[((accumulator >> bits) & 63) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(TABLE[((accumulator << (6 - bits)) & 63) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use ed25519_dalek::{Signer, SigningKey};

    #[cfg(unix)]
    use std::fs;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    use tempfile::NamedTempFile;

    use super::*;

    fn encode(value: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::new();
        let mut accumulator = 0u32;
        let mut bits = 0u8;
        for byte in value {
            accumulator = (accumulator << 8) | u32::from(*byte);
            bits += 8;
            while bits >= 6 {
                bits -= 6;
                out.push(TABLE[((accumulator >> bits) & 63) as usize] as char);
            }
        }
        if bits > 0 {
            out.push(TABLE[((accumulator << (6 - bits)) & 63) as usize] as char);
        }
        out
    }

    fn token(exp: i64, subject: &str, workspace: &str) -> String {
        let header = encode(br#"{"alg":"RS256","typ":"JWT"}"#);
        let claims =
            format!("{{\"exp\":{exp},\"sub\":\"{subject}\",\"workspace\":\"{workspace}\"}}");
        format!("{header}.{}.sig", encode(claims.as_bytes()))
    }

    fn signed_token(
        signing_key: &SigningKey,
        exp: i64,
        subject: &str,
        workspace: &str,
        issuer: &str,
        audience: &str,
    ) -> String {
        let header = encode(br#"{"alg":"EdDSA","typ":"JWT"}"#);
        let claims = format!(
            "{{\"exp\":{exp},\"sub\":\"{subject}\",\"workspace\":\"{workspace}\",\"iss\":\"{issuer}\",\"aud\":\"{audience}\"}}"
        );
        let payload = encode(claims.as_bytes());
        let signing_input = format!("{header}.{payload}");
        let signature = signing_key.sign(signing_input.as_bytes());
        format!("{signing_input}.{}", encode(&signature.to_bytes()))
    }

    fn trust_config(signing_key: &SigningKey, issuer: &str, audience: &str) -> CodexWifTrustConfig {
        CodexWifTrustConfig {
            issuer: issuer.to_owned(),
            audience: audience.to_owned(),
            ed25519_public_key: encode(signing_key.verifying_key().as_bytes()),
        }
    }

    fn write_token(token: &str) -> (NamedTempFile, std::path::PathBuf) {
        let mut file = NamedTempFile::new().unwrap_or_else(|_| panic!("temp file"));
        file.as_file_mut()
            .write_all(token.as_bytes())
            .unwrap_or_else(|_| panic!("write token"));
        #[cfg(unix)]
        fs::set_permissions(file.path(), fs::Permissions::from_mode(0o600))
            .unwrap_or_else(|_| panic!("permissions"));
        let path = canonical_temp_path(&file);
        (file, path)
    }

    fn canonical_temp_path(file: &NamedTempFile) -> std::path::PathBuf {
        file.path()
            .canonicalize()
            .unwrap_or_else(|_| panic!("canonical temp file path"))
    }

    #[test]
    #[cfg(unix)]
    fn valid_token_returns_only_nonsecret_evidence() {
        let mut file = NamedTempFile::new().unwrap_or_else(|_| panic!("temp file"));
        file.as_file_mut()
            .write_all(
                token(
                    2_000_000_000,
                    "service-account:factory",
                    "chatgpt-workspace:factory",
                )
                .as_bytes(),
            )
            .unwrap_or_else(|_| panic!("write token"));
        #[cfg(unix)]
        fs::set_permissions(file.path(), fs::Permissions::from_mode(0o600))
            .unwrap_or_else(|_| panic!("permissions"));
        let path = canonical_temp_path(&file);
        let evidence = inspect_token_file(
            &path,
            "service-account:factory",
            Some("chatgpt-workspace:factory"),
            1_900_000_000,
        )
        .unwrap_or_else(|error| panic!("valid token: {error:?}"));
        assert!(evidence.subject_present());
        assert!(evidence.workspace_present());
        assert_eq!(evidence.expires_at(), 2_000_000_000);
        assert!(format!("{evidence:?}").contains("redacted"));
        assert!(!format!("{evidence:?}").contains("factory"));
    }

    #[test]
    #[cfg(unix)]
    fn expiry_and_binding_fail_closed() {
        let mut file = NamedTempFile::new().unwrap_or_else(|_| panic!("temp file"));
        file.as_file_mut()
            .write_all(token(10, "service-account:factory", "chatgpt-workspace:factory").as_bytes())
            .unwrap_or_else(|_| panic!("write token"));
        #[cfg(unix)]
        fs::set_permissions(file.path(), fs::Permissions::from_mode(0o600))
            .unwrap_or_else(|_| panic!("permissions"));
        let path = canonical_temp_path(&file);
        assert_eq!(
            inspect_token_file(&path, "service-account:factory", None, 10),
            Err(WifRuntimeError::Expired)
        );
        assert_eq!(
            inspect_token_file(&path, "user:other", None, 1),
            Err(WifRuntimeError::PrincipalMismatch)
        );
    }

    #[test]
    #[cfg(unix)]
    fn unsigned_jwt_and_duplicate_claims_are_rejected() {
        let mut file = NamedTempFile::new().unwrap_or_else(|_| panic!("temp file"));
        let unsigned_header = encode(br#"{"alg":"none"}"#);
        let payload = encode(br#"{"exp":2000000000,"sub":"service-account:factory","workspace":"chatgpt-workspace:factory"}"#);
        file.as_file_mut()
            .write_all(format!("{unsigned_header}.{payload}.sig").as_bytes())
            .unwrap_or_else(|_| panic!("write unsigned token"));
        #[cfg(unix)]
        fs::set_permissions(file.path(), fs::Permissions::from_mode(0o600))
            .unwrap_or_else(|_| panic!("permissions"));
        let path = canonical_temp_path(&file);
        assert_eq!(
            inspect_token_file(
                &path,
                "service-account:factory",
                Some("chatgpt-workspace:factory"),
                1_900_000_000,
            ),
            Err(WifRuntimeError::MalformedToken)
        );

        let mut duplicate = NamedTempFile::new().unwrap_or_else(|_| panic!("temp file"));
        let claims = encode(br#"{"exp":2000000000,"exp":2000000001,"sub":"service-account:factory","workspace":"chatgpt-workspace:factory"}"#);
        let header = encode(br#"{"alg":"RS256"}"#);
        duplicate
            .as_file_mut()
            .write_all(format!("{header}.{claims}.sig").as_bytes())
            .unwrap_or_else(|_| panic!("write duplicate token"));
        #[cfg(unix)]
        fs::set_permissions(duplicate.path(), fs::Permissions::from_mode(0o600))
            .unwrap_or_else(|_| panic!("permissions"));
        let duplicate_path = canonical_temp_path(&duplicate);
        assert_eq!(
            inspect_token_file(
                &duplicate_path,
                "service-account:factory",
                Some("chatgpt-workspace:factory"),
                1_900_000_000,
            ),
            Err(WifRuntimeError::MalformedToken)
        );
    }

    #[test]
    #[cfg(unix)]
    fn sealed_verifier_refuses_structurally_valid_token() {
        let mut file = NamedTempFile::new().unwrap_or_else(|_| panic!("temp file"));
        file.as_file_mut()
            .write_all(
                token(
                    2_000_000_000,
                    "service-account:factory",
                    "chatgpt-workspace:factory",
                )
                .as_bytes(),
            )
            .unwrap_or_else(|_| panic!("write token"));
        #[cfg(unix)]
        fs::set_permissions(file.path(), fs::Permissions::from_mode(0o600))
            .unwrap_or_else(|_| panic!("permissions"));
        let path = canonical_temp_path(&file);
        assert_eq!(
            inspect_token_file_with_verifier(
                &path,
                "service-account:factory",
                Some("chatgpt-workspace:factory"),
                1_900_000_000,
                &SealedCodexWifVerifier,
            ),
            Err(WifRuntimeError::VerificationUnavailable)
        );
    }

    #[test]
    #[cfg(unix)]
    fn configured_ed25519_verifier_accepts_bound_token() {
        let signing_key = SigningKey::from_bytes(&[7; 32]);
        let token = signed_token(
            &signing_key,
            2_000_000_000,
            "service-account:factory",
            "chatgpt-workspace:factory",
            "https://issuer.example",
            "ctxlane",
        );
        let (_file, path) = write_token(&token);
        let trust = trust_config(&signing_key, "https://issuer.example", "ctxlane");
        let evidence = inspect_token_file_with_trust(
            &path,
            "service-account:factory",
            Some("chatgpt-workspace:factory"),
            1_900_000_000,
            Some(&trust),
        )
        .unwrap_or_else(|error| panic!("signed token: {error:?}"));
        assert_eq!(evidence.subject(), "service-account:factory");
        assert_eq!(evidence.workspace(), Some("chatgpt-workspace:factory"));
    }

    #[test]
    #[cfg(unix)]
    fn configured_ed25519_verifier_rejects_wrong_signature_binding_and_algorithm() {
        let signing_key = SigningKey::from_bytes(&[7; 32]);
        let other_key = SigningKey::from_bytes(&[8; 32]);
        let token = signed_token(
            &signing_key,
            2_000_000_000,
            "service-account:factory",
            "chatgpt-workspace:factory",
            "https://issuer.example",
            "ctxlane",
        );
        let (_file, path) = write_token(&token);
        let wrong_key = trust_config(&other_key, "https://issuer.example", "ctxlane");
        assert_eq!(
            inspect_token_file_with_trust(
                &path,
                "service-account:factory",
                Some("chatgpt-workspace:factory"),
                1_900_000_000,
                Some(&wrong_key),
            ),
            Err(WifRuntimeError::MalformedToken)
        );
        let wrong_issuer = trust_config(&signing_key, "https://other.example", "ctxlane");
        assert_eq!(
            inspect_token_file_with_trust(
                &path,
                "service-account:factory",
                Some("chatgpt-workspace:factory"),
                1_900_000_000,
                Some(&wrong_issuer),
            ),
            Err(WifRuntimeError::MalformedToken)
        );
        let wrong_audience = trust_config(&signing_key, "https://issuer.example", "other");
        assert_eq!(
            inspect_token_file_with_trust(
                &path,
                "service-account:factory",
                Some("chatgpt-workspace:factory"),
                1_900_000_000,
                Some(&wrong_audience),
            ),
            Err(WifRuntimeError::MalformedToken)
        );
        let _ = token;
    }

    #[test]
    fn missing_trust_is_not_claim_verification() {
        let (_file, path) = write_token(&token(
            2_000_000_000,
            "service-account:factory",
            "chatgpt-workspace:factory",
        ));
        assert_eq!(
            inspect_token_file_with_trust(
                &path,
                "service-account:factory",
                Some("chatgpt-workspace:factory"),
                1_900_000_000,
                None,
            ),
            Err(WifRuntimeError::VerificationUnavailable)
        );
    }

    #[test]
    #[cfg(not(unix))]
    fn token_inspection_refuses_without_portable_owner_and_acl_proof() {
        let signing_key = SigningKey::from_bytes(&[7; 32]);
        let (_file, path) = write_token(&signed_token(
            &signing_key,
            2_000_000_000,
            "service-account:factory",
            "chatgpt-workspace:factory",
            "https://issuer.example",
            "ctxlane",
        ));
        let trust = trust_config(&signing_key, "https://issuer.example", "ctxlane");
        assert_eq!(
            inspect_token_file_with_trust(
                &path,
                "service-account:factory",
                Some("chatgpt-workspace:factory"),
                1_900_000_000,
                Some(&trust),
            ),
            Err(WifRuntimeError::UnsafeFile)
        );
    }

    #[test]
    #[cfg(unix)]
    fn group_or_world_readable_token_is_unsafe() {
        let mut file = NamedTempFile::new().unwrap_or_else(|_| panic!("temp file"));
        file.as_file_mut()
            .write_all(
                token(
                    2_000_000_000,
                    "service-account:factory",
                    "chatgpt-workspace:factory",
                )
                .as_bytes(),
            )
            .unwrap_or_else(|_| panic!("write token"));
        fs::set_permissions(file.path(), fs::Permissions::from_mode(0o640))
            .unwrap_or_else(|_| panic!("permissions"));
        let path = canonical_temp_path(&file);
        assert_eq!(
            inspect_token_file(
                &path,
                "service-account:factory",
                Some("chatgpt-workspace:factory"),
                1_900_000_000,
            ),
            Err(WifRuntimeError::UnsafeFile)
        );
    }

    #[test]
    #[cfg(unix)]
    fn symlinked_token_path_is_rejected_before_read() {
        let directory = tempfile::tempdir().unwrap_or_else(|_| panic!("tempdir"));
        let target = directory.path().join("target.jwt");
        let link = directory.path().join("link.jwt");
        fs::write(
            &target,
            token(
                2_000_000_000,
                "service-account:factory",
                "chatgpt-workspace:factory",
            ),
        )
        .unwrap_or_else(|_| panic!("write token"));
        fs::set_permissions(&target, fs::Permissions::from_mode(0o600))
            .unwrap_or_else(|_| panic!("permissions"));
        std::os::unix::fs::symlink(&target, &link).unwrap_or_else(|_| panic!("symlink token"));
        assert_eq!(
            inspect_token_file(
                &link,
                "service-account:factory",
                Some("chatgpt-workspace:factory"),
                1_900_000_000,
            ),
            Err(WifRuntimeError::InvalidPath)
        );
    }
}
