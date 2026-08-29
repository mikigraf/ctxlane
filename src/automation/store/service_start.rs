//! Sealed evidence for the current OS boot, required to open the automation
//! lease store. Construction validates and canonicalizes the boot identity;
//! nothing outside this module can bypass that validation.

use super::StoreError;

/// Crate-private evidence of the current boot identity. Values can only be
/// constructed through [`ServiceStartEvidence::new`], which validates and
/// canonicalizes the boot identity before this value can reach the store.
///
/// The store consumes this evidence by value and reads the canonical boot
/// text only through [`ServiceStartEvidence::canonical`], so a caller can
/// never substitute an uninspected string for a validated boot identity.
#[derive(Clone)]
pub(crate) struct ServiceStartEvidence {
    boot_identity: String,
}

impl ServiceStartEvidence {
    /// `boot_uuid` must be a canonical UUID-shaped Linux boot identifier:
    /// exactly the 8-4-4-4-12 hex-and-hyphen text, lowercase and nonzero,
    /// without a `boot:` prefix. This intentionally does not require the
    /// RFC 4122 version or variant bits — any UUID-shaped value the kernel
    /// exposes as the boot ID is accepted.
    pub(crate) fn new(boot_uuid: &str) -> Result<Self, StoreError> {
        if !is_canonical_boot_uuid(boot_uuid) {
            return Err(StoreError::InvalidBootIdentity);
        }
        Ok(Self {
            boot_identity: format!("boot:{boot_uuid}"),
        })
    }

    #[must_use]
    pub(super) fn canonical(&self) -> &str {
        &self.boot_identity
    }

    #[cfg(test)]
    pub(crate) fn test_fixture() -> Self {
        Self::new("01234567-89ab-4def-8123-456789abcdef")
            .unwrap_or_else(|error| panic!("test boot evidence: {error:?}"))
    }
}

fn is_canonical_boot_uuid(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    for (index, byte) in bytes.iter().enumerate() {
        let expected_hyphen = matches!(index, 8 | 13 | 18 | 23);
        if expected_hyphen {
            if *byte != b'-' {
                return false;
            }
        } else if !byte.is_ascii_digit() && !matches!(byte, b'a'..=b'f') {
            return false;
        }
    }
    value.bytes().any(|byte| byte != b'0' && byte != b'-')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_uppercase_control_missing_hyphen_and_all_zero() {
        assert!(ServiceStartEvidence::new("01234567-89AB-4def-8123-456789abcdef").is_err());
        assert!(ServiceStartEvidence::new("0123456789ab4def8123456789abcdef00").is_err());
        assert!(ServiceStartEvidence::new("00000000-0000-0000-0000-000000000000").is_err());
        assert!(ServiceStartEvidence::new("01234567\n89ab-4def-8123-456789abcdef").is_err());
    }

    #[test]
    fn valid_uuid_canonicalizes_with_a_boot_prefix() {
        let evidence = ServiceStartEvidence::new("01234567-89ab-4def-8123-456789abcdef")
            .unwrap_or_else(|error| panic!("valid: {error:?}"));
        assert_eq!(
            evidence.canonical(),
            "boot:01234567-89ab-4def-8123-456789abcdef"
        );
    }
}
