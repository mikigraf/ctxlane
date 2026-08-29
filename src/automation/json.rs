//! Streaming JSON structural checks shared by authenticated automation wires.
//!
//! Serde's default object deserializer keeps the last duplicate member. That
//! is unsafe for authority-bearing requests because two readers could bind
//! different values to the same signed field. Keep this check streaming and
//! allocation-bounded: the typed contract parser still owns all field and
//! value validation after this structural pass.

use serde::de::{DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use std::{collections::HashSet, fmt};

/// Maximum JSON nesting depth allowed for security and `DoS` prevention.
///
/// This hard limit prevents unbounded recursive descent from deeply nested
/// objects or arrays. Set to 64, which is sufficient for all legitimate
/// automation payloads while preventing stack exhaustion attacks.
const MAX_NESTING_DEPTH: usize = 64;

struct UniqueKeyCheck {
    depth: usize,
}

impl<'de> DeserializeSeed<'de> for UniqueKeyCheck {
    type Value = ();

    fn deserialize<D>(self, deserializer: D) -> Result<(), D::Error>
    where
        D: Deserializer<'de>,
    {
        if self.depth > MAX_NESTING_DEPTH {
            return Err(serde::de::Error::custom(
                "nesting depth exceeds maximum allowed",
            ));
        }
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for UniqueKeyCheck {
    type Value = ();

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON value whose objects all have unique keys")
    }

    fn visit_bool<E: serde::de::Error>(self, _value: bool) -> Result<(), E> {
        Ok(())
    }

    fn visit_i64<E: serde::de::Error>(self, _value: i64) -> Result<(), E> {
        Ok(())
    }

    fn visit_u64<E: serde::de::Error>(self, _value: u64) -> Result<(), E> {
        Ok(())
    }

    fn visit_f64<E: serde::de::Error>(self, _value: f64) -> Result<(), E> {
        Ok(())
    }

    fn visit_str<E: serde::de::Error>(self, _value: &str) -> Result<(), E> {
        Ok(())
    }

    fn visit_unit<E: serde::de::Error>(self) -> Result<(), E> {
        Ok(())
    }

    fn visit_seq<A>(self, mut sequence: A) -> Result<(), A::Error>
    where
        A: SeqAccess<'de>,
    {
        while sequence
            .next_element_seed(UniqueKeyCheck {
                depth: self.depth + 1,
            })?
            .is_some()
        {}
        Ok(())
    }

    fn visit_map<A>(self, mut map: A) -> Result<(), A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut seen = HashSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if !seen.insert(key) {
                return Err(serde::de::Error::custom("duplicate object key"));
            }
            map.next_value_seed(UniqueKeyCheck {
                depth: self.depth + 1,
            })?;
        }
        Ok(())
    }
}

/// Validate one complete JSON document and reject duplicate keys at every
/// nesting depth, including objects inside arrays.
///
/// Also enforces the maximum nesting depth limit to prevent unbounded
/// recursion from deeply nested structures.
pub(crate) fn validate_unique_document(payload: &[u8]) -> Result<(), serde_json::Error> {
    let mut deserializer = serde_json::Deserializer::from_slice(payload);
    UniqueKeyCheck { depth: 0 }.deserialize(&mut deserializer)?;
    deserializer.end()
}

/// Find a key in the top-level JSON object without treating the same text in
/// a nested value as an envelope marker. This bounded scanner is used only to
/// route malformed frames to the JSON-RPC error path; complete validation is
/// still performed by [`validate_unique_document`] and the typed decoder.
pub(crate) fn has_top_level_key(payload: &[u8], wanted: &str) -> bool {
    let mut index = 0;
    skip_ascii_whitespace(payload, &mut index);
    if payload.get(index) != Some(&b'{') {
        return false;
    }
    index += 1;
    loop {
        skip_ascii_whitespace(payload, &mut index);
        if payload.get(index) == Some(&b'}') {
            return false;
        }
        if payload.get(index) != Some(&b'"') {
            return false;
        }
        let key_start = index;
        let Some(key_end) = string_end(payload, index) else {
            return false;
        };
        let key = serde_json::from_slice::<String>(&payload[key_start..=key_end]).ok();
        index = key_end + 1;
        skip_ascii_whitespace(payload, &mut index);
        if payload.get(index) != Some(&b':') {
            return false;
        }
        if key.as_deref() == Some(wanted) {
            return true;
        }
        index += 1;
        if !skip_value(payload, &mut index) {
            return false;
        }
        skip_ascii_whitespace(payload, &mut index);
        match payload.get(index) {
            Some(b',') => index += 1,
            _ => return false,
        }
    }
}

fn skip_ascii_whitespace(payload: &[u8], index: &mut usize) {
    while matches!(payload.get(*index), Some(b' ' | b'\n' | b'\r' | b'\t')) {
        *index += 1;
    }
}

fn string_end(payload: &[u8], start: usize) -> Option<usize> {
    let mut index = start + 1;
    while let Some(byte) = payload.get(index).copied() {
        match byte {
            b'"' => return Some(index),
            b'\\' => {
                index += 1;
                payload.get(index)?;
            }
            byte if byte < 0x20 => return None,
            _ => {}
        }
        index += 1;
    }
    None
}

fn skip_value(payload: &[u8], index: &mut usize) -> bool {
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    while let Some(byte) = payload.get(*index).copied() {
        if in_string {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_string = false;
            }
            *index += 1;
            continue;
        }
        match byte {
            b'"' => in_string = true,
            b'{' | b'[' => depth += 1,
            b'}' | b']' if depth > 0 => depth -= 1,
            b',' | b'}' if depth == 0 => return true,
            _ => {}
        }
        *index += 1;
    }
    !in_string && depth == 0
}

#[cfg(test)]
mod tests {
    use super::{has_top_level_key, validate_unique_document};

    #[test]
    fn rejects_duplicates_and_escape_equivalent_keys_at_any_depth() {
        for payload in [
            br#"{"a":1,"a":2}"#.as_slice(),
            br#"{"nested":[{"a":1,"\u0061":2}]}"#.as_slice(),
        ] {
            assert!(validate_unique_document(payload).is_err());
        }
    }

    #[test]
    fn rejects_trailing_documents_but_accepts_unique_values() {
        assert!(validate_unique_document(br#"{"a":[1,true,null]}"#).is_ok());
        assert!(validate_unique_document(br#"{"a":1}{"b":2}"#).is_err());
    }

    #[test]
    fn rejects_nesting_depth_exceeding_maximum() {
        // Build a payload that exceeds MAX_NESTING_DEPTH (64).
        // Each level adds one depth: {"a": {"a": {"a": ... }}}
        let mut deep_object = String::from("1");
        for _ in 0..=64 {
            deep_object = format!(r#"{{"a":{deep_object}}}"#);
        }
        assert!(validate_unique_document(deep_object.as_bytes()).is_err());
    }

    #[test]
    fn accepts_nesting_depth_at_maximum() {
        // Build a payload exactly at MAX_NESTING_DEPTH (64).
        let mut deep_object = String::from("1");
        for _ in 0..64 {
            deep_object = format!(r#"{{"a":{deep_object}}}"#);
        }
        assert!(validate_unique_document(deep_object.as_bytes()).is_ok());
    }

    #[test]
    fn top_level_marker_scan_ignores_nested_and_string_content() {
        assert!(has_top_level_key(
            br#"{"method":"x","params":{}}"#,
            "method"
        ));
        assert!(has_top_level_key(
            br#"{"jsonrpc":"2.0","broken""#,
            "jsonrpc"
        ));
        assert!(!has_top_level_key(
            br#"{"params":{"method":"x"},"text":"jsonrpc"}"#,
            "method"
        ));
        assert!(!has_top_level_key(
            br#"{"schema":"ctxlane.identity-lease-request/v1"}"#,
            "method"
        ));
    }
}
