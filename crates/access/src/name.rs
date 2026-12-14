//! Naming rule shared by topics, groups and roles.

/// Longest accepted name, in bytes.
pub const MAX_NAME_BYTES: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NameError {
    #[error("must be 1-128 bytes")]
    Length,
    #[error("cannot start or end with '.'")]
    EdgeDot,
    #[error("cannot contain consecutive dots")]
    EmptySegment,
    #[error("must contain only lowercase ASCII letters, digits, '.', '_', or '-'")]
    Character,
}

/// Check a topic, group or role name: 1-128 bytes of lowercase ASCII letters,
/// digits, `.`, `_` and `-`, with no empty dot-separated segment.
///
/// Resource patterns are built from the same alphabet plus `*` and `/`, so a
/// name that passes this check can never be mistaken for a pattern.
pub fn validate_name(value: &str) -> Result<(), NameError> {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_NAME_BYTES {
        return Err(NameError::Length);
    }
    if bytes[0] == b'.' || bytes[bytes.len() - 1] == b'.' {
        return Err(NameError::EdgeDot);
    }
    let mut previous_dot = false;
    for &byte in bytes {
        if !is_name_byte(byte) && byte != b'.' {
            return Err(NameError::Character);
        }
        if byte == b'.' && previous_dot {
            return Err(NameError::EmptySegment);
        }
        previous_dot = byte == b'.';
    }
    Ok(())
}

/// Whether a byte may appear inside one segment of a name.
pub(crate) fn is_name_byte(byte: u8) -> bool {
    byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_' || byte == b'-'
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_dotted_lowercase_names_up_to_the_limit() {
        assert_eq!(validate_name("billing.eu-west.invoices_v2"), Ok(()));
        assert_eq!(validate_name(&"a".repeat(128)), Ok(()));
    }

    #[test]
    fn rejects_malformed_names() {
        assert_eq!(validate_name(""), Err(NameError::Length));
        assert_eq!(validate_name(&"a".repeat(129)), Err(NameError::Length));
        assert_eq!(validate_name(".billing"), Err(NameError::EdgeDot));
        assert_eq!(validate_name("billing."), Err(NameError::EdgeDot));
        assert_eq!(validate_name("billing..eu"), Err(NameError::EmptySegment));
        assert_eq!(validate_name("Billing"), Err(NameError::Character));
        assert_eq!(validate_name("billing/eu"), Err(NameError::Character));
        assert_eq!(validate_name("billing.*"), Err(NameError::Character));
    }
}
