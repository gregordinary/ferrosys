//! Names stored as UTF-16, as text.

/// UTF-16 code units as text.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Decoded {
    /// The text, with U+FFFD for each unit that stands for no character.
    ///
    /// Replaced and not refused, so a tree holding such a name can still be listed. The caller
    /// raises the deviation.
    pub(crate) text: String,
    /// Whether there was such a unit.
    pub(crate) ill_formed: bool,
}

impl Decoded {
    pub(crate) fn from_utf16(units: &[u16]) -> Self {
        let mut text = String::with_capacity(units.len());
        let mut ill_formed = false;
        for ch in char::decode_utf16(units.iter().copied()) {
            ill_formed |= ch.is_err();
            text.push(ch.unwrap_or(char::REPLACEMENT_CHARACTER));
        }
        Self { text, ill_formed }
    }
}

#[cfg(test)]
mod tests {
    use super::Decoded;

    #[test]
    fn a_unit_that_stands_for_no_character_is_replaced_and_said() {
        let decoded = |units: &[u16]| {
            let Decoded { text, ill_formed } = Decoded::from_utf16(units);
            (text, ill_formed)
        };
        assert_eq!(decoded(&[]), (String::new(), false));
        let whole: Vec<u16> = "a\u{e9}\u{1f980}".encode_utf16().collect();
        assert_eq!(decoded(&whole), ("a\u{e9}\u{1f980}".to_string(), false));
        // Half of a pair at the end, and the halves the wrong way round.
        assert_eq!(decoded(&whole[..3]), ("a\u{e9}\u{fffd}".to_string(), true));
        let turned = [0xdd80, 0xd83e, 0x62];
        assert_eq!(decoded(&turned), ("\u{fffd}\u{fffd}b".to_string(), true));
        // The replacement character as stored is a character.
        assert_eq!(decoded(&[0xfffd]), ("\u{fffd}".to_string(), false));
    }
}
