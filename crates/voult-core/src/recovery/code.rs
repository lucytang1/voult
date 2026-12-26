//! `XXXX-XXXX-…` Crockford base32 for the 160-bit secret. No checksum: opening
//! the vault with it is the check.

use zeroize::Zeroizing;

use crate::crypto::RecoverySecret;

const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
/// 32 symbols of 5 bits are exactly the 160 bits of the secret.
const SYMBOLS: usize = 32;
/// The symbols plus a dash between each group of four.
const CODE_LEN: usize = SYMBOLS + SYMBOLS / 4 - 1;

pub fn format_code(secret: &RecoverySecret) -> Zeroizing<String> {
    // Exact capacity, so the secret is never copied by a reallocation.
    let mut out = Zeroizing::new(String::with_capacity(CODE_LEN));
    let mut bits: u32 = 0;
    let mut count: u32 = 0;
    let mut symbols = 0usize;
    for &byte in secret.expose() {
        bits = (bits << 8) | u32::from(byte);
        count += 8;
        while count >= 5 {
            count -= 5;
            if symbols > 0 && symbols.is_multiple_of(4) {
                out.push('-');
            }
            // The mask keeps the index below 32.
            if let Some(&c) = ALPHABET.get(((bits >> count) & 31) as usize) {
                out.push(char::from(c));
            }
            symbols += 1;
        }
        // Drop consumed bits so the accumulator never overflows.
        bits &= (1 << count) - 1;
    }
    out
}

/// Accepts lowercase, spaces, misplaced dashes, and Crockford's O/I/L aliases.
pub fn parse_code(text: &str) -> Option<RecoverySecret> {
    let mut out = Zeroizing::new([0u8; 20]);
    let mut slots = out.iter_mut();
    let mut bits: u32 = 0;
    let mut count: u32 = 0;
    let mut symbols = 0usize;
    for c in text.chars().filter(|c| !c.is_whitespace() && *c != '-') {
        symbols += 1;
        // A wrong length must never truncate into another valid secret.
        if symbols > SYMBOLS {
            return None;
        }
        bits = (bits << 5) | value_of(c)?;
        count += 5;
        if count >= 8 {
            count -= 8;
            *slots.next()? = ((bits >> count) & 0xff) as u8;
        }
        bits &= (1 << count) - 1;
    }
    (symbols == SYMBOLS).then(|| RecoverySecret::from_bytes(*out))
}

/// `U` has no alias on purpose: a code containing it was never issued.
fn value_of(c: char) -> Option<u32> {
    let c = match c.to_ascii_uppercase() {
        'O' => '0',
        'I' | 'L' => '1',
        other => other,
    };
    let index = ALPHABET.iter().position(|&a| char::from(a) == c)?;
    u32::try_from(index).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: [u8; 20] = [
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19,
    ];
    const KAT: &str = "000G-40R4-0M30-E209-185G-R38E-1W81-24GK";

    fn random_secret() -> RecoverySecret {
        RecoverySecret::from_bytes(crate::crypto::random())
    }

    fn parsed(text: &str) -> Option<[u8; 20]> {
        parse_code(text).map(|s| *s.expose())
    }

    #[test]
    fn round_trips_many_random_secrets() {
        for _ in 0..256 {
            let secret = random_secret();
            assert_eq!(parsed(&format_code(&secret)), Some(*secret.expose()));
        }
    }

    #[test]
    fn matches_the_known_answer_rendering() {
        let code = format_code(&RecoverySecret::from_bytes(SECRET));
        assert_eq!(code.as_str(), KAT);
        assert_eq!(code.split('-').count(), 8);
        assert!(code.split('-').all(|g| g.len() == 4));
    }

    #[test]
    fn emits_only_the_crockford_alphabet() {
        for _ in 0..512 {
            let code = format_code(&random_secret());
            assert!(!code.contains(['I', 'L', 'O', 'U']));
        }
    }

    #[test]
    fn reads_back_lowercase_dashes_and_spaces() {
        let dashed: Vec<String> = KAT.chars().map(String::from).collect();
        for text in [
            KAT.to_lowercase(),
            format!("  {KAT}  "),
            KAT.replace('-', ""),
            KAT.replace('-', " "),
            dashed.join("-"),
        ] {
            assert_eq!(parsed(&text), Some(SECRET), "{text}");
        }
    }

    #[test]
    fn tolerates_the_ambiguous_characters_a_human_substitutes() {
        for one in ["I", "L"] {
            let typed = KAT.replace('1', one).replace('0', "O");
            assert_ne!(typed, KAT);
            assert_eq!(parsed(&typed), Some(SECRET));
            assert_eq!(parsed(&typed.to_lowercase()), Some(SECRET));
        }
    }

    #[test]
    fn rejects_a_code_of_the_wrong_length() {
        for text in [
            &KAT[..KAT.len() - 1],
            &format!("{KAT}A"),
            "",
            "ABCD-EFGH",
            &KAT.repeat(2),
        ] {
            assert_eq!(parsed(text), None, "{text}");
        }
    }

    #[test]
    fn rejects_characters_outside_the_alphabet_including_u() {
        let stripped = KAT.replace('-', "");
        assert_eq!(parsed(&stripped), Some(SECRET));
        assert_eq!(parsed(&format!("U{}", &stripped[1..])), None);
        assert_eq!(parsed(&format!("{}!", &stripped[..31])), None);
        assert_eq!(parsed(&format!("{}é", &stripped[..31])), None);
    }
}
