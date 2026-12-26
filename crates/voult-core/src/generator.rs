//! Password generator and strength estimate.

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::ops::Secret;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Options {
    /// 8..=128
    pub length: u8,
    pub lowercase: bool,
    pub uppercase: bool,
    pub digits: bool,
    pub symbols: bool,
    /// Leaves out characters that look alike (`O0`, `l1I|`).
    pub avoid_ambiguous: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            length: 20,
            lowercase: true,
            uppercase: true,
            digits: true,
            symbols: true,
            avoid_ambiguous: true,
        }
    }
}

const LOWERCASE: &str = "abcdefghijklmnopqrstuvwxyz";
const UPPERCASE: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &str = "0123456789";
const SYMBOLS: &str = "!@#$%^&*()-_=+[]{};:,.?|";
const AMBIGUOUS: &str = "O0l1I|";

/// Uniform and unbiased (rejection sampling). Contains at least one character of
/// each chosen class. Out-of-range options are clamped; no class means lowercase.
pub fn generate(options: Options) -> Secret {
    let length = usize::from(options.length.clamp(8, 128));
    let mut classes: Vec<Vec<char>> = [
        (options.lowercase, LOWERCASE),
        (options.uppercase, UPPERCASE),
        (options.digits, DIGITS),
        (options.symbols, SYMBOLS),
    ]
    .into_iter()
    .filter(|(chosen, _)| *chosen)
    .map(|(_, class)| usable(class, options.avoid_ambiguous))
    .collect();
    if classes.is_empty() {
        classes.push(usable(LOWERCASE, options.avoid_ambiguous));
    }
    let alphabet = classes.concat();

    // Sized once, so no copy of the password is left behind by a reallocation
    // (every character is ASCII).
    let mut password = Zeroizing::new(String::with_capacity(length));
    // A candidate missing a class is thrown away whole. Forcing characters into
    // chosen positions instead would make some passwords likelier than others.
    loop {
        password.clear();
        fill(&mut password, &alphabet, length);
        if classes.iter().all(|class| password.contains(&class[..])) {
            return Secret::new(std::mem::take(&mut *password));
        }
    }
}

fn usable(class: &str, avoid_ambiguous: bool) -> Vec<char> {
    class
        .chars()
        .filter(|c| !(avoid_ambiguous && AMBIGUOUS.contains(*c)))
        .collect()
}

/// Appends uniformly chosen characters. `alphabet` holds 1..=256 entries.
fn fill(out: &mut String, alphabet: &[char], length: usize) {
    // Bytes at or above the largest multiple of the alphabet size would favour
    // the first characters, so they are skipped.
    let limit = 256 - 256 % alphabet.len();
    let mut missing = length;
    while missing > 0 {
        let bytes = Zeroizing::new(crate::crypto::random::<64>());
        let chosen = bytes
            .iter()
            .map(|&b| usize::from(b))
            .filter(|&b| b < limit)
            .filter_map(|b| alphabet.get(b % alphabet.len()));
        for &c in chosen.take(missing) {
            out.push(c);
            missing -= 1;
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Strength {
    /// 0 (trivial) to 4 (strong), from zxcvbn.
    pub score: u8,
}

/// zxcvbn itself examines only the first 100 characters, which bounds the time.
pub fn strength(password: &str, context: &[&str]) -> Strength {
    Strength {
        score: zxcvbn::zxcvbn(password, context).score().into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn options(length: u8, classes: [bool; 4], avoid_ambiguous: bool) -> Options {
        let [lowercase, uppercase, digits, symbols] = classes;
        Options {
            length,
            lowercase,
            uppercase,
            digits,
            symbols,
            avoid_ambiguous,
        }
    }

    #[test]
    fn every_chosen_class_appears_and_nothing_else() {
        let is: [fn(char) -> bool; 4] = [
            |c| c.is_ascii_lowercase(),
            |c| c.is_ascii_uppercase(),
            |c| c.is_ascii_digit(),
            |c| c.is_ascii_punctuation(),
        ];
        for mask in 1..16u8 {
            let chosen = [0, 1, 2, 3].map(|i| mask & (1 << i) != 0);
            // The shortest length is where a missing class is most likely.
            for _ in 0..200 {
                let password = generate(options(8, chosen, false));
                for (class, wanted) in is.iter().zip(chosen) {
                    assert_eq!(password.expose().chars().any(class), wanted, "mask {mask}");
                }
            }
        }
    }

    #[test]
    fn no_position_is_reserved_for_a_class() {
        let mut first = [false; 4];
        let mut last = [false; 4];
        let class = |c: Option<char>| match c {
            Some('a'..='z') => 0,
            Some('A'..='Z') => 1,
            Some('0'..='9') => 2,
            _ => 3,
        };
        for _ in 0..500 {
            let password = generate(options(8, [true; 4], false));
            first[class(password.expose().chars().next())] = true;
            last[class(password.expose().chars().next_back())] = true;
        }
        assert_eq!((first, last), ([true; 4], [true; 4]));
    }

    #[test]
    fn length_is_clamped() {
        for (asked, got) in [(0, 8), (7, 8), (8, 8), (64, 64), (128, 128), (255, 128)] {
            let password = generate(options(asked, [true; 4], true));
            assert_eq!(password.expose().len(), got, "{asked}");
        }
    }

    #[test]
    fn no_class_means_lowercase() {
        let password = generate(options(40, [false; 4], false));
        assert!(password.expose().chars().all(|c| c.is_ascii_lowercase()));
        assert_eq!(password.expose().len(), 40);
        for _ in 0..50 {
            let password = generate(options(128, [false; 4], true));
            assert!(!password.expose().contains('l'));
        }
    }

    #[test]
    fn avoid_ambiguous_leaves_out_lookalikes() {
        let mut seen = String::new();
        for _ in 0..200 {
            seen.push_str(generate(options(128, [true; 4], true)).expose());
        }
        assert!(!seen.contains(|c| "O0l1I|".contains(c)));
        let mut all = String::new();
        for _ in 0..200 {
            all.push_str(generate(options(128, [true; 4], false)).expose());
        }
        assert!("O0l1I|".chars().all(|c| all.contains(c)));
    }

    #[test]
    fn characters_are_uniform() {
        // 62 does not divide 256, so taking bytes modulo would show up here.
        let alphabet: Vec<char> = [LOWERCASE, UPPERCASE, DIGITS].concat().chars().collect();
        // Long enough that no candidate is ever thrown away for a missing class.
        let options = options(128, [true, true, true, false], false);
        let mut out = String::new();
        for _ in 0..5000 {
            out.push_str(generate(options).expose());
        }
        let samples = out.len();
        let expected = samples as f64 / alphabet.len() as f64;
        let chi_square: f64 = alphabet
            .iter()
            .map(|&c| (out.matches(c).count() as f64 - expected).powi(2) / expected)
            .sum();
        // 61 degrees of freedom: 130 is far beyond p = 1e-6. Modulo bias gives
        // several thousand.
        assert!(chi_square < 130.0, "chi-square {chi_square}");
    }

    #[test]
    fn strength_scores_from_trivial_to_strong() {
        assert_eq!(strength("", &[]).score, 0);
        assert_eq!(strength("password", &[]).score, 0);
        assert_eq!(
            strength(generate(Options::default()).expose(), &[]).score,
            4
        );
    }

    #[test]
    fn strength_penalises_context_words() {
        let word = "Zorbuplex-Quandary";
        assert!(strength(word, &[word]).score < strength(word, &[]).score);
    }

    #[test]
    fn strength_looks_at_the_first_100_characters_only() {
        // A strong tail after 100 weak characters must not count.
        let long = format!("{}{}", "a".repeat(100), "q7#Vp!zR2m@Lx9$Kd4^Wn8&");
        assert_eq!(strength(&long, &[]), strength(&"a".repeat(100), &[]));
        // Multi-byte characters are cut on a boundary, inside zxcvbn.
        strength(&"é".repeat(500), &[]);
    }
}
