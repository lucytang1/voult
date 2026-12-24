//! Password generator and strength estimate.

use serde::{Deserialize, Serialize};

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
        Self { length: 20, lowercase: true, uppercase: true, digits: true, symbols: true, avoid_ambiguous: true }
    }
}

/// Uniform and unbiased (rejection sampling). Contains at least one character of
/// each chosen class. Out-of-range options are clamped; no class means lowercase.
pub fn generate(options: Options) -> Secret {
    let _ = options;
    todo!()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Strength {
    /// 0 (trivial) to 4 (strong), from zxcvbn.
    pub score: u8,
}

/// Only the first 100 characters are examined, to bound the time taken.
pub fn strength(password: &str, context: &[&str]) -> Strength {
    let _ = (password, context);
    todo!()
}
