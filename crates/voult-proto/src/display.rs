//! How text from elsewhere (a vault, a file name, another computer) is shown.

use std::borrow::Cow;

/// The characters that change the direction of what follows them: with one in a
/// name, `...\u{202E}gpj.exe` reads as `...exe.jpg`.
fn reorders(c: char) -> bool {
    matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{200E}' | '\u{200F}' | '\u{61C}')
}

/// `text` without them, for the eye and screen readers only: what is stored,
/// copied or filled stays as it is. Right-to-left letters carry their own
/// direction and read as before.
pub fn shown(text: &str) -> Cow<'_, str> {
    match text.contains(reorders) {
        true => text
            .chars()
            .filter(|c| !reorders(*c))
            .collect::<String>()
            .into(),
        false => text.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::shown;

    #[test]
    fn controls_that_reorder_are_dropped_and_scripts_are_not() {
        assert_eq!(shown("a\u{202E}gpj.exe"), "agpj.exe");
        let all = "\u{202A}\u{202B}\u{202C}\u{202D}\u{202E}\u{2066}\u{2067}\u{2068}\u{2069}\u{200E}\u{200F}\u{61C}";
        assert_eq!(shown(all), "");
        // Hebrew, Arabic with a zero-width non-joiner, an emoji joined by ZWJ.
        for kept in [
            "\u{5E9}\u{5DC}\u{5D5}\u{5DD} 1",
            "\u{645}\u{6CC}\u{200C}\u{62E}",
            "\u{1F468}\u{200D}\u{1F469}",
        ] {
            assert_eq!(shown(kept), kept);
        }
    }
}
