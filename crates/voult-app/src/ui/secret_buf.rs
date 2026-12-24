//! The text of a secret field: one fixed heap buffer that never reallocates and
//! is wiped wherever text leaves it, plus a caret and a selection.

use std::ops::Range;
use std::sync::atomic::{Ordering, compiler_fence};

pub const CAPACITY: usize = 1024;

/// Volatile writes, so the compiler cannot drop the wipe of memory never read again.
pub fn wipe(bytes: &mut [u8]) {
    for byte in bytes {
        // SAFETY: `byte` is a valid, exclusive reference.
        unsafe { std::ptr::write_volatile(byte, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

#[derive(Clone, Copy)]
pub enum Move {
    Left,
    Right,
    WordLeft,
    WordRight,
    Home,
    End,
}

pub struct SecretBuf {
    bytes: Box<[u8; CAPACITY]>,
    len: usize,
    /// Byte offsets on character boundaries. Equal when nothing is selected.
    caret: usize,
    anchor: usize,
}

impl Default for SecretBuf {
    fn default() -> Self {
        Self {
            bytes: Box::new([0; CAPACITY]),
            len: 0,
            caret: 0,
            anchor: 0,
        }
    }
}

impl SecretBuf {
    pub fn as_str(&self) -> &str {
        // Only whole `&str`s are inserted and whole characters removed.
        std::str::from_utf8(&self.bytes[..self.len]).unwrap_or_default()
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn selection(&self) -> Range<usize> {
        self.caret.min(self.anchor)..self.caret.max(self.anchor)
    }

    pub fn caret(&self) -> usize {
        self.caret
    }

    /// Replaces the selection. Line breaks and other controls are dropped.
    /// Refuses the lot when it does not fit: a truncated password is worse.
    pub fn insert(&mut self, text: &str) -> bool {
        let parts = || text.split(char::is_control);
        let more: usize = parts().map(str::len).sum();
        if more > CAPACITY - (self.len - self.selection().len()) {
            return false;
        }
        self.remove(self.selection());
        let at = self.caret;
        self.bytes.copy_within(at..self.len, at + more);
        let mut end = at;
        for part in parts() {
            self.bytes[end..end + part.len()].copy_from_slice(part.as_bytes());
            end += part.len();
        }
        self.len += more;
        self.set_caret(end);
        true
    }

    fn remove(&mut self, range: Range<usize>) {
        if range.is_empty() {
            return;
        }
        self.bytes.copy_within(range.end..self.len, range.start);
        let len = self.len - range.len();
        wipe(&mut self.bytes[len..self.len]);
        self.len = len;
        self.set_caret(range.start);
    }

    fn set_caret(&mut self, at: usize) {
        self.caret = at;
        self.anchor = at;
    }

    /// Where `to` leads from the caret. With `words` off (a masked field) a word
    /// is the whole text, so nothing about its shape shows.
    fn target(&self, to: Move, words: bool) -> usize {
        let (text, at) = (self.as_str(), self.caret);
        let before = || text[..at].char_indices().rev();
        let after = || text[at..].char_indices();
        match to {
            Move::Left => before().next().map_or(0, |(i, _)| i),
            Move::Right => after().nth(1).map_or(self.len, |(i, _)| at + i),
            Move::WordLeft if words => before()
                .skip_while(|(_, c)| !c.is_alphanumeric())
                .find(|(_, c)| !c.is_alphanumeric())
                .map_or(0, |(i, c)| i + c.len_utf8()),
            Move::WordRight if words => after()
                .skip_while(|(_, c)| !c.is_alphanumeric())
                .find(|(_, c)| !c.is_alphanumeric())
                .map_or(self.len, |(i, _)| at + i),
            Move::WordLeft | Move::Home => 0,
            Move::WordRight | Move::End => self.len,
        }
    }

    pub fn go(&mut self, to: Move, extend: bool, words: bool) {
        let selection = self.selection();
        // A plain arrow with a selection goes to that end of it.
        let at = match to {
            Move::Left if !extend && !selection.is_empty() => selection.start,
            Move::Right if !extend && !selection.is_empty() => selection.end,
            _ => self.target(to, words),
        };
        self.caret = at;
        if !extend {
            self.anchor = at;
        }
    }

    /// Deletes the selection, or from the caret to where `to` leads.
    pub fn delete(&mut self, to: Move, words: bool) {
        if self.selection().is_empty() {
            self.caret = self.target(to, words);
        }
        self.remove(self.selection());
    }

    pub fn select_all(&mut self) {
        self.anchor = 0;
        self.caret = self.len;
    }

    pub fn clear(&mut self) {
        wipe(&mut self.bytes[..]);
        self.len = 0;
        self.set_caret(0);
    }
}

impl Drop for SecretBuf {
    fn drop(&mut self) {
        self.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn typed(text: &str) -> SecretBuf {
        let mut buf = SecretBuf::default();
        assert!(buf.insert(text));
        buf
    }

    fn rest_is_zero(buf: &SecretBuf) -> bool {
        buf.bytes[buf.len..].iter().all(|b| *b == 0)
    }

    #[test]
    fn edits_in_the_middle_and_wipes_what_leaves() {
        let mut buf = typed("pa\u{e9}w");
        buf.go(Move::Left, false, false);
        buf.delete(Move::Left, false);
        assert_eq!(buf.as_str(), "paw");
        assert!(rest_is_zero(&buf));
        buf.insert("ss\r\n");
        assert_eq!(buf.as_str(), "passw");
        buf.go(Move::Home, false, false);
        buf.delete(Move::Right, false);
        assert_eq!(buf.as_str(), "assw");
        assert!(rest_is_zero(&buf));
    }

    #[test]
    fn selection_is_replaced_by_typing() {
        let mut buf = typed("correct horse");
        buf.select_all();
        buf.insert("x");
        assert_eq!((buf.as_str(), buf.caret()), ("x", 1));
        buf.insert("yz");
        buf.go(Move::Left, true, false);
        buf.go(Move::Left, true, false);
        assert_eq!(buf.selection(), 1..3);
        buf.go(Move::Left, false, false);
        assert_eq!(buf.caret(), 1);
        assert!(rest_is_zero(&buf));
    }

    #[test]
    fn words_exist_only_when_revealed() {
        let mut buf = typed("one two-three");
        buf.delete(Move::WordLeft, true);
        assert_eq!(buf.as_str(), "one two-");
        buf.delete(Move::WordLeft, true);
        assert_eq!(buf.as_str(), "one ");
        buf.insert("two");
        buf.delete(Move::WordLeft, false);
        assert_eq!(buf.as_str(), "");
        assert!(rest_is_zero(&buf));
    }

    #[test]
    fn refuses_what_does_not_fit() {
        let mut buf = typed("pa");
        assert!(!buf.insert(&"x".repeat(CAPACITY - 1)));
        assert_eq!(buf.as_str(), "pa");
        assert!(buf.insert(&"x".repeat(CAPACITY - 2)));
        buf.clear();
        assert!(buf.bytes.iter().all(|b| *b == 0));
    }
}
