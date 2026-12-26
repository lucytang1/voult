//! What a handler leaves on the stack after it returns: hash and cipher states,
//! argument spills, copies the compiler made. None of it is wiped by a `Drop`,
//! so the engine loop wipes the stack below itself after everything it runs.

use std::mem::MaybeUninit;

/// Deeper than any handler goes; the engine thread's stack is far larger.
const DEPTH: usize = 512 * 1024;

/// Zeroes the `DEPTH` bytes of stack under the caller's frame.
#[inline(never)]
pub(super) fn wipe_below() {
    let mut area = MaybeUninit::<[u8; DEPTH]>::uninit();
    // SAFETY: writes `DEPTH` bytes into a local of that size. `explicit_bzero`
    // is not removed by the optimiser although nothing reads them.
    unsafe { libc::explicit_bzero(area.as_mut_ptr().cast(), DEPTH) }
}
