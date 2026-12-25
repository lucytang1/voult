//! Every block of memory is zeroed before it is freed. Secrets pass through
//! buffers this crate cannot reach (the JSON parser's scratch space and its
//! buffering of tagged enums, vectors that grew), so wiping single values is
//! not enough.

use std::alloc::{GlobalAlloc, Layout, System};
use std::mem::MaybeUninit;

use zeroize::Zeroize;

pub struct Wiping<A = System>(pub A);

// SAFETY: every call is passed to the inner allocator unchanged, and a block is
// only written to while it is still the caller's to free. The default `realloc`
// goes through `alloc` and `dealloc`, so a block that is outgrown is zeroed too.
unsafe impl<A: GlobalAlloc> GlobalAlloc for Wiping<A> {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller's own promise about `layout`.
        unsafe { self.0.alloc(layout) }
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        // SAFETY: the block holds `layout.size()` bytes and came from `self.0`;
        // as `MaybeUninit` they may be borrowed whether written or not.
        // `zeroize` writes are never removed as dead stores.
        unsafe {
            std::slice::from_raw_parts_mut(block.cast::<MaybeUninit<u8>>(), layout.size())
                .zeroize();
            self.0.dealloc(block, layout);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

    /// Looks at each block as it is handed back.
    #[derive(Default)]
    struct Look {
        freed: AtomicUsize,
        dirty: AtomicUsize,
    }

    // SAFETY: passes everything to `System`.
    unsafe impl GlobalAlloc for &Look {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            // SAFETY: as the caller promised.
            unsafe { System.alloc(layout) }
        }

        unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
            // SAFETY: not freed yet, and the test wrote every byte.
            let bytes = unsafe { std::slice::from_raw_parts(block, layout.size()) };
            self.dirty
                .fetch_add(bytes.iter().filter(|&&b| b != 0).count(), Relaxed);
            self.freed.fetch_add(1, Relaxed);
            // SAFETY: as the caller promised.
            unsafe { System.dealloc(block, layout) }
        }
    }

    #[test]
    fn freed_and_outgrown_blocks_are_zeroed() {
        let look = Look::default();
        let wiping = Wiping(&look);
        let layout = Layout::from_size_align(64, 1).unwrap();
        // SAFETY: a block of `layout`, grown once and freed with its new size.
        unsafe {
            let block = wiping.alloc(layout);
            block.write_bytes(7, 64);
            let grown = wiping.realloc(block, layout, 4096);
            assert_eq!(*grown.add(63), 7);
            grown.write_bytes(7, 4096);
            wiping.dealloc(grown, Layout::from_size_align(4096, 1).unwrap());
        }
        assert_eq!(look.freed.load(Relaxed), 2);
        assert_eq!(look.dirty.load(Relaxed), 0);
    }
}
