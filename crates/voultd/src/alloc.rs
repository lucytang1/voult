//! A global allocator that wipes memory before handing it back (DESIGN
//! section 4). It covers Rust allocations only, not C libraries' own `malloc`.

use std::alloc::{GlobalAlloc, Layout};

pub struct Wiping<A: GlobalAlloc>(pub A);

// SAFETY: every block comes from and returns to the inner allocator with its own
// layout; this only writes zeros to a block that is about to be freed.
unsafe impl<A: GlobalAlloc> GlobalAlloc for Wiping<A> {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller's contract is passed on unchanged.
        unsafe { self.0.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: as above.
        unsafe { self.0.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: `ptr` is a live block of `layout.size()` bytes. `explicit_bzero`
        // is not removed by the optimiser although the block is freed next.
        unsafe {
            libc::explicit_bzero(ptr.cast(), layout.size());
            self.0.dealloc(ptr, layout);
        }
    }

    /// Always moves. The inner `realloc` could move or shrink a block and leave
    /// the old bytes behind without telling us.
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: the caller guarantees `new_size` is valid for this alignment.
        // The copy stays inside both blocks, which are distinct. On failure the
        // old block is left as it was, as `realloc` requires.
        unsafe {
            let new = self
                .0
                .alloc(Layout::from_size_align_unchecked(new_size, layout.align()));
            if !new.is_null() {
                std::ptr::copy_nonoverlapping(ptr, new, layout.size().min(new_size));
                self.dealloc(ptr, layout);
            }
            new
        }
    }
}

#[cfg(test)]
mod tests {
    use std::alloc::System;
    use std::cell::Cell;

    use super::*;

    /// Checks that every freed block is all zeros.
    #[derive(Default)]
    struct Checking {
        freed: Cell<usize>,
        dirty: Cell<usize>,
    }

    // SAFETY: forwards to `System`.
    unsafe impl GlobalAlloc for Checking {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            // SAFETY: passed through.
            unsafe { System.alloc(layout) }
        }
        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            // SAFETY: the block is still live here.
            unsafe {
                let dirty = std::slice::from_raw_parts(ptr, layout.size())
                    .iter()
                    .any(|&b| b != 0);
                self.freed.set(self.freed.get() + 1);
                self.dirty.set(self.dirty.get() + usize::from(dirty));
                System.dealloc(ptr, layout);
            }
        }
    }

    #[test]
    fn frees_and_moves_leave_zeros() {
        let allocator = Wiping(Checking::default());
        let layout = Layout::from_size_align(64, 8).unwrap();
        // SAFETY: sizes and layouts match each step.
        unsafe {
            let p = allocator.alloc(layout);
            p.write_bytes(0xAB, 64);
            let p = allocator.realloc(p, layout, 4096);
            assert!(std::slice::from_raw_parts(p, 64).iter().all(|&b| b == 0xAB));
            let grown = Layout::from_size_align(4096, 8).unwrap();
            p.write_bytes(0xCD, 4096);
            let p = allocator.realloc(p, grown, 16);
            assert!(std::slice::from_raw_parts(p, 16).iter().all(|&b| b == 0xCD));
            allocator.dealloc(p, Layout::from_size_align(16, 8).unwrap());
        }
        assert_eq!((allocator.0.freed.get(), allocator.0.dirty.get()), (3, 0));
    }
}
