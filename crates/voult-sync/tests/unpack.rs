//! What a hostile pack costs in memory, and random ones.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

use voult_core::pack::{self, MAX_PACK};
use voult_core::testkit::Rng;
use voult_sync::unpack;

/// Counts the bytes live, and their highest point.
struct Counting;

static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

// SAFETY: passes every call on to the system allocator unchanged.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let live = LIVE.fetch_add(layout.size(), Relaxed) + layout.size();
        PEAK.fetch_max(live, Relaxed);
        // SAFETY: the caller's contract is that of `System`.
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, at: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size(), Relaxed);
        // SAFETY: `at` came from `alloc` with this layout.
        unsafe { System.dealloc(at, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// Most bytes `work` had live on top of what there was.
fn peak<T>(work: impl FnOnce() -> T) -> usize {
    let before = LIVE.load(Relaxed);
    PEAK.store(before, Relaxed);
    drop(work());
    PEAK.load(Relaxed) - before
}

/// A pack of as many pieces of `len` bytes as fit.
fn full(len: usize) -> Vec<u8> {
    let mut bytes = b"VLTP\x01".to_vec();
    while bytes.len() + 4 + len <= MAX_PACK {
        bytes.extend((len as u32).to_le_bytes());
        bytes.resize(bytes.len() + len, 7);
    }
    bytes
}

// One test, so that nothing else allocates while it measures.
#[test]
fn a_hostile_pack_is_refused_before_it_costs_memory_and_random_ones_do_no_harm() {
    let tiny = full(1);
    let unbounded = peak(|| pack::decode(&tiny));
    let bounded = peak(|| assert!(unpack(&tiny).is_err()));
    // The worst that is still accepted: the smallest pieces allowed.
    let honest = full(128);
    let accepted = peak(|| assert!(unpack(&honest).is_ok()));
    println!(
        "one-byte pieces: {unbounded} without the bound, {bounded} with; worst accepted {accepted}"
    );
    assert!(bounded < 1024, "{bounded}");
    assert!(accepted < 2 * MAX_PACK, "{accepted}");

    // Where it accepts, it answers as `decode` does.
    let mut rng = Rng::new(1);
    for _ in 0..20_000 {
        let mut bytes = b"VLTP\x01".to_vec();
        for _ in 0..rng.below(6) {
            let len = rng.below(8);
            let said = match rng.below(10) {
                0 => rng.next_u64() as u32,
                _ => len as u32,
            };
            bytes.extend(said.to_le_bytes());
            bytes.extend((0..len).map(|_| rng.next_u64() as u8));
        }
        bytes.truncate(rng.below(bytes.len() + 1));
        if rng.chance(5) && !bytes.is_empty() {
            let at = rng.below(bytes.len());
            bytes[at] ^= 1 << rng.below(8);
        }
        assert_eq!(unpack(&bytes), pack::decode(&bytes), "{bytes:?}");
    }
}
