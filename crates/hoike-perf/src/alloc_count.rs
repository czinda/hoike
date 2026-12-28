//! The system allocator with a per-thread count, for `request-path`.
//!
//! Counting is off until [`enable`] is called, so the other subcommands pay
//! one predictable branch per allocation and nothing else. The counters are
//! per thread: a benchmark thread reads its own and is not slowed by the
//! others writing to a shared one.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::atomic::{AtomicBool, Ordering};

pub struct Counting;

static ENABLED: AtomicBool = AtomicBool::new(false);

thread_local! {
    // `const` and without a destructor: reading them allocates nothing, which
    // an allocator must not do.
    static ALLOCATIONS: Cell<u64> = const { Cell::new(0) };
    static OCTETS: Cell<u64> = const { Cell::new(0) };
}

#[inline]
fn note(size: usize) {
    if ENABLED.load(Ordering::Relaxed) {
        // `try_with`: a thread being torn down has no counters left.
        let _ = ALLOCATIONS.try_with(|c| c.set(c.get() + 1));
        let _ = OCTETS.try_with(|c| c.set(c.get() + size as u64));
    }
}

// SAFETY: every method forwards to `System` with the arguments it was given;
// the counting touches only this thread's own cells.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        note(layout.size());
        // SAFETY: the caller's contract is `System::alloc`'s.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        note(layout.size());
        // SAFETY: as for `alloc`.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: `ptr` came from this allocator, which is `System`.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        note(new_size);
        // SAFETY: as for `dealloc`; the size contract is the caller's.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

/// Start counting, on every thread.
pub fn enable() {
    ENABLED.store(true, Ordering::Relaxed);
}

/// Allocations and octets requested by the calling thread since [`enable`].
/// A reallocation counts as one allocation of its new size.
pub fn thread_totals() -> (u64, u64) {
    (ALLOCATIONS.with(Cell::get), OCTETS.with(Cell::get))
}
