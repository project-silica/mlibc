//! Synchronization primitives for `silica-sysdeps`:
//! - [`SpinLock`]: minimal low-level spinlock used strictly by `threads.rs`
//!   futex wait-queue buckets (cannot sleep on futex without recursion).
//! - [`Lock`]: 3-state futex-backed mutex (0 = unlocked, 1 = locked uncontended,
//!   2 = locked with waiters) used everywhere else so contended threads park
//!   with 0% CPU burn.

use core::cell::UnsafeCell;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

/// Low-level non-sleeping spinlock for futex wait-queue buckets only.
pub struct SpinLock<T> {
    busy: AtomicBool,
    val: UnsafeCell<T>,
}

// SAFETY: `val` is only accessed while `busy` is held exclusively.
unsafe impl<T: Send> Sync for SpinLock<T> {}
// SAFETY: `SpinLock<T>` transfers ownership of `T`.
unsafe impl<T: Send> Send for SpinLock<T> {}

impl<T> SpinLock<T> {
    pub const fn new(val: T) -> Self {
        Self { busy: AtomicBool::new(false), val: UnsafeCell::new(val) }
    }

    pub fn lock(&self) -> SpinGuard<'_, T> {
        let mut spins = 0u32;
        while self.busy.compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
            spins = spins.wrapping_add(1);
            if spins < 32 {
                core::hint::spin_loop();
            } else {
                silica_rt::sys::yield_now();
            }
        }
        SpinGuard(self)
    }
}

pub struct SpinGuard<'a, T>(&'a SpinLock<T>);

impl<T> Deref for SpinGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        // SAFETY: `busy` is held exclusively by this guard.
        unsafe { &*self.0.val.get() }
    }
}

impl<T> DerefMut for SpinGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: `busy` is held exclusively by this guard.
        unsafe { &mut *self.0.val.get() }
    }
}

impl<T> Drop for SpinGuard<'_, T> {
    fn drop(&mut self) {
        self.0.busy.store(false, Ordering::Release);
    }
}

const UNLOCKED: u32 = 0;
const LOCKED_UNCONTENDED: u32 = 1;
const LOCKED_CONTENDED: u32 = 2;

/// Futex-backed mutual exclusion lock.
pub struct Lock<T> {
    state: AtomicU32,
    val: UnsafeCell<T>,
}

// SAFETY: `val` is only accessed while `state` is held exclusively.
unsafe impl<T: Send> Sync for Lock<T> {}
// SAFETY: `Lock<T>` transfers ownership of `T`.
unsafe impl<T: Send> Send for Lock<T> {}

impl<T> Lock<T> {
    pub const fn new(val: T) -> Self {
        Self { state: AtomicU32::new(UNLOCKED), val: UnsafeCell::new(val) }
    }

    pub fn lock(&self) -> Guard<'_, T> {
        if self
            .state
            .compare_exchange(UNLOCKED, LOCKED_UNCONTENDED, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            self.lock_contended();
        }
        Guard(self)
    }

    /// The lock if nobody has it.
    pub fn try_lock(&self) -> Option<Guard<'_, T>> {
        self.state
            .compare_exchange(UNLOCKED, LOCKED_UNCONTENDED, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
            .then(|| Guard(self))
    }

    #[cold]
    fn lock_contended(&self) {
        let mut spins = 0u32;
        loop {
            let s = self.state.load(Ordering::Relaxed);
            if s == UNLOCKED {
                if self
                    .state
                    .compare_exchange_weak(UNLOCKED, LOCKED_CONTENDED, Ordering::Acquire, Ordering::Relaxed)
                    .is_ok()
                {
                    return;
                }
                continue;
            }
            if spins < 16 {
                spins += 1;
                core::hint::spin_loop();
                continue;
            }
            if s == LOCKED_UNCONTENDED {
                let _ = self.state.compare_exchange(
                    LOCKED_UNCONTENDED,
                    LOCKED_CONTENDED,
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                );
            }
            if crate::threads::is_ready() {
                let _ = crate::threads::futex_wait(self.state.as_ptr() as usize, LOCKED_CONTENDED, None);
            } else {
                silica_rt::sys::yield_now();
            }
        }
    }
}

impl<T: Default> Default for Lock<T> {
    fn default() -> Self {
        Self::new(T::default())
    }
}

pub struct Guard<'a, T>(&'a Lock<T>);

impl<T> Deref for Guard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        // SAFETY: `state` is held exclusively by this guard.
        unsafe { &*self.0.val.get() }
    }
}

impl<T> DerefMut for Guard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: `state` is held exclusively by this guard.
        unsafe { &mut *self.0.val.get() }
    }
}

impl<T> Drop for Guard<'_, T> {
    fn drop(&mut self) {
        if self.0.state.swap(UNLOCKED, Ordering::Release) == LOCKED_CONTENDED && crate::threads::is_ready() {
            let _ = crate::threads::futex_wake(self.0.state.as_ptr() as usize, false);
        }
    }
}
