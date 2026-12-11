//! Lightweight spin-yield lock for `silica-sysdeps`.

use core::cell::UnsafeCell;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, Ordering};

pub struct Lock<T> {
    busy: AtomicBool,
    val: UnsafeCell<T>,
}

// SAFETY: `val` is only accessed while `busy` is held exclusively.
unsafe impl<T: Send> Sync for Lock<T> {}
// SAFETY: `Lock<T>` transfers ownership of `T`.
unsafe impl<T: Send> Send for Lock<T> {}

impl<T> Lock<T> {
    pub const fn new(val: T) -> Self {
        Self { busy: AtomicBool::new(false), val: UnsafeCell::new(val) }
    }

    pub fn lock(&self) -> Guard<'_, T> {
        let mut spins = 0u32;
        while self.busy.compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
            spins = spins.wrapping_add(1);
            if spins < 32 {
                core::hint::spin_loop();
            } else {
                silica_rt::sys::yield_now();
            }
        }
        Guard(self)
    }
}

pub struct Guard<'a, T>(&'a Lock<T>);

impl<T> Deref for Guard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        // SAFETY: `busy` is held by this guard.
        unsafe { &*self.0.val.get() }
    }
}

impl<T> DerefMut for Guard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: `busy` is held exclusively by this guard.
        unsafe { &mut *self.0.val.get() }
    }
}

impl<T> Drop for Guard<'_, T> {
    fn drop(&mut self) {
        self.0.busy.store(false, Ordering::Release);
    }
}
