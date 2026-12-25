use core::cell::UnsafeCell;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

pub struct SpinLock<T> {
    busy: AtomicBool,
    val: UnsafeCell<T>,
}

unsafe impl<T: Send> Sync for SpinLock<T> {}
unsafe impl<T: Send> Send for SpinLock<T> {}

impl<T> SpinLock<T> {
    pub const fn new(val: T) -> Self {
        Self {
            busy: AtomicBool::new(false),
            val: UnsafeCell::new(val),
        }
    }

    pub fn lock(&self) -> SpinGuard<'_, T> {
        let mut spins = 0u32;
        while self
            .busy
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            spins = spins.wrapping_add(1);
            if spins < 8 {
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
        unsafe { &*self.0.val.get() }
    }
}

impl<T> DerefMut for SpinGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        unsafe { &mut *self.0.val.get() }
    }
}

impl<T> Drop for SpinGuard<'_, T> {
    fn drop(&mut self) {
        self.0.busy.store(false, Ordering::Release);
    }
}

const UNLOCKED: u32 = 0;
const CONTENDED_BIT: u32 = 0x8000_0000;
const OWNER_MASK: u32 = !CONTENDED_BIT;

#[inline]
fn my_owner_tag() -> u32 {
    let tid = (crate::threads::gettid() as u32) & OWNER_MASK;
    if tid == 0 { 1 } else { tid }
}

pub struct Lock<T> {
    state: AtomicU32,
    val: UnsafeCell<T>,
}

unsafe impl<T: Send> Sync for Lock<T> {}
unsafe impl<T: Send> Send for Lock<T> {}

impl<T> Lock<T> {
    pub const fn new(val: T) -> Self {
        Self {
            state: AtomicU32::new(UNLOCKED),
            val: UnsafeCell::new(val),
        }
    }

    pub fn lock(&self) -> Guard<'_, T> {
        let me = my_owner_tag();
        if self
            .state
            .compare_exchange(UNLOCKED, me, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            self.lock_contended(me);
        }
        Guard(self)
    }

    pub fn try_lock(&self) -> Option<Guard<'_, T>> {
        let me = my_owner_tag();
        self.state
            .compare_exchange(UNLOCKED, me, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
            .then(|| Guard(self))
    }

    #[cold]
    fn lock_contended(&self, me: u32) {
        let mut spins = 0u32;
        loop {
            let s = self.state.load(Ordering::Relaxed);
            if s == UNLOCKED {
                if self
                    .state
                    .compare_exchange_weak(
                        UNLOCKED,
                        me | CONTENDED_BIT,
                        Ordering::Acquire,
                        Ordering::Relaxed,
                    )
                    .is_ok()
                {
                    return;
                }
                continue;
            }
            if spins < 8 {
                spins += 1;
                core::hint::spin_loop();
                continue;
            }
            let contended = s | CONTENDED_BIT;
            if s & CONTENDED_BIT == 0 {
                if self
                    .state
                    .compare_exchange(s, contended, Ordering::Relaxed, Ordering::Relaxed)
                    .is_err()
                {
                    continue;
                }
            }
            if crate::threads::is_ready() {
                let owner_tid = (contended & OWNER_MASK) as i32;
                crate::threads::donate_to_tid(owner_tid);
                let _ = crate::threads::futex_wait(self.state.as_ptr() as usize, contended, None);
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
        unsafe { &*self.0.val.get() }
    }
}

impl<T> DerefMut for Guard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        unsafe { &mut *self.0.val.get() }
    }
}

impl<T> Drop for Guard<'_, T> {
    fn drop(&mut self) {
        let prev = self.0.state.swap(UNLOCKED, Ordering::Release);
        if prev & CONTENDED_BIT != 0 && crate::threads::is_ready() {
            crate::threads::clear_my_boost();
            let _ = crate::threads::futex_wake(self.0.state.as_ptr() as usize, false);
        }
    }
}
