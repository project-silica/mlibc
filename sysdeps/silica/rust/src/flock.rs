//! `flock`: a lock on a whole file, held by one open of it (every
//! descriptor `dup` made of that one shares it), over `silica.fs.File`'s
//! `lock`.
//!
//! The lock's life is a notification's of this program's: letting go of it
//! is destroying that, which is what the program's end does too. The
//! service that gave it can end as well, and its locks with it. Who waits
//! then asks the one started again; who held one no longer does, and is
//! told so by whatever it next does to the file (`ESTALE`) until it locks
//! or unlocks it: it does not go on writing beside another that was given
//! the lock since.

use crate::sync::Lock;
use alloc::vec::Vec;
use libc::*;
use silica_rt::ipc::{Handle, free_slot, release_slot};
use silica_rt::mem::Object;
use silica_rt::slots;
use silica_rt::sys::{self, Cap, ObjectType, Rights, Wait};

/// What a lock's notification is signalled with: the lock is this
/// program's; the service is gone.
const LOCKED: u64 = 1;
const GONE: u64 = 2;

/// The lock of one open file.
#[derive(Default)]
pub struct FileLock {
    /// Held by the thread that asks for the lock, while it waits: one at a
    /// time, so that two of one program do not wait for each other.
    asking: Lock<()>,
    held: Lock<Option<Held>>,
    ranges: Lock<Vec<RangeHeld>>,
}

struct RangeHeld {
    start: u64,
    end: u64,
    held: Held,
}

struct Held {
    shared: bool,
    /// Goes when the service that gave the lock does.
    service: Handle,
    _note: Note,
}

impl Held {
    fn kept(&self) -> bool {
        sys::inspect_slot(slots::SPACE, self.service.cap().0).is_ok_and(|s| s.is_some())
    }
}

/// A notification that is destroyed, not only let go of.
struct Note(Option<Object>);

impl Note {
    fn new() -> Result<Note, i32> {
        Object::new(ObjectType::Notification, 0).map(|o| Note(Some(o))).map_err(|_| ENOMEM)
    }

    fn cap(&self) -> Cap {
        self.0.as_ref().map_or(Cap::NONE, Object::cap)
    }
}

impl Drop for Note {
    fn drop(&mut self) {
        if let Some(object) = self.0.take() {
            // SAFETY: a notification has no memory anything refers to.
            unsafe { object.destroy() };
        }
    }
}

impl FileLock {
    /// `ESTALE` if the file was locked and is not any longer.
    pub fn kept(&self) -> Result<(), i32> {
        if self.held.lock().as_ref().is_some_and(|h| !h.kept()) {
            return Err(ESTALE);
        }
        if self.ranges.lock().iter().any(|r| !r.held.kept()) {
            return Err(ESTALE);
        }
        Ok(())
    }

    /// Do something to the file, which fails if it was locked and is not
    /// any longer, before or by the time it is done.
    pub fn during<T>(&self, f: impl FnOnce() -> Result<T, i32>) -> Result<T, i32> {
        self.kept()?;
        let r = f()?;
        self.kept().map(|()| r)
    }
}

/// The capability `make` puts in a slot of its own.
fn derived(make: impl FnOnce(Cap) -> Result<(), sys::Error>) -> Result<Handle, i32> {
    let slot = free_slot().ok_or(EMFILE)?;
    match make(Cap(slot)) {
        Ok(()) => Ok(Handle::new(Cap(slot))),
        Err(_) => {
            release_slot(slot);
            Err(ENOMEM)
        }
    }
}

pub fn flock(fd: i32, operation: i32) -> Result<(), i32> {
    flock_inner(fd, operation, None)
}

pub fn flock_timed(fd: i32, operation: i32, timeout_ns: u64) -> Result<(), i32> {
    flock_inner(fd, operation, Some(timeout_ns))
}

fn lock_error(e: silica_idl_rt::CallError<silica_protocols::fs::file::Error>) -> i32 {
    match e {
        silica_idl_rt::CallError::Error(silica_protocols::fs::file::Error::ReadOnly) => EACCES,
        other => crate::fs::file_error(other),
    }
}

fn flock_inner(fd: i32, operation: i32, timeout_ns: Option<u64>) -> Result<(), i32> {
    let file = crate::fs::get(fd)?;
    let lock = match &*file.lock() {
        crate::fs::Obj::File { lock, .. } => lock.clone(),
        _ => return Err(ENOTSUP),
    };
    let wait = operation & LOCK_NB == 0;
    let shared = match operation & !LOCK_NB {
        LOCK_SH => true,
        LOCK_EX => false,
        LOCK_UN => {
            *lock.held.lock() = None;
            return Ok(());
        }
        _ => return Err(EINVAL),
    };
    let _turn = if wait { lock.asking.lock() } else { lock.asking.try_lock().ok_or(EAGAIN)? };
    {
        let mut held = lock.held.lock();
        if held.as_ref().is_some_and(|h| h.shared == shared && h.kept()) {
            return Ok(());
        }
        // One lock is let go before the other kind is asked for: two who
        // each kept theirs would wait for each other.
        *held = None;
    }
    let deadline = timeout_ns.map(|ns| crate::threads::now().saturating_add(ns));
    loop {
        let note = Note::new()?;
        let holder = derived(|slot| sys::cap_derive(slots::SPACE, slot.0, note.cap(), Rights::WRITE, LOCKED))?;
        let answer = match &mut *file.lock() {
            crate::fs::Obj::File { f, .. } => f.lock_range(0, 0, shared, holder, wait).map_err(lock_error)?,
            _ => return Err(EBADF),
        };
        if answer.held {
            *lock.held.lock() = Some(Held { shared, service: answer.service, _note: note });
            return Ok(());
        }
        if !wait {
            return Err(EAGAIN);
        }
        let Ok(_notice) = derived(|slot| sys::cap_notice(answer.service.cap(), note.cap(), slot, GONE)) else {
            // It went before it could be watched, or there is no watching.
            let there = sys::inspect_slot(slots::SPACE, answer.service.cap().0).is_ok_and(|s| s.is_some());
            if there { return Err(ENOMEM) } else { continue };
        };
        let wait_mode = match deadline {
            Some(d) => {
                if crate::threads::now() >= d {
                    return Err(ETIMEDOUT);
                }
                Wait::Until(d.max(2))
            }
            None => Wait::Forever,
        };
        let signals = match sys::recv(note.cap(), wait_mode) {
            Ok(m) => m.signals().unwrap_or(0),
            Err(sys::Error::Timeout) => return Err(ETIMEDOUT),
            Err(_) => return Err(EIO),
        };
        if signals & GONE == 0 {
            *lock.held.lock() = Some(Held { shared, service: answer.service, _note: note });
            return Ok(());
        }
    }
}

fn resolve_range(file: &crate::fs::Fd, fl: &flock) -> Result<(u64, u64, u64), i32> {
    let base: i64 = match fl.l_whence as i32 {
        SEEK_SET => 0,
        SEEK_CUR => match &*file.lock() {
            crate::fs::Obj::File { pos, .. } => i64::try_from(*pos).map_err(|_| EOVERFLOW)?,
            _ => return Err(EBADF),
        },
        SEEK_END => match &mut *file.lock() {
            crate::fs::Obj::File { f, .. } => {
                let st = f.stat().map_err(crate::fs::file_error)?.stat;
                i64::try_from(st.size).map_err(|_| EOVERFLOW)?
            }
            _ => return Err(EBADF),
        },
        _ => return Err(EINVAL),
    };
    let origin = base.checked_add(fl.l_start).ok_or(EOVERFLOW)?;
    let (start_i, len_u) = if fl.l_len < 0 {
        let s = origin.checked_add(fl.l_len).ok_or(EOVERFLOW)?;
        (s, fl.l_len.unsigned_abs())
    } else {
        (origin, fl.l_len as u64)
    };
    if start_i < 0 {
        return Err(EINVAL);
    }
    let start = start_i as u64;
    let end = if len_u == 0 { u64::MAX } else { start.saturating_add(len_u) };
    Ok((start, len_u, end))
}

pub fn fcntl_lock(fd: i32, cmd: i32, fl_ptr: *mut flock) -> Result<i32, i32> {
    if fl_ptr.is_null() {
        return Err(EFAULT);
    }
    // SAFETY: caller provided a valid `struct flock *` pointer per POSIX fcntl.
    let fl = unsafe { &mut *fl_ptr };
    let file = crate::fs::get(fd)?;
    let lock = match &*file.lock() {
        crate::fs::Obj::File { lock, .. } => lock.clone(),
        _ => return Err(EBADF),
    };
    let (start, len, end) = resolve_range(&file, fl)?;
    if fl.l_type == F_UNLCK {
        if cmd == F_GETLK {
            return Err(EINVAL);
        }
        let mut ranges = lock.ranges.lock();
        ranges.retain(|r| !(r.start < end && start < r.end));
        return Ok(0);
    }
    let shared = match fl.l_type {
        F_RDLCK => true,
        F_WRLCK => false,
        _ => return Err(EINVAL),
    };
    if cmd == F_GETLK {
        let note = Note::new()?;
        let holder = derived(|slot| sys::cap_derive(slots::SPACE, slot.0, note.cap(), Rights::WRITE, LOCKED))?;
        let answer = match &mut *file.lock() {
            crate::fs::Obj::File { f, .. } => f.lock_range(start, len, shared, holder, false).map_err(lock_error)?,
            _ => return Err(EBADF),
        };
        drop(note);
        if answer.held {
            fl.l_type = F_UNLCK;
        } else {
            fl.l_type = if shared { F_WRLCK } else { F_RDLCK };
            fl.l_whence = SEEK_SET as c_short;
            fl.l_start = start as off_t;
            fl.l_len = len as off_t;
            fl.l_pid = 0;
        }
        return Ok(0);
    }
    let wait = cmd == F_SETLKW;
    let _turn = if wait { lock.asking.lock() } else { lock.asking.try_lock().ok_or(EAGAIN)? };
    {
        let mut ranges = lock.ranges.lock();
        ranges.retain(|r| !(r.start < end && start < r.end));
    }
    loop {
        let note = Note::new()?;
        let holder = derived(|slot| sys::cap_derive(slots::SPACE, slot.0, note.cap(), Rights::WRITE, LOCKED))?;
        let answer = match &mut *file.lock() {
            crate::fs::Obj::File { f, .. } => f.lock_range(start, len, shared, holder, wait).map_err(lock_error)?,
            _ => return Err(EBADF),
        };
        if answer.held {
            lock.ranges.lock().push(RangeHeld { start, end, held: Held { shared, service: answer.service, _note: note } });
            return Ok(0);
        }
        if !wait {
            return Err(EAGAIN);
        }
        let Ok(_notice) = derived(|slot| sys::cap_notice(answer.service.cap(), note.cap(), slot, GONE)) else {
            let there = sys::inspect_slot(slots::SPACE, answer.service.cap().0).is_ok_and(|s| s.is_some());
            if there { return Err(ENOMEM) } else { continue };
        };
        let signals = match sys::recv(note.cap(), Wait::Forever) {
            Ok(m) => m.signals().unwrap_or(0),
            Err(_) => return Err(EIO),
        };
        if signals & GONE == 0 {
            lock.ranges.lock().push(RangeHeld { start, end, held: Held { shared, service: answer.service, _note: note } });
            return Ok(0);
        }
    }
}
