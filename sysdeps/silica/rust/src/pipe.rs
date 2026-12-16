//! In-process capability-scoped byte pipe with heap ring buffer, atomic PIPE_BUF, and futex/poll wakeups.

use crate::errno::*;
use crate::sync::Lock;
use crate::threads;
use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec;
use core::sync::atomic::{AtomicU32, Ordering};

const CAP: usize = 16 * 1024;
const PIPE_BUF: usize = 4096;

struct Ring {
    buf: Box<[u8]>,
    head: usize,
    len: usize,
    readers: usize,
    writers: usize,
}

pub struct Pipe {
    inner: Lock<Ring>,
    epoch: AtomicU32,
}

pub struct ReadEnd(Arc<Pipe>);
pub struct WriteEnd(Arc<Pipe>);

impl ReadEnd {
    pub fn pipe(&self) -> Arc<Pipe> {
        Arc::clone(&self.0)
    }
}

impl WriteEnd {
    pub fn pipe(&self) -> Arc<Pipe> {
        Arc::clone(&self.0)
    }
}

impl Drop for ReadEnd {
    fn drop(&mut self) {
        self.0.inner.lock().readers -= 1;
        self.0.wake();
    }
}

impl Drop for WriteEnd {
    fn drop(&mut self) {
        self.0.inner.lock().writers -= 1;
        self.0.wake();
    }
}

pub fn pair() -> (ReadEnd, WriteEnd) {
    let p = Arc::new(Pipe {
        inner: Lock::new(Ring {
            buf: vec![0u8; CAP].into_boxed_slice(),
            head: 0,
            len: 0,
            readers: 1,
            writers: 1,
        }),
        epoch: AtomicU32::new(0),
    });
    (ReadEnd(Arc::clone(&p)), WriteEnd(p))
}

impl Pipe {
    fn wake(&self) {
        self.epoch.fetch_add(1, Ordering::AcqRel);
        threads::futex_wake(self.epoch.as_ptr() as usize, true);
        if crate::net::has_pollers() {
            crate::net::wake_pollers();
        }
    }

    pub fn poll_read(&self) -> (bool, bool) {
        let r = self.inner.lock();
        (r.len > 0 || r.writers == 0, r.writers == 0 && r.len == 0)
    }

    pub fn poll_write(&self) -> (bool, bool) {
        let r = self.inner.lock();
        (r.len < CAP || r.readers == 0, r.readers == 0)
    }

    pub fn read(&self, out: &mut [u8], nonblocking: bool) -> Result<usize, i32> {
        if out.is_empty() {
            return Ok(0);
        }
        loop {
            let epoch = self.epoch.load(Ordering::Acquire);
            {
                let mut r = self.inner.lock();
                if r.len > 0 {
                    let n = r.len.min(out.len());
                    let first = n.min(CAP - r.head);
                    out[..first].copy_from_slice(&r.buf[r.head..r.head + first]);
                    if n > first {
                        out[first..n].copy_from_slice(&r.buf[..n - first]);
                    }
                    r.head = (r.head + n) % CAP;
                    r.len -= n;
                    drop(r);
                    self.wake();
                    return Ok(n);
                }
                if r.writers == 0 {
                    return Ok(0);
                }
                if nonblocking {
                    return Err(EAGAIN);
                }
            }
            let _ = threads::futex_wait(self.epoch.as_ptr() as usize, epoch, None);
        }
    }

    pub fn write(&self, data: &[u8], nonblocking: bool) -> Result<usize, i32> {
        if data.is_empty() {
            return Ok(0);
        }
        let atomic_need = if data.len() <= PIPE_BUF { data.len() } else { 1 };
        loop {
            let epoch = self.epoch.load(Ordering::Acquire);
            {
                let mut r = self.inner.lock();
                if r.readers == 0 {
                    return Err(EPIPE);
                }
                let room = CAP - r.len;
                if room >= atomic_need {
                    let n = room.min(data.len());
                    let tail = (r.head + r.len) % CAP;
                    let first = n.min(CAP - tail);
                    r.buf[tail..tail + first].copy_from_slice(&data[..first]);
                    if n > first {
                        r.buf[..n - first].copy_from_slice(&data[first..n]);
                    }
                    r.len += n;
                    drop(r);
                    self.wake();
                    return Ok(n);
                }
                if nonblocking {
                    return Err(EAGAIN);
                }
            }
            let _ = threads::futex_wait(self.epoch.as_ptr() as usize, epoch, None);
        }
    }
}
