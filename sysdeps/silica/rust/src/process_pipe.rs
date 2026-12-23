//! Command streams. Every redirected descriptor gets a distinct, caller-paid
//! frame. Only byte data, positions and close flags are shared. Descriptors,
//! process handles, addresses and end-of-process state stay local.
//!
//! Grant 0 is the parent's data-ready signal, grant 1 is the child's local
//! wakeup, and grants 2..5 carry stdin, stdout and stderr respectively.
//! Only the private receiver of the child's exit/fault events sees grant 0.
//! The child cannot signal cancellation or the parent's network notification.

use crate::fs::{self, Obj};
use crate::net;
use crate::sync::Lock;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, Ordering};
use libc::*;
use silica_proc::Grant;
use silica_rt::mem::{Lent, OwnedObject, SharedMemory};
use silica_rt::mmio::Mmio;
use silica_rt::ring::{Read, STREAM_HEADER, StreamConsumer, StreamProducer};
use silica_rt::sys::{self, Cap, ObjectType, Rights};
use silica_rt::slots;

/// How many grants a command's streams take, with pipes or without.
pub const STREAM_GRANTS: usize = 5;
const PIPE_MASK: u64 = 0b111;
const NULL_SHIFT: usize = 3;
const BITS: u8 = 14;
const SIZE: usize = 1 << BITS;
const READER_CLOSED: usize = STREAM_HEADER;
const DATA: usize = 2 * STREAM_HEADER;
const RW: Rights = Rights(Rights::READ.0 | Rights::WRITE.0);
pub const READY: u64 = 2;

fn check_modes(modes: u64) -> Result<(), i32> {
    if modes & !(PIPE_MASK | PIPE_MASK << NULL_SHIFT) != 0 || modes & (modes >> NULL_SHIFT) != 0 {
        return Err(EINVAL);
    }
    Ok(())
}

/// Stays live until both the process and its last local descriptor are
/// gone. In particular a successful wait must not discard buffered output.
pub struct Session {
    frames: [Option<SharedMemory>; 3],
    wake_child: OwnedObject,
    ended: AtomicBool,
}

impl Session {
    pub fn finish(&self) {
        self.ended.store(true, Ordering::Release);
        net::wake_pollers();
    }
}

/// Holds the parent descriptors until spawn commits. On *any* error,
/// closing them and releasing the session unwinds the partial launch.
pub struct Launch {
    pub session: Option<Arc<Session>>,
    pub grants: [Grant; STREAM_GRANTS],
    pub modes: u64,
    fds: [i32; 3],
}

impl Drop for Launch {
    fn drop(&mut self) {
        for fd in self.fds {
            if fd >= 0 {
                let _ = fs::close(fd);
            }
        }
    }
}

impl Launch {
    pub fn new(mut modes: u64, event: Cap) -> Result<Self, i32> {
        check_modes(modes)?;
        let mut frames = [None, None, None];
        for (i, frame) in frames.iter_mut().enumerate() {
            if modes & (1 << i) != 0 {
                *frame = Some(SharedMemory::new(BITS).map_err(|_| ENOMEM)?);
            } else if modes & (1 << (i + NULL_SHIFT)) == 0 {
                // Inheritance is only implicit for the original standard
                // descriptors. A local file or an upstream pipe needs an
                // explicit transfer or a relay.
                match (i, &*fs::get(i as i32)?.lock()) {
                    (0, Obj::Empty) | (1 | 2, Obj::Log) => {}
                    (1 | 2, Obj::Sink) => modes |= 1 << (i + NULL_SHIFT),
                    _ => return Err(ENOTSUP),
                }
            }
        }
        let mut launch = Self {
            session: None,
            grants: [Grant::none(); STREAM_GRANTS],
            modes,
            fds: [-1; 3],
        };
        if modes & PIPE_MASK == 0 {
            return Ok(launch);
        }
        if event == Cap::NONE {
            return Err(EINVAL);
        }
        let session = Arc::new(Session {
            frames,
            wake_child: OwnedObject::new(ObjectType::Notification, 0).map_err(|_| ENOMEM)?,
            ended: AtomicBool::new(false),
        });
        launch.grants[0] = Grant::badged(event, Rights::WRITE, READY);
        launch.grants[1] = Grant::lend(session.wake_child.cap(), RW);
        for (i, frame) in session.frames.iter().enumerate() {
            if let Some(frame) = frame {
                launch.grants[2 + i] = Grant::lend(frame.frame(), RW);
                let end = End::new(
                    frame.shared(),
                    i == 0,
                    session.wake_child.cap(),
                    Backing::Parent(session.clone()),
                )?;
                launch.fds[i] = fs::add(end, true)?;
            }
        }
        launch.session = Some(session);
        Ok(launch)
    }

    pub fn commit(&mut self) -> [i32; 3] {
        core::mem::replace(&mut self.fds, [-1; 3])
    }
}

/// Grant `index`, which must be exactly what the parent is to have put there,
/// and its size in bits.
pub fn granted(index: u64, kind: ObjectType, rights: Rights, badge: u64) -> Result<(Cap, u8), i32> {
    let slot = slots::FIRST_GRANT + index;
    let actual = sys::inspect_slot(slots::SPACE, slot)
        .map_err(|_| EIO)?
        .ok_or(EINVAL)?;
    if actual.ty != kind
        || actual.rights != rights
        || actual.badge != badge
    {
        return Err(EINVAL);
    }
    Ok((Cap(slot), actual.bits))
}

/// The standard descriptors of a program started with `modes`: 0 for one that
/// was not started as a command, which reads nothing and writes to the log.
pub fn startup(modes: u64) -> Result<[Obj; 3], i32> {
    let mut stdio = [Obj::Empty, Obj::Log, Obj::Log];
    check_modes(modes)?;
    if modes & PIPE_MASK != 0 {
        let (parent, _) = granted(0, ObjectType::Notification, Rights::WRITE, READY)?;
        let (local, _) = granted(1, ObjectType::Notification, RW, 0)?;
        net::install_wake(local)?;
        for (i, slot) in stdio.iter_mut().enumerate() {
            if modes & (1 << i) != 0 {
                let (cap, bits) = granted(2 + i as u64, ObjectType::Frame, RW, 0)?;
                if bits != BITS {
                    return Err(EINVAL);
                }
                let frame = Lent::map(cap, BITS, RW).map_err(|_| ENOMEM)?;
                *slot = End::new(
                    frame.region(),
                    i != 0,
                    parent,
                    Backing::Child { _frame: frame },
                )?;
            }
        }
    }
    for (i, slot) in stdio.iter_mut().enumerate().skip(1) {
        if modes & (1 << (i + NULL_SHIFT)) != 0 {
            *slot = Obj::Sink;
        }
    }
    Ok(stdio)
}

enum Backing {
    Parent(Arc<Session>),
    Child { _frame: Lent },
}

enum Direction {
    Reader(StreamConsumer),
    Writer(StreamProducer),
}

pub struct End {
    stream: Lock<Direction>,
    // Serialize a short write across a full-ring wait. Poll and close
    // must never need this turn to discover a change of state.
    writer: Lock<()>,
    control: Mmio,
    peer: Cap,
    backing: Backing,
}

impl End {
    fn new(region: Mmio, writer: bool, peer: Cap, backing: Backing) -> Result<Obj, i32> {
        let header = region.part(0, STREAM_HEADER).ok_or(EINVAL)?;
        let bytes = region.part(DATA, SIZE - DATA).ok_or(EINVAL)?;
        let stream = if writer {
            Direction::Writer(StreamProducer::new(header, bytes).ok_or(EINVAL)?)
        } else {
            Direction::Reader(StreamConsumer::new(header, bytes).ok_or(EINVAL)?)
        };
        let end = Arc::new(Self {
            stream: Lock::new(stream),
            writer: Lock::new(()),
            control: region,
            peer,
            backing,
        });
        Ok(Obj::ProcessPipe {
            end,
            nonblocking: false,
        })
    }

    fn finished(&self) -> bool {
        matches!(&self.backing, Backing::Parent(session) if session.ended.load(Ordering::Acquire))
    }

    fn reader_gone(&self) -> bool {
        self.finished() || self.control.load_acquire32(READER_CLOSED) != 0
    }

    fn on_child(&self) -> bool {
        matches!(self.backing, Backing::Child { .. })
    }

    fn notify(&self) {
        // A lost destination means the peer has already been destroyed.
        let _ = sys::signal(self.peer);
    }

    pub fn flags(&self) -> i32 {
        if matches!(*self.stream.lock(), Direction::Reader(_)) {
            O_RDONLY
        } else {
            O_WRONLY
        }
    }

    pub fn poll(&self, events: i16) -> (i16, bool) {
        let mut stream = self.stream.lock();
        let ready = match &mut *stream {
            Direction::Reader(rx) => {
                let mut ready = if self.finished() || rx.ended().is_some() {
                    POLLHUP
                } else {
                    0
                };
                if events & POLLIN != 0 && !rx.sleep() {
                    ready |= if rx.available().is_err() {
                        POLLERR
                    } else {
                        POLLIN
                    };
                }
                ready
            }
            Direction::Writer(tx) => {
                if self.reader_gone() {
                    POLLERR
                } else if events & POLLOUT != 0 && !tx.sleep_for_room() {
                    POLLOUT
                } else {
                    0
                }
            }
        };
        (ready, self.on_child())
    }

    pub fn read(&self, out: &mut [u8], nonblocking: bool) -> Result<usize, i32> {
        loop {
            let epoch = net::epoch();
            {
                let mut stream = self.stream.lock();
                let Direction::Reader(rx) = &mut *stream else {
                    return Err(EBADF);
                };
                if out.is_empty() {
                    return Ok(0);
                }
                // Observe termination before reading the final position.
                let ended = self.finished();
                match rx.read(out).map_err(|_| EIO)? {
                    Read::Bytes(n) => {
                        if rx.room_needed() {
                            self.notify();
                        }
                        return Ok(n);
                    }
                    Read::Closed(0) => return Ok(0),
                    Read::Closed(_) => return Err(EIO),
                    Read::Empty if ended => return Ok(0),
                    Read::Empty if nonblocking => return Err(EAGAIN),
                    Read::Empty if !rx.sleep() => continue,
                    Read::Empty => {}
                }
            }
            net::wait_stream(epoch, self.on_child());
        }
    }

    pub fn write(&self, bytes: &[u8], nonblocking: bool) -> Result<usize, i32> {
        let _turn = if nonblocking {
            self.writer.try_lock().ok_or(EAGAIN)?
        } else {
            self.writer.lock()
        };
        let mut done = 0;
        loop {
            let epoch = net::epoch();
            {
                let mut stream = self.stream.lock();
                let Direction::Writer(tx) = &mut *stream else {
                    return Err(EBADF);
                };
                if bytes.is_empty() {
                    return Ok(0);
                }
                if self.reader_gone() {
                    return if done == 0 { Err(EPIPE) } else { Ok(done) };
                }
                if nonblocking && bytes.len() <= 4096 && tx.room() < bytes.len() {
                    return Err(EAGAIN);
                }
                let n = tx.write(&bytes[done..]);
                if n != 0 {
                    done += n;
                    if tx.wake_needed() {
                        self.notify();
                    }
                    if done == bytes.len() || bytes.len() > 4096 || nonblocking {
                        return Ok(done);
                    }
                }
                if nonblocking {
                    return Err(EAGAIN);
                }
                if !tx.sleep_for_room() {
                    continue;
                }
            }
            net::wait_stream(epoch, self.on_child());
        }
    }
}

impl Drop for End {
    fn drop(&mut self) {
        match &mut *self.stream.lock() {
            Direction::Reader(_) => self.control.store_release32(READER_CLOSED, 1),
            Direction::Writer(tx) => tx.close(0),
        }
        self.notify();
    }
}
