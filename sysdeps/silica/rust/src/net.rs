//! Capability-scoped TCP sockets, DNS resolution, and `poll()` over `silica.net.Tcp` and `silica.net.Dns`.

use crate::errno::*;
use crate::fs::{self, Obj};
use crate::sync::Lock;
use crate::threads;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use silica_idl_rt::{CallError, TransportError};
use silica_net::tcp::{Failure, Peer, Read, Reason, Stream, Tcp};
use silica_protocols::net::dns::{self as dns_proto, Error as DnsError};
use silica_protocols::net::tcp::Error as TcpError;
use silica_rt::ipc::{Channel, Handle, free_slot, release_slot};
use silica_rt::mem::Object;
use silica_rt::slots;
use silica_rt::sys::{self, Cap, ObjectType, Rights, Wait};

const AF_INET: i32 = 2;
const SOCK_STREAM: i32 = 1;
const SOCK_NONBLOCK: i32 = 0o4000;
const SOCK_CLOEXEC: i32 = 0o2000000;

const SOL_SOCKET: i32 = 1;
const SO_REUSEADDR: i32 = 2;
const SO_TYPE: i32 = 3;
const SO_ERROR: i32 = 4;
const SO_SNDBUF: i32 = 7;
const SO_RCVBUF: i32 = 8;
const SO_KEEPALIVE: i32 = 9;
const SO_LINGER: i32 = 13;
const SO_RCVTIMEO: i32 = 20;
const SO_SNDTIMEO: i32 = 21;
const IPPROTO_IP: i32 = 0;
const IPPROTO_TCP: i32 = 6;
const IP_TTL: i32 = 2;
const TCP_NODELAY: i32 = 1;
const TCP_KEEPIDLE: i32 = 4;
const TCP_KEEPINTVL: i32 = 5;
const TCP_KEEPCNT: i32 = 6;

const SHUT_RD: i32 = 0;
const SHUT_WR: i32 = 1;
const SHUT_RDWR: i32 = 2;

const MSG_PEEK: i32 = 0x0002;
const MSG_DONTWAIT: i32 = 0x0040;
const FIONBIO: u64 = 0x5421;

pub const POLLIN: i16 = 0x0001;
pub const POLLOUT: i16 = 0x0004;
pub const POLLERR: i16 = 0x0008;
pub const POLLHUP: i16 = 0x0010;
pub const POLLNVAL: i16 = 0x0020;

/// Minimum and maximum memory sizes lent to `netd` for TCP streams:
/// 1 MiB (16 connections of 64 KiB) for small services up to 8 MiB (128
/// connections of 64 KiB) for large processes such as a web browser.
const MIN_MEMORY_BITS: u8 = 20;
const MAX_MEMORY_BITS: u8 = 23;

/// Maximum concurrent in-flight `silica.net.Dns` queries per process (kept
/// below `netd`'s per-caller quota of 32 so bursts queue on a futex instead
/// of failing fast with `EAGAIN`).
const DNS_INFLIGHT_LIMIT: u32 = 24;

type Addr = (u32, u16);

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct SockaddrIn {
    pub sin_family: u16,
    pub sin_port: u16,
    pub sin_addr: u32,
    pub sin_zero: [u8; 8],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Timeval {
    tv_sec: i64,
    tv_usec: i64,
}

#[repr(C)]
pub struct PollFd {
    pub fd: i32,
    pub events: i16,
    pub revents: i16,
}

enum State {
    New { port: Option<u16> },
    Listening { listener: u32, port: u16 },
    Connected { s: Stream, peer: Addr, read_shut: bool },
    Done,
}

pub struct Socket {
    state: State,
    pub nonblocking: bool,
    read_timeout: u64,
    write_timeout: u64,
    peeked: Vec<u8>,
}

impl Drop for Socket {
    fn drop(&mut self) {
        if let State::Connected { .. } = self.state {
            let State::Connected { s, .. } = core::mem::replace(&mut self.state, State::Done) else { return };
            if let Some(t) = TCP.lock().as_mut() {
                let _ = t.close(s);
            }
        }
        if let State::Listening { .. } = self.state {
            LISTENING.store(false, Ordering::Release);
        }
    }
}

static TCP: Lock<Option<Tcp>> = Lock::new(None);
static LISTENER: Lock<Option<(u32, u16)>> = Lock::new(None);
static LISTENING: AtomicBool = AtomicBool::new(false);
static EPOCH: AtomicU32 = AtomicU32::new(0);
static POLLERS_WAITING: AtomicU32 = AtomicU32::new(0);

pub fn has_pollers() -> bool {
    POLLERS_WAITING.load(Ordering::Acquire) > 0
}
static POLLER: AtomicBool = AtomicBool::new(false);
static DNS_INFLIGHT: AtomicU32 = AtomicU32::new(0);

pub fn wake_pollers() {
    EPOCH.fetch_add(1, Ordering::AcqRel);
    threads::futex_wake(EPOCH.as_ptr() as usize, true);
    if let Some(note) = TCP.lock().as_ref().map(Tcp::note) {
        let _ = sys::signal(note);
    }
}

fn tcp_cap() -> Result<Cap, i32> {
    if let Some(g) = silica_rt::option("tcp").and_then(|v| v.parse::<u64>().ok()) {
        return Ok(Cap(slots::FIRST_GRANT + g));
    }
    // AppManifest (`silica-pkg` / `sessiond`) passes `net:tcp` at grant slot 4.
    let slot = slots::FIRST_GRANT + 4;
    if sys::inspect_slot(slots::SPACE, slot).ok().flatten().is_some_and(|i| i.ty == ObjectType::Endpoint) {
        return Ok(Cap(slot));
    }
    Err(EACCES)
}

fn dns_cap() -> Result<Cap, i32> {
    if let Some(g) = silica_rt::option("dns").and_then(|v| v.parse::<u64>().ok()) {
        return Ok(Cap(slots::FIRST_GRANT + g));
    }
    // AppManifest (`silica-pkg` / `sessiond`) passes `net:dns` at grant slot 3.
    let slot = slots::FIRST_GRANT + 3;
    if sys::inspect_slot(slots::SPACE, slot).ok().flatten().is_some_and(|i| i.ty == ObjectType::Endpoint) {
        return Ok(Cap(slot));
    }
    Err(EACCES)
}

pub fn inet_configured() -> (bool, bool) {
    (tcp_cap().is_ok() || dns_cap().is_ok(), false)
}

fn choose_memory_bits() -> u8 {
    let avail = silica_rt::mem::available();
    if avail >= 128 * 1024 * 1024 {
        MAX_MEMORY_BITS // 8 MiB: 128 concurrent connections
    } else if avail >= 32 * 1024 * 1024 {
        22 // 4 MiB: 64 concurrent connections
    } else if avail >= 8 * 1024 * 1024 {
        21 // 2 MiB: 32 concurrent connections
    } else {
        MIN_MEMORY_BITS // 1 MiB: 16 concurrent connections
    }
}

fn open_tcp(cap: Cap) -> Result<Tcp, i32> {
    let mut bits = choose_memory_bits();
    loop {
        match Tcp::new(cap, bits) {
            Ok(tcp) => return Ok(tcp),
            Err(Failure::NoRoom) if bits > MIN_MEMORY_BITS => {
                bits -= 1;
            }
            Err(e) => return Err(failure(e)),
        }
    }
}

fn with_tcp<R>(f: impl FnOnce(&mut Tcp) -> Result<R, i32>) -> Result<R, i32> {
    let mut t = TCP.lock();
    if t.is_none() {
        *t = Some(open_tcp(tcp_cap()?)?);
    }
    f(t.as_mut().ok_or(EIO)?)
}

fn failure(f: Failure) -> i32 {
    match f {
        Failure::Refused(TcpError::NotGranted) => EACCES,
        Failure::Refused(TcpError::InUse) => EADDRINUSE,
        Failure::Refused(TcpError::NoAddress) => ENETUNREACH,
        Failure::Refused(TcpError::NoRoom) | Failure::NoRoom => ENOBUFS,
        Failure::Refused(TcpError::BadArgument) => EINVAL,
        Failure::Refused(TcpError::WouldBlock) => EAGAIN,
        Failure::Stack => EACCES,
        Failure::Refused(_) => EIO,
    }
}

fn reason(r: u32) -> i32 {
    match Reason::from_raw(r) {
        Reason::Refused => ECONNREFUSED,
        Reason::TimedOut => ETIMEDOUT,
        Reason::Broken => EIO,
        _ => ECONNRESET,
    }
}

fn block(epoch: u32, deadline: u64) {
    if POLLER.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).is_ok() {
        let note = TCP.lock().as_ref().map(Tcp::note);
        let bits = match note {
            Some(n) if EPOCH.load(Ordering::Acquire) == epoch => {
                let wait = if deadline == 0 { Wait::Forever } else { Wait::Until(deadline.max(2)) };
                sys::recv(n, wait).map_or(0, |m| m.badge)
            }
            _ => 0,
        };
        if let Some(t) = TCP.lock().as_mut() {
            t.signalled(bits);
        }
        POLLER.store(false, Ordering::Release);
        EPOCH.fetch_add(1, Ordering::AcqRel);
        threads::futex_wake(EPOCH.as_ptr() as usize, true);
    } else {
        let left = if deadline == 0 { None } else { Some(deadline.saturating_sub(threads::now()).max(1)) };
        let _ = threads::futex_wait(EPOCH.as_ptr() as usize, epoch, left);
    }
}

fn deadline(timeout: u64) -> u64 {
    if timeout == 0 { 0 } else { threads::now().saturating_add(timeout) }
}

fn socket_of(fd: i32) -> Result<fs::Fd, i32> {
    let f = fs::get(fd)?;
    if !matches!(&*f.lock(), Obj::Socket(_)) {
        return Err(ENOTSOCK);
    }
    Ok(f)
}

fn with_sock<R>(f: &fs::Fd, g: impl FnOnce(&mut Socket) -> Result<R, i32>) -> Result<R, i32> {
    let mut o = f.lock();
    let Obj::Socket(s) = &mut *o else { return Err(ENOTSOCK) };
    g(s)
}

pub fn socket(domain: i32, ty: i32, _protocol: i32) -> Result<i32, i32> {
    if domain != AF_INET {
        return Err(EAFNOSUPPORT);
    }
    if ty & !(SOCK_NONBLOCK | SOCK_CLOEXEC) != SOCK_STREAM {
        return Err(EPROTONOSUPPORT);
    }
    tcp_cap()?;
    let nb = (ty & SOCK_NONBLOCK) != 0;
    let ce = (ty & SOCK_CLOEXEC) != 0;
    Ok(fs::add_with_flags(
        Obj::Socket(Socket {
            state: State::New { port: None },
            nonblocking: nb,
            read_timeout: 0,
            write_timeout: 0,
            peeked: Vec::new(),
        }),
        ce,
    ))
}

unsafe fn parse_addr(a: *const u8, len: u32) -> Result<Addr, i32> {
    if a.is_null() || (len as usize) < core::mem::size_of::<SockaddrIn>() {
        return Err(EINVAL);
    }
    // SAFETY: caller's sockaddr buffer of `len` bytes.
    let s = unsafe { (a as *const SockaddrIn).read_unaligned() };
    if i32::from(s.sin_family) != AF_INET {
        return Err(EAFNOSUPPORT);
    }
    Ok((u32::from_be_bytes(s.sin_addr.to_ne_bytes()), u16::from_be(s.sin_port)))
}

unsafe fn write_addr((addr, port): Addr, a: *mut u8, max_len: u32, actual_len: *mut u32) {
    let s = SockaddrIn {
        sin_family: AF_INET as u16,
        sin_port: port.to_be(),
        sin_addr: u32::from_ne_bytes(addr.to_be_bytes()),
        sin_zero: [0; 8],
    };
    let size = core::mem::size_of::<SockaddrIn>();
    if !a.is_null() && max_len > 0 {
        let n = (max_len as usize).min(size);
        // SAFETY: caller's output buffer of `max_len` bytes.
        unsafe { core::ptr::copy_nonoverlapping(&raw const s as *const u8, a, n) };
    }
    if !actual_len.is_null() {
        // SAFETY: caller's length pointer.
        unsafe { actual_len.write(size as u32) };
    }
}

pub unsafe fn bind(fd: i32, a: *const u8, len: u32) -> Result<(), i32> {
    // SAFETY: forwarded to `parse_addr`.
    let p = unsafe { parse_addr(a, len)? };
    with_sock(&socket_of(fd)?, |s| match s.state {
        State::New { .. } => {
            s.state = State::New { port: Some(p.1) };
            Ok(())
        }
        _ => Err(EINVAL),
    })
}

pub fn listen(fd: i32) -> Result<(), i32> {
    let f = socket_of(fd)?;
    with_sock(&f, |s| {
        let State::New { port } = s.state else { return Err(EINVAL) };
        let (listener, granted) = {
            let mut l = LISTENER.lock();
            match *l {
                Some(x) => x,
                None => {
                    let x = with_tcp(|t| t.listen().map_err(failure))?;
                    *l = Some(x);
                    x
                }
            }
        };
        if port.is_some_and(|p| p != 0 && p != granted) {
            return Err(EACCES);
        }
        if LISTENING.swap(true, Ordering::AcqRel) {
            return Err(EADDRINUSE);
        }
        s.state = State::Listening { listener, port: granted };
        Ok(())
    })
}

pub unsafe fn accept(fd: i32, a: *mut u8, len: *mut u32, flags: i32) -> Result<i32, i32> {
    let f = socket_of(fd)?;
    let nb_child = (flags & SOCK_NONBLOCK) != 0;
    let ce_child = (flags & SOCK_CLOEXEC) != 0;
    loop {
        let epoch = EPOCH.load(Ordering::Acquire);
        let (got, nonblocking, timeout) = with_sock(&f, |s| {
            let State::Listening { listener, .. } = s.state else { return Err(EINVAL) };
            Ok((with_tcp(|t| t.accept(listener).map_err(failure))?, s.nonblocking, s.read_timeout))
        })?;
        if let Some(stream) = got {
            let p = stream.peer.as_ref().map_or((0, 0), |e| (e.address, e.port));
            if !a.is_null() && !len.is_null() {
                // SAFETY: caller's output buffer and length pointer.
                let max = unsafe { *len };
                unsafe { write_addr(p, a, max, len) };
            }
            return Ok(fs::add_with_flags(
                Obj::Socket(Socket {
                    state: State::Connected { s: stream, peer: p, read_shut: false },
                    nonblocking: nb_child,
                    read_timeout: 0,
                    write_timeout: 0,
                    peeked: Vec::new(),
                }),
                ce_child,
            ));
        }
        if nonblocking {
            return Err(EAGAIN);
        }
        let d = deadline(timeout);
        block(epoch, d);
        if d != 0 && threads::now() >= d {
            return Err(EAGAIN);
        }
    }
}

pub unsafe fn connect(fd: i32, a: *const u8, len: u32) -> Result<(), i32> {
    // SAFETY: forwarded to `parse_addr`.
    let p = unsafe { parse_addr(a, len)? };
    with_sock(&socket_of(fd)?, |s| {
        if !matches!(s.state, State::New { .. }) {
            return Err(EISCONN);
        }
        let stream = with_tcp(|t| t.connect(Peer { address: p.0, port: p.1 }).map_err(failure))?;
        s.state = State::Connected { s: stream, peer: p, read_shut: false };
        Ok(())
    })
}

pub fn recv(fd: i32, out: &mut [u8], flags: i32) -> Result<usize, i32> {
    let f = socket_of(fd)?;
    let mut until = None;
    loop {
        let epoch = EPOCH.load(Ordering::Acquire);
        let r = with_sock(&f, |s| {
            if !s.peeked.is_empty() {
                let n = s.peeked.len().min(out.len());
                out[..n].copy_from_slice(&s.peeked[..n]);
                if flags & MSG_PEEK == 0 {
                    s.peeked.drain(..n);
                }
                return Ok(Some(n));
            }
            let nonblocking = s.nonblocking || (flags & MSG_DONTWAIT) != 0;
            let timeout = s.read_timeout;
            let State::Connected { s: stream, read_shut, .. } = &mut s.state else { return Err(ENOTCONN) };
            if *read_shut || out.is_empty() {
                return Ok(Some(0));
            }
            match stream.read(out) {
                Ok(Read::Bytes(n)) => {
                    if flags & MSG_PEEK != 0 {
                        s.peeked.extend_from_slice(&out[..n]);
                    }
                    Ok(Some(n))
                }
                Ok(Read::Closed(0)) => Ok(Some(0)),
                Ok(Read::Closed(r)) => Err(reason(r)),
                Err(_) => Err(EIO),
                Ok(Read::Empty) if nonblocking => Err(EAGAIN),
                Ok(Read::Empty) => {
                    if until.is_none() {
                        until = Some(deadline(timeout));
                    }
                    Ok(if stream.sleep_read() { None } else { Some(usize::MAX) })
                }
            }
        })?;
        match r {
            Some(usize::MAX) => continue,
            Some(n) => return Ok(n),
            None => {
                let d = until.unwrap_or(0);
                block(epoch, d);
                if d != 0 && threads::now() >= d {
                    return Err(EAGAIN);
                }
            }
        }
    }
}

pub fn send(fd: i32, bytes: &[u8]) -> Result<usize, i32> {
    send_flags(fd, bytes, 0)
}

pub fn send_flags(fd: i32, bytes: &[u8], flags: i32) -> Result<usize, i32> {
    let f = socket_of(fd)?;
    let mut until = None;
    loop {
        let epoch = EPOCH.load(Ordering::Acquire);
        let r = with_sock(&f, |s| {
            let nonblocking = s.nonblocking || (flags & MSG_DONTWAIT) != 0;
            let timeout = s.write_timeout;
            let State::Connected { s: stream, .. } = &mut s.state else { return Err(ENOTCONN) };
            if bytes.is_empty() {
                return Ok(Some(0));
            }
            match stream.write(bytes) {
                Ok(0) if nonblocking => Err(EAGAIN),
                Ok(0) => {
                    if until.is_none() {
                        until = Some(deadline(timeout));
                    }
                    Ok(if stream.sleep_write() { None } else { Some(usize::MAX) })
                }
                Ok(n) => Ok(Some(n)),
                Err(Reason::Finished) => Err(EPIPE),
                Err(r) => Err(reason(r.raw())),
            }
        })?;
        match r {
            Some(usize::MAX) => continue,
            Some(n) => return Ok(n),
            None => {
                let d = until.unwrap_or(0);
                block(epoch, d);
                if d != 0 && threads::now() >= d {
                    return Err(EAGAIN);
                }
            }
        }
    }
}

pub fn shutdown(fd: i32, how: i32) -> Result<(), i32> {
    with_sock(&socket_of(fd)?, |s| {
        let State::Connected { s: stream, read_shut, .. } = &mut s.state else { return Err(ENOTCONN) };
        match how {
            SHUT_RD => *read_shut = true,
            SHUT_WR => stream.finish(),
            SHUT_RDWR => {
                *read_shut = true;
                stream.finish();
            }
            _ => return Err(EINVAL),
        }
        Ok(())
    })
}

pub unsafe fn sockname(fd: i32, a: *mut u8, max_len: u32, actual_len: *mut u32, of_peer: bool) -> Result<(), i32> {
    let p = with_sock(&socket_of(fd)?, |s| match (&s.state, of_peer) {
        (State::Connected { peer, .. }, true) => Ok(*peer),
        (_, true) => Err(ENOTCONN),
        (State::Listening { port, .. }, false) => Ok((0, *port)),
        (_, false) => Ok((0, 0)),
    })?;
    // SAFETY: caller's output buffer and length pointer.
    unsafe { write_addr(p, a, max_len, actual_len) };
    Ok(())
}

fn ns_of(t: Timeval) -> u64 {
    (t.tv_sec.max(0) as u64).saturating_mul(1_000_000_000).saturating_add((t.tv_usec.max(0) as u64).saturating_mul(1000))
}

pub unsafe fn setsockopt(fd: i32, level: i32, name: i32, v: *const u8, len: u32) -> Result<(), i32> {
    let read_tv = || {
        if v.is_null() || (len as usize) < core::mem::size_of::<Timeval>() {
            return Err(EINVAL);
        }
        // SAFETY: caller's `timeval` buffer.
        Ok(ns_of(unsafe { (v as *const Timeval).read_unaligned() }))
    };
    with_sock(&socket_of(fd)?, |s| match (level, name) {
        (SOL_SOCKET, SO_RCVTIMEO) => {
            s.read_timeout = read_tv()?;
            Ok(())
        }
        (SOL_SOCKET, SO_SNDTIMEO) => {
            s.write_timeout = read_tv()?;
            Ok(())
        }
        (SOL_SOCKET, SO_REUSEADDR | SO_KEEPALIVE | SO_LINGER | SO_SNDBUF | SO_RCVBUF)
        | (IPPROTO_TCP, TCP_NODELAY | TCP_KEEPIDLE | TCP_KEEPINTVL | TCP_KEEPCNT)
        | (IPPROTO_IP, IP_TTL) => Ok(()),
        _ => Err(ENOPROTOOPT),
    })
}

pub unsafe fn getsockopt(fd: i32, level: i32, name: i32, v: *mut u8, len: *mut u32) -> Result<(), i32> {
    if v.is_null() || len.is_null() {
        return Err(EFAULT);
    }
    enum Val {
        Int(i32),
        Time(u64),
    }
    let val = with_sock(&socket_of(fd)?, |s| match (level, name) {
        (SOL_SOCKET, SO_RCVTIMEO) => Ok(Val::Time(s.read_timeout)),
        (SOL_SOCKET, SO_SNDTIMEO) => Ok(Val::Time(s.write_timeout)),
        (SOL_SOCKET, SO_TYPE) => Ok(Val::Int(SOCK_STREAM)),
        (SOL_SOCKET, SO_SNDBUF | SO_RCVBUF) => Ok(Val::Int(32 * 1024)),
        (SOL_SOCKET, SO_ERROR) => Ok(Val::Int(match &s.state {
            State::Connected { s: stream, .. } => stream.failed().map_or(0, |r| reason(r.raw())),
            _ => 0,
        })),
        (IPPROTO_TCP, TCP_NODELAY) => Ok(Val::Int(1)),
        (IPPROTO_TCP, TCP_KEEPIDLE | TCP_KEEPINTVL | TCP_KEEPCNT) => Ok(Val::Int(0)),
        (SOL_SOCKET, SO_REUSEADDR | SO_KEEPALIVE) => Ok(Val::Int(0)),
        (IPPROTO_IP, IP_TTL) => Ok(Val::Int(64)),
        _ => Err(ENOPROTOOPT),
    })?;
    // SAFETY: caller's buffer and length pointer.
    unsafe {
        match val {
            Val::Int(i) => {
                if (*len as usize) < 4 {
                    return Err(EINVAL);
                }
                (v as *mut i32).write_unaligned(i);
                *len = 4;
            }
            Val::Time(t) => {
                if (*len as usize) < core::mem::size_of::<Timeval>() {
                    return Err(EINVAL);
                }
                let tv = Timeval { tv_sec: (t / 1_000_000_000) as i64, tv_usec: ((t % 1_000_000_000) / 1000) as i64 };
                (v as *mut Timeval).write_unaligned(tv);
                *len = core::mem::size_of::<Timeval>() as u32;
            }
        }
    }
    Ok(())
}

/// Only `FIONBIO` on a TCP socket is permitted; every other opcode and every
/// non-socket fd fails closed with `ENOSYS`.
pub unsafe fn ioctl(fd: i32, request: u64, arg: *mut u8) -> Result<i32, i32> {
    if request != FIONBIO {
        return Err(ENOSYS);
    }
    let Ok(f) = fs::get(fd) else { return Err(ENOSYS) };
    let mut o = f.lock();
    let Obj::Socket(s) = &mut *o else { return Err(ENOSYS) };
    if arg.is_null() {
        return Err(EFAULT);
    }
    // SAFETY: caller's `int *` for `FIONBIO`.
    let on = unsafe { (arg as *const i32).read_unaligned() } != 0;
    s.nonblocking = on;
    Ok(0)
}

fn check_poll_fd(fd: i32, events: i16) -> i16 {
    if fd < 0 {
        return 0;
    }
    let Ok(f) = fs::get(fd) else { return POLLNVAL };
    let mut o = f.lock();
    match &mut *o {
        Obj::PipeRead { end, .. } => {
            let p = end.pipe();
            drop(o);
            let (readable, hup) = p.poll_read();
            let mut rev = 0;
            if readable && (events & POLLIN != 0) {
                rev |= POLLIN;
            }
            if hup {
                rev |= POLLHUP;
            }
            rev
        }
        Obj::PipeWrite { end, .. } => {
            let p = end.pipe();
            drop(o);
            let (writable, hup) = p.poll_write();
            let mut rev = 0;
            if writable && (events & POLLOUT != 0) {
                rev |= POLLOUT;
            }
            if hup {
                rev |= POLLERR;
            }
            rev
        }
        Obj::Socket(s) => match &mut s.state {
            State::Connected { s: stream, read_shut, .. } => {
                let mut rev = 0;
                if events & POLLIN != 0 {
                    if !s.peeked.is_empty() || *read_shut || !stream.sleep_read() {
                        rev |= POLLIN;
                    }
                }
                if events & POLLOUT != 0 {
                    if !stream.sleep_write() {
                        rev |= POLLOUT;
                    }
                }
                if stream.failed().is_some() {
                    rev |= POLLERR | POLLHUP;
                }
                rev
            }
            State::Listening { .. } => 0,
            State::Done => POLLHUP,
            State::New { .. } => 0,
        },
        Obj::File { .. } | Obj::Dir { .. } | Obj::Names { .. } => events & (POLLIN | POLLOUT),
        Obj::LoaderFrame { .. } => events & POLLIN,
        Obj::Log => events & POLLOUT,
        Obj::Empty => 0,
    }
}

pub fn poll(fds: &mut [PollFd], timeout_ns: i64) -> Result<i32, i32> {
    let end = if timeout_ns < 0 {
        0u64
    } else if timeout_ns == 0 {
        1u64
    } else {
        threads::now().saturating_add(timeout_ns as u64)
    };
    loop {
        let epoch = EPOCH.load(Ordering::Acquire);
        let mut ready = 0i32;
        for p in fds.iter_mut() {
            p.revents = check_poll_fd(p.fd, p.events);
            if p.revents != 0 {
                ready += 1;
            }
        }
        if ready > 0 || timeout_ns == 0 {
            return Ok(ready);
        }
        if end > 1 && threads::now() >= end {
            return Ok(0);
        }
        POLLERS_WAITING.fetch_add(1, Ordering::AcqRel);
        if TCP.lock().is_some() {
            block(epoch, if end > 1 { end } else { 0 });
        } else {
            let left = if end > 1 { Some(end.saturating_sub(threads::now()).max(1)) } else { None };
            let _ = threads::futex_wait(EPOCH.as_ptr() as usize, epoch, left);
        }
        POLLERS_WAITING.fetch_sub(1, Ordering::AcqRel);
    }
}

struct DnsSlotGuard;

impl DnsSlotGuard {
    fn acquire() -> Self {
        loop {
            let cur = DNS_INFLIGHT.load(Ordering::Acquire);
            if cur < DNS_INFLIGHT_LIMIT {
                if DNS_INFLIGHT
                    .compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    return Self;
                }
            } else {
                let _ = threads::futex_wait(DNS_INFLIGHT.as_ptr() as usize, cur, None);
            }
        }
    }
}

impl Drop for DnsSlotGuard {
    fn drop(&mut self) {
        DNS_INFLIGHT.fetch_sub(1, Ordering::AcqRel);
        threads::futex_wake(DNS_INFLIGHT.as_ptr() as usize, false);
    }
}

/// Resolve an IPv4 hostname using the process's `silica.net.Dns` capability.
pub fn dns_lookup(hostname: &str, out_addrs_be: &mut [u32]) -> Result<usize, i32> {
    let cap = dns_cap()?;
    let hostname = hostname.strip_suffix('.').unwrap_or(hostname);
    let _slot = DnsSlotGuard::acquire();
    let note = Object::new(ObjectType::Notification, 0).map_err(|_| ENOMEM)?;
    let ready_slot = free_slot().ok_or(EMFILE)?;
    if sys::cap_derive(slots::SPACE, ready_slot, note.cap(), Rights::WRITE, 1).is_err() {
        release_slot(ready_slot);
        // SAFETY: `note` is unused on error.
        unsafe { note.destroy() };
        return Err(ENOMEM);
    }
    let ready_handle = Handle::new(Cap(ready_slot));
    let mut client = dns_proto::Client::from(Channel::new(cap));
    let qid = match client.query(hostname, ready_handle) {
        Ok(r) => r.query_id,
        Err(e) => {
            // SAFETY: query failed before stack could signal `note`.
            unsafe { note.destroy() };
            return Err(dns_error(e));
        }
    };
    let result = loop {
        match client.poll(qid) {
            Ok(r) => {
                let mut n = 0;
                for (dst, addr) in out_addrs_be.iter_mut().zip(r.addrs.iter()) {
                    *dst = addr.to_be();
                    n += 1;
                }
                break Ok(n);
            }
            Err(CallError::Error(DnsError::WouldBlock)) => {
                let _ = sys::recv(note.cap(), Wait::Forever);
            }
            Err(e) => break Err(dns_error(e)),
        }
    };
    // SAFETY: query completed (`poll` freed its slot), so nothing signals `note`.
    unsafe { note.destroy() };
    result
}

fn dns_error(e: CallError<DnsError>) -> i32 {
    match e {
        CallError::Error(e) => match e {
            DnsError::NotFound => ENOENT,
            DnsError::TimedOut => ETIMEDOUT,
            DnsError::InvalidName => EINVAL,
            DnsError::NoServer | DnsError::ServerFailure => EIO,
            DnsError::NoRoom => EAGAIN,
            _ => EIO,
        },
        CallError::Transport(TransportError::Revoked | TransportError::PermissionDenied) => EACCES,
        CallError::Transport(_) => EIO,
    }
}
