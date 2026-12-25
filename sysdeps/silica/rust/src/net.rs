//! Capability-scoped dual-stack TCP & UDP sockets, DNS resolution, and
//! 0%-CPU `poll()` over `silica.net.{Tcp,Udp,Dns}`.

use crate::fs::{self, Obj};
use crate::native::process_info;
use crate::sync::Lock;
use crate::threads;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use libc::*;
use silica_idl_rt::{CallError, TransportError};
use silica_net::tcp::{Failure, Read, Reason, Stream, Tcp};
use silica_net::udp::{
    self, DEFAULT_RING_BITS, Failure as UdpFailure, SockAddr as UdpSockAddr, UdpSocket,
};
use silica_protocols::net::dns::{self as dns_proto, Error as DnsError, QueryKind};
use silica_protocols::net::tcp::{self as tcp_proto, Error as TcpError, SockAddr as TcpSockAddr, TcpOptions, TcpOptionsV2};
use silica_protocols::net::udp::{Error as UdpError, UdpOptions};
use silica_pkg::app::{SLOT_DNS, SLOT_TCP};
use silica_proc::Grant;
use silica_rt::ipc::{Channel, Handle, free_slot, release_slot};
use silica_protocols::scope;
use silica_rt::mem::{Object, OwnedObject};
use silica_rt::slots;
use silica_rt::sys::{self, Cap, ObjectType, Rights, Wait};

/// Minimum and maximum memory sizes lent to `netd` for TCP streams:
/// 1 MiB (16 connections of 64 KiB) up to 8 MiB (128 connections of 64 KiB).
const MIN_MEMORY_BITS: u8 = 20;
const MAX_MEMORY_BITS: u8 = 23;

/// Maximum concurrent in-flight `silica.net.Dns` queries per process.
const DNS_INFLIGHT_LIMIT: u32 = 24;

/// Notification bit layout on the shared `NET_NOTE`:
/// - bit 0: internal `wake_pollers()` wakeups (pipes, threads)
/// - bit 1: holder-paid `UdpSocket` RX readiness
/// - bits 2..63: `Tcp::on(..., first = 2, restarted = 0)`
const WAKE_BIT: u64 = 1 << 0;
const UDP_READY_BIT: u64 = 1 << 1;
const TCP_FIRST_BIT: u32 = 2;

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct SilicaDnsAddrAbi {
    pub v6: u8,
    pub _pad: [u8; 7],
    pub addr: [u8; 16],
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct NetAddr {
    v6: bool,
    hi: u64,
    lo: u64,
    port: u16,
}

impl NetAddr {
    fn from_tcp(s: &TcpSockAddr) -> Self {
        Self {
            v6: s.v6,
            hi: s.hi,
            lo: s.lo,
            port: s.port,
        }
    }

    fn from_udp(s: &UdpSockAddr) -> Self {
        Self {
            v6: s.v6,
            hi: s.hi,
            lo: s.lo,
            port: s.port,
        }
    }

    fn to_tcp(self) -> TcpSockAddr {
        TcpSockAddr {
            v6: self.v6,
            hi: self.hi,
            lo: self.lo,
            port: self.port,
        }
    }

    fn to_udp(self) -> UdpSockAddr {
        UdpSockAddr {
            v6: self.v6,
            hi: self.hi,
            lo: self.lo,
            port: self.port,
        }
    }

    fn v4_be_bytes(self) -> [u8; 4] {
        ((self.hi >> 32) as u32).to_be_bytes()
    }

    fn v6_bytes(self) -> [u8; 16] {
        if self.v6 {
            let mut out = [0u8; 16];
            out[..8].copy_from_slice(&self.hi.to_be_bytes());
            out[8..].copy_from_slice(&self.lo.to_be_bytes());
            out
        } else {
            // IPv4-mapped IPv6 `::ffff:a.b.c.d` when writing an IPv4 address to an AF_INET6 socket.
            let v4 = self.v4_be_bytes();
            [
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, v4[0], v4[1], v4[2], v4[3],
            ]
        }
    }

    fn is_unspecified(self) -> bool {
        self.hi == 0 && self.lo == 0
    }
}

enum State {
    TcpNew {
        bind: Option<NetAddr>,
    },
    TcpListening {
        listener: u32,
        local: NetAddr,
        accepted: Option<Stream>,
    },
    TcpConnecting {
        s: Stream,
        local: NetAddr,
        peer: NetAddr,
    },
    TcpConnected {
        s: Stream,
        local: NetAddr,
        peer: NetAddr,
        read_shut: bool,
    },
    Udp {
        sock: Option<UdpSocket>,
        local: NetAddr,
        peer: Option<NetAddr>,
        peeked: Option<(Vec<u8>, NetAddr)>,
    },
    Done,
}

#[derive(Clone, Copy)]
struct SockOpts {
    nodelay: bool,
    reuseaddr: bool,
    keepalive: bool,
    keepidle_s: u32,
    keepintvl_s: u32,
    keepcnt: u32,
    rcvbuf_bytes: u32,
    sndbuf_bytes: u32,
    ttl: u32,
    only_v6: bool,
    linger: linger,
}

impl Default for SockOpts {
    fn default() -> Self {
        Self {
            nodelay: true,
            reuseaddr: false,
            keepalive: false,
            keepidle_s: 7200,
            keepintvl_s: 75,
            keepcnt: 9,
            rcvbuf_bytes: 32 * 1024,
            sndbuf_bytes: 32 * 1024,
            ttl: 64,
            only_v6: false,
            linger: linger { l_onoff: 0, l_linger: 0 },
        }
    }
}

impl SockOpts {
    #[allow(dead_code)]
    fn to_tcp_options(self) -> TcpOptions {
        TcpOptions {
            nodelay: self.nodelay,
            keepalive: self.keepalive,
            keepidle_s: self.keepidle_s,
            keepintvl_s: self.keepintvl_s,
            keepcnt: self.keepcnt,
        }
    }

    fn to_tcp_options_v2(self) -> TcpOptionsV2 {
        TcpOptionsV2 {
            nodelay: self.nodelay,
            keepalive: self.keepalive,
            keepidle_s: self.keepidle_s,
            keepintvl_s: self.keepintvl_s,
            keepcnt: self.keepcnt,
            rcvbuf_bytes: self.rcvbuf_bytes,
            sndbuf_bytes: self.sndbuf_bytes,
            reuse_addr: self.reuseaddr,
            ttl: self.ttl.clamp(1, 255) as u8,
            ipv6_only: self.only_v6,
            dscp_tos: 0,
            user_timeout_ms: 0,
            linger_s: if self.linger.l_onoff != 0 { self.linger.l_linger } else { -1 },
            dont_fragment: false,
            ecn: false,
        }
    }

    fn to_udp_options(self) -> UdpOptions {
        UdpOptions {
            rcvbuf_bytes: self.rcvbuf_bytes,
            sndbuf_bytes: self.sndbuf_bytes,
            reuse_addr: self.reuseaddr,
            ttl: self.ttl.clamp(1, 255) as u8,
            ipv6_only: self.only_v6,
            dscp_tos: 0,
            dont_fragment: false,
        }
    }
}

pub struct Socket {
    domain: i32,
    sock_type: i32,
    state: State,
    pub nonblocking: bool,
    read_timeout: u64,
    write_timeout: u64,
    peeked: Vec<u8>,
    opts: SockOpts,
    pending_error: i32,
    error_reported: bool,
}

impl Drop for Socket {
    fn drop(&mut self) {
        match core::mem::replace(&mut self.state, State::Done) {
            State::TcpConnected { s, .. } | State::TcpConnecting { s, .. } => {
                if let Some(t) = TCP.lock().as_mut() {
                    let _ = t.close(s);
                }
            }
            State::TcpListening {
                listener, accepted, ..
            } => {
                if let Some(t) = TCP.lock().as_mut() {
                    if let Some(s) = accepted {
                        let _ = t.close(s);
                    }
                    let _ = t.unlisten(listener);
                }
            }
            State::Udp { sock: Some(u), .. } => {
                let _ = u.close();
            }
            _ => {}
        }
    }
}

enum Wake {
    Local(Object),
    Granted(Cap),
}

impl Wake {
    fn cap(&self) -> Cap {
        match self {
            Self::Local(note) => note.cap(),
            Self::Granted(cap) => *cap,
        }
    }
}

static NET_NOTE: Lock<Option<Wake>> = Lock::new(None);
static TCP: Lock<Option<Tcp>> = Lock::new(None);
static EPOCH: AtomicU32 = AtomicU32::new(0);
/// Threads in [`poll`]. Each is counted before it looks at anything: what
/// changes after it looked has to be told to it.
static POLLERS: AtomicU32 = AtomicU32::new(0);
static POLLER: AtomicBool = AtomicBool::new(false);
static DNS_INFLIGHT: AtomicU32 = AtomicU32::new(0);

pub fn has_pollers() -> bool {
    POLLERS.load(Ordering::Acquire) > 0
}

struct Poller;

impl Poller {
    fn new() -> Self {
        POLLERS.fetch_add(1, Ordering::AcqRel);
        Self
    }
}

impl Drop for Poller {
    fn drop(&mut self) {
        POLLERS.fetch_sub(1, Ordering::AcqRel);
    }
}

fn net_note_cap() -> Result<Cap, i32> {
    let mut n = NET_NOTE.lock();
    if n.is_none() {
        *n = Some(Wake::Local(Object::new(ObjectType::Notification, 0).map_err(|_| ENOMEM)?));
    }
    Ok(n.as_ref().unwrap().cap())
}

fn existing_net_note() -> Option<Cap> {
    NET_NOTE.lock().as_ref().map(Wake::cap)
}

/// At startup a child can be supplied its own notification. Its parent
/// signals bit 0 for standard streams. The rest of the bit layout is
/// unchanged. Exactly one local poller listens on it at any time.
pub fn install_wake(cap: Cap) -> Result<(), i32> {
    let mut slot = NET_NOTE.lock();
    if slot.is_some() { return Err(EINVAL); }
    *slot = Some(Wake::Granted(cap));
    Ok(())
}

pub fn epoch() -> u32 {
    EPOCH.load(Ordering::Acquire)
}

pub fn wait_stream(epoch: u32, notification: bool) {
    if notification {
        block_net(epoch, 0);
    } else {
        let _ = threads::futex_wait(EPOCH.as_ptr() as usize, epoch, None);
    }
}

pub fn wake_pollers() {
    EPOCH.fetch_add(1, Ordering::AcqRel);
    threads::futex_wake(EPOCH.as_ptr() as usize, true);
    if let Some(note) = existing_net_note() {
        let _ = sys::signal(note);
    }
}

/// This program's endpoint for the network, or for its names: the grant the
/// option names, or the one the session gives every application at `slot`. A
/// command has what its parent gave it and nothing else.
fn granted(command: usize, option: &str, slot: u64) -> Result<Cap, i32> {
    let cap = match process_info().and_then(crate::command::network) {
        Some(network) => network[command].ok_or(EACCES)?,
        None => {
            let named = silica_rt::option(option).and_then(|v| v.parse().ok());
            let app = || silica_rt::option("app_id").map(|_| slot);
            Cap(slots::FIRST_GRANT + named.or_else(app).ok_or(EACCES)?)
        }
    };
    let endpoint = sys::inspect_slot(slots::SPACE, cap.0).ok().flatten().is_some_and(|i| i.ty == ObjectType::Endpoint);
    endpoint.then_some(cap).ok_or(EACCES)
}

fn tcp_cap() -> Result<Cap, i32> {
    granted(0, "tcp", SLOT_TCP)
}

fn dns_cap() -> Result<Cap, i32> {
    granted(1, "dns", SLOT_DNS)
}

/// The network of a child: it may do what this program may, as a client of the
/// stack's of its own. With this program's own capability it could end this
/// program's connections, and see what it looks up.
pub struct Delegated {
    net: Handle,
    dns: Option<Handle>,
    /// The stack lets go of all that the child had when this goes.
    _watch: OwnedObject,
}

impl Delegated {
    /// `None` if this program has no network.
    pub fn new() -> Result<Option<Delegated>, i32> {
        let Ok(own) = tcp_cap() else { return Ok(None) };
        let refused = |e: CallError<TcpError>| match e {
            CallError::Error(e) => failure(Failure::Refused(e)),
            CallError::Transport(_) => EACCES,
        };
        let badge = sys::inspect_slot(slots::SPACE, own.0).ok().flatten().ok_or(EACCES)?.badge;
        let watch = OwnedObject::new(ObjectType::Notification, 0).map_err(|_| ENOMEM)?;
        let slot = free_slot().ok_or(EMFILE)?;
        if sys::cap_derive(slots::SPACE, slot, watch.cap(), Rights::READ, 0).is_err() {
            release_slot(slot);
            return Err(ENOMEM);
        }
        let mut stack = tcp_proto::Client::<Channel, Handle>::from(Channel::new(own));
        let net = stack.delegate(scope::of(badge), Handle::new(Cap(slot))).map_err(refused)?.net;
        let dns = if scope::has(badge, scope::TCP_DNS) {
            let mut stack = tcp_proto::Client::<Channel, Handle>::from(Channel::new(net.cap()));
            Some(stack.open_dns().map_err(refused)?.resolver)
        } else {
            None
        };
        Ok(Some(Delegated { net, dns, _watch: watch }))
    }

    pub fn grants(&self) -> [Grant; 2] {
        let lend = |cap: &Handle| Grant::lend(cap.cap(), Rights(Rights::WRITE.0 | Rights::GRANT.0));
        [lend(&self.net), self.dns.as_ref().map_or(Grant::none(), lend)]
    }
}

pub fn inet_configured() -> (bool, bool) {
    let ok = tcp_cap().is_ok() || dns_cap().is_ok();
    (ok, ok)
}

fn choose_memory_bits() -> u8 {
    let avail = silica_rt::mem::available();
    if avail >= 128 * 1024 * 1024 {
        MAX_MEMORY_BITS
    } else if avail >= 32 * 1024 * 1024 {
        22
    } else if avail >= 8 * 1024 * 1024 {
        21
    } else {
        MIN_MEMORY_BITS
    }
}

fn open_tcp(cap: Cap, note: Cap) -> Result<Tcp, i32> {
    let mut bits = choose_memory_bits();
    loop {
        match Tcp::on(cap, bits, note, TCP_FIRST_BIT, 0) {
            Ok(tcp) => return Ok(tcp),
            Err(Failure::NoRoom) if bits > MIN_MEMORY_BITS => {
                bits -= 1;
            }
            Err(e) => return Err(failure(e)),
        }
    }
}

fn with_tcp<R>(f: impl FnOnce(&mut Tcp) -> Result<R, i32>) -> Result<R, i32> {
    let note = net_note_cap()?;
    let mut t = TCP.lock();
    if t.is_none() {
        *t = Some(open_tcp(tcp_cap()?, note)?);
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

fn udp_failure(f: UdpFailure) -> i32 {
    match f {
        UdpFailure::Open(e) => failure(Failure::Refused(e)),
        UdpFailure::Refused(UdpError::WouldBlock) => EAGAIN,
        UdpFailure::Refused(UdpError::BadArgument) => EINVAL,
        UdpFailure::Refused(UdpError::NoAddress) => ENETUNREACH,
        UdpFailure::Refused(UdpError::NotGranted) => EACCES,
        UdpFailure::Refused(UdpError::NoRoom) => ENOBUFS,
        UdpFailure::Refused(UdpError::TooLarge) => EMSGSIZE,
        UdpFailure::Refused(UdpError::Closed) => ECONNRESET,
        UdpFailure::Refused(_) => EIO,
        UdpFailure::NoRoom => ENOBUFS,
        UdpFailure::Stack => EACCES,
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

fn block_net(epoch: u32, deadline: u64) {
    if POLLER
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
    {
        let note = existing_net_note();
        let bits = match note {
            Some(n) if EPOCH.load(Ordering::Acquire) == epoch => {
                let wait = if deadline == 0 {
                    Wait::Forever
                } else {
                    Wait::Until(deadline.max(2))
                };
                sys::recv(n, wait).map_or(0, |m| m.badge)
            }
            _ => 0,
        };
        if bits & !(WAKE_BIT | UDP_READY_BIT) != 0 {
            if let Some(t) = TCP.lock().as_mut() {
                t.signalled(bits);
            }
        }
        POLLER.store(false, Ordering::Release);
        EPOCH.fetch_add(1, Ordering::AcqRel);
        threads::futex_wake(EPOCH.as_ptr() as usize, true);
    } else {
        let left = if deadline == 0 {
            None
        } else {
            Some(deadline.saturating_sub(threads::now()).max(1))
        };
        let _ = threads::futex_wait(EPOCH.as_ptr() as usize, epoch, left);
    }
}

fn deadline(timeout: u64) -> u64 {
    if timeout == 0 {
        0
    } else {
        threads::now().saturating_add(timeout)
    }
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
    let Obj::Socket(s) = &mut *o else {
        return Err(ENOTSOCK);
    };
    g(s)
}

pub fn socket(domain: i32, ty: i32, _protocol: i32) -> Result<i32, i32> {
    if domain != AF_INET && domain != AF_INET6 {
        return Err(EAFNOSUPPORT);
    }
    let base_ty = ty & !(SOCK_NONBLOCK | SOCK_CLOEXEC);
    if base_ty != SOCK_STREAM && base_ty != SOCK_DGRAM {
        return Err(EPROTONOSUPPORT);
    }
    tcp_cap()?;
    let nb = (ty & SOCK_NONBLOCK) != 0;
    let ce = (ty & SOCK_CLOEXEC) != 0;
    let state = if base_ty == SOCK_STREAM {
        State::TcpNew { bind: None }
    } else {
        State::Udp {
            sock: None,
            local: NetAddr {
                v6: domain == AF_INET6,
                hi: 0,
                lo: 0,
                port: 0,
            },
            peer: None,
            peeked: None,
        }
    };
    fs::add(
        Obj::Socket(Socket {
            domain,
            sock_type: base_ty,
            state,
            nonblocking: nb,
            read_timeout: 0,
            write_timeout: 0,
            peeked: Vec::new(),
            opts: SockOpts::default(),
            pending_error: 0,
            error_reported: false,
        }),
        ce,
    )
}

unsafe fn parse_addr(a: *const u8, len: u32) -> Result<NetAddr, i32> {
    if a.is_null() || (len as usize) < 2 {
        return Err(EINVAL);
    }
    // SAFETY: caller's sockaddr buffer has at least 2 bytes for `sa_family`.
    let family = i32::from(unsafe { (a as *const u16).read_unaligned() });
    if family == AF_INET {
        if (len as usize) < core::mem::size_of::<sockaddr_in>() {
            return Err(EINVAL);
        }
        // SAFETY: caller's sockaddr_in buffer of `len` bytes.
        let s = unsafe { (a as *const sockaddr_in).read_unaligned() };
        let v4 = u32::from_be_bytes(s.sin_addr.s_addr.to_ne_bytes());
        Ok(NetAddr {
            v6: false,
            hi: u64::from(v4) << 32,
            lo: 0,
            port: u16::from_be(s.sin_port),
        })
    } else if family == AF_INET6 {
        if (len as usize) < core::mem::size_of::<sockaddr_in6>() {
            return Err(EINVAL);
        }
        // SAFETY: caller's sockaddr_in6 buffer of `len` bytes.
        let s = unsafe { (a as *const sockaddr_in6).read_unaligned() };
        let whole = u128::from_be_bytes(s.sin6_addr.s6_addr);
        let (hi, lo) = ((whole >> 64) as u64, whole as u64);
        // Unwrap IPv4-mapped IPv6 (`::ffff:a.b.c.d`) to IPv4 wire representation when connecting/sending.
        if hi == 0 && (lo >> 32) == 0xffff {
            let v4 = (lo & 0xffff_ffff) as u32;
            return Ok(NetAddr {
                v6: false,
                hi: u64::from(v4) << 32,
                lo: 0,
                port: u16::from_be(s.sin6_port),
            });
        }
        Ok(NetAddr {
            v6: true,
            hi,
            lo,
            port: u16::from_be(s.sin6_port),
        })
    } else {
        Err(EAFNOSUPPORT)
    }
}

unsafe fn write_addr(domain: i32, addr: NetAddr, a: *mut u8, max_len: u32, actual_len: *mut u32) {
    let use_v6 = domain == AF_INET6 || addr.v6;
    if use_v6 {
        let s = sockaddr_in6 {
            sin6_family: AF_INET6 as u16,
            sin6_port: addr.port.to_be(),
            sin6_flowinfo: 0,
            sin6_addr: in6_addr { s6_addr: addr.v6_bytes() },
            sin6_scope_id: 0,
        };
        let size = core::mem::size_of::<sockaddr_in6>();
        if !a.is_null() && max_len > 0 {
            let n = (max_len as usize).min(size);
            // SAFETY: caller's output buffer of `max_len` bytes.
            unsafe { core::ptr::copy_nonoverlapping(&raw const s as *const u8, a, n) };
        }
        if !actual_len.is_null() {
            // SAFETY: caller's length pointer.
            unsafe { actual_len.write(size as u32) };
        }
    } else {
        let s = sockaddr_in {
            sin_family: AF_INET as u16,
            sin_port: addr.port.to_be(),
            sin_addr: in_addr { s_addr: u32::from_ne_bytes(addr.v4_be_bytes()) },
        };
        let size = core::mem::size_of::<sockaddr_in>();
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
}

fn ensure_udp_open(s: &mut Socket, bind: NetAddr) -> Result<(), i32> {
    let State::Udp { sock, local, .. } = &mut s.state else {
        return Err(EINVAL);
    };
    if sock.is_some() {
        return Ok(());
    }
    let cap = tcp_cap()?;
    let note = net_note_cap()?;
    let opened = UdpSocket::open_v2_on(cap, bind.to_tcp(), DEFAULT_RING_BITS, note, UDP_READY_BIT)
        .map_err(udp_failure)?;
    *local = NetAddr::from_udp(&opened.bound_addr());
    *sock = Some(opened);
    Ok(())
}

pub unsafe fn bind(fd: i32, a: *const u8, len: u32) -> Result<(), i32> {
    // SAFETY: forwarded to `parse_addr`.
    let p = unsafe { parse_addr(a, len)? };
    with_sock(&socket_of(fd)?, |s| {
        if s.domain == AF_INET && p.v6 {
            return Err(EAFNOSUPPORT);
        }
        match &mut s.state {
            State::TcpNew { bind } => {
                *bind = Some(p);
                Ok(())
            }
            State::Udp { sock, .. } => {
                if sock.is_some() {
                    return Err(EINVAL);
                }
                ensure_udp_open(s, p)
            }
            _ => Err(EINVAL),
        }
    })
}

pub fn listen(fd: i32) -> Result<(), i32> {
    let f = socket_of(fd)?;
    with_sock(&f, |s| {
        let State::TcpNew { bind } = s.state else {
            return Err(EINVAL);
        };
        let req = bind.unwrap_or(NetAddr {
            v6: s.domain == AF_INET6,
            hi: 0,
            lo: 0,
            port: 0,
        });
        let (listener, local) = match with_tcp(|t| t.listen_v2(req.to_tcp()).map_err(failure)) {
            Ok((id, loc)) => (id, NetAddr::from_tcp(&loc)),
            Err(EACCES) if req.is_unspecified() && req.port == 0 => {
                let (id, port) = with_tcp(|t| t.listen().map_err(failure))?;
                (
                    id,
                    NetAddr {
                        v6: s.domain == AF_INET6,
                        hi: 0,
                        lo: 0,
                        port,
                    },
                )
            }
            Err(e) => return Err(e),
        };
        s.state = State::TcpListening {
            listener,
            local,
            accepted: None,
        };
        Ok(())
    })
}

pub unsafe fn accept(fd: i32, a: *mut u8, len: *mut u32, flags: i32) -> Result<i32, i32> {
    let f = socket_of(fd)?;
    let nb_child = (flags & SOCK_NONBLOCK) != 0;
    let ce_child = (flags & SOCK_CLOEXEC) != 0;
    let mut until = None;
    loop {
        let epoch = EPOCH.load(Ordering::Acquire);
        let (domain, got, nonblocking, timeout) = with_sock(&f, |s| {
            let State::TcpListening {
                listener, accepted, ..
            } = &mut s.state
            else {
                return Err(EINVAL);
            };
            let stream = if let Some(st) = accepted.take() {
                Some(st)
            } else {
                with_tcp(|t| t.accept(*listener).map_err(failure))?
            };
            Ok((s.domain, stream, s.nonblocking, s.read_timeout))
        })?;
        if let Some(stream) = got {
            let local = stream
                .local_addr
                .as_ref()
                .map(NetAddr::from_tcp)
                .unwrap_or(NetAddr {
                    v6: domain == AF_INET6,
                    hi: 0,
                    lo: 0,
                    port: 0,
                });
            let peer = stream
                .peer_addr
                .as_ref()
                .map(NetAddr::from_tcp)
                .or_else(|| {
                    stream.peer.as_ref().map(|e| NetAddr {
                        v6: false,
                        hi: u64::from(e.address) << 32,
                        lo: 0,
                        port: e.port,
                    })
                })
                .unwrap_or_default();
            if !a.is_null() && !len.is_null() {
                // SAFETY: caller's output buffer and length pointer.
                let max = unsafe { *len };
                unsafe { write_addr(domain, peer, a, max, len) };
            }
            return fs::add(
                Obj::Socket(Socket {
                    domain,
                    sock_type: SOCK_STREAM,
                    state: State::TcpConnected {
                        s: stream,
                        local,
                        peer,
                        read_shut: false,
                    },
                    nonblocking: nb_child,
                    read_timeout: 0,
                    write_timeout: 0,
                    peeked: Vec::new(),
                    opts: SockOpts::default(),
                    pending_error: 0,
                    error_reported: false,
                }),
                ce_child,
            );
        }
        if nonblocking {
            return Err(EAGAIN);
        }
        let d = *until.get_or_insert_with(|| deadline(timeout));
        block_net(epoch, d);
        if d != 0 && threads::now() >= d {
            return Err(EAGAIN);
        }
    }
}

fn poll_connect_progress(s: &mut Socket) -> Result<bool, i32> {
    let State::TcpConnecting {
        s: stream,
        local,
        peer,
    } = &mut s.state
    else {
        return Ok(true);
    };
    let (established, loc, rem, err_reason) = with_tcp(|t| t.conn_state(stream).map_err(failure))?;
    *local = NetAddr::from_tcp(&loc);
    if rem.port != 0 {
        *peer = NetAddr::from_tcp(&rem);
    }
    if err_reason != 0 {
        let err = reason(err_reason);
        s.pending_error = err;
        s.error_reported = false;
        let loc_copy = *local;
        let rem_copy = *peer;
        let State::TcpConnecting { s: st, .. } = core::mem::replace(&mut s.state, State::Done)
        else {
            return Err(err);
        };
        s.state = State::TcpConnected {
            s: st,
            local: loc_copy,
            peer: rem_copy,
            read_shut: false,
        };
        return Err(err);
    }
    if established {
        let loc_copy = *local;
        let rem_copy = *peer;
        let opts = s.opts.to_tcp_options_v2();
        let State::TcpConnecting { s: st, .. } = core::mem::replace(&mut s.state, State::Done)
        else {
            return Ok(true);
        };
        let _ = with_tcp(|t| t.set_options_v2(&st, opts).map_err(failure));
        s.state = State::TcpConnected {
            s: st,
            local: loc_copy,
            peer: rem_copy,
            read_shut: false,
        };
        return Ok(true);
    }
    // The stack signals once when the connection is made, or ends.
    Ok(false)
}

pub unsafe fn connect(fd: i32, a: *const u8, len: u32) -> Result<(), i32> {
    // SAFETY: forwarded to `parse_addr`.
    let p = unsafe { parse_addr(a, len)? };
    let f = socket_of(fd)?;
    let (is_udp, nonblocking, timeout) = with_sock(&f, |s| {
        if s.domain == AF_INET && p.v6 {
            return Err(EAFNOSUPPORT);
        }
        match &mut s.state {
            State::Udp { .. } => {
                let default_bind = NetAddr {
                    v6: s.domain == AF_INET6,
                    hi: 0,
                    lo: 0,
                    port: 0,
                };
                ensure_udp_open(s, default_bind)?;
                if let State::Udp { peer, .. } = &mut s.state {
                    *peer = Some(p);
                }
                Ok((true, s.nonblocking, s.write_timeout))
            }
            State::TcpNew { .. } => {
                let stream = with_tcp(|t| t.connect_v2(p.to_tcp()).map_err(failure))?;
                let local = stream
                    .local_addr
                    .as_ref()
                    .map(NetAddr::from_tcp)
                    .unwrap_or_default();
                let peer = stream
                    .peer_addr
                    .as_ref()
                    .map(NetAddr::from_tcp)
                    .unwrap_or(p);
                s.state = State::TcpConnecting {
                    s: stream,
                    local,
                    peer,
                };
                Ok((false, s.nonblocking, s.write_timeout))
            }
            State::TcpConnecting { .. } => Err(EALREADY),
            State::TcpConnected { .. } => Err(EISCONN),
            _ => Err(EINVAL),
        }
    })?;
    if is_udp {
        return Ok(());
    }
    if nonblocking {
        return with_sock(&f, |s| match poll_connect_progress(s) {
            Ok(true) => Ok(()),
            Ok(false) => Err(EINPROGRESS),
            Err(e) => Err(e),
        });
    }
    let until = deadline(timeout);
    loop {
        let epoch = EPOCH.load(Ordering::Acquire);
        let done = with_sock(&f, poll_connect_progress)?;
        if done {
            return Ok(());
        }
        block_net(epoch, until);
        if until != 0 && threads::now() >= until {
            return Err(ETIMEDOUT);
        }
    }
}

/// What a caller may ask of one send or receive; anything else is refused
/// rather than passed over.
const MSG_KNOWN: i32 = MSG_PEEK | MSG_DONTWAIT | MSG_WAITALL | MSG_NOSIGNAL;

/// Receive into `out`. With `MSG_WAITALL`, a connection's read goes on until
/// `out` is full, the peer closes, or it fails with nothing received. Answers how
/// much was received, and whether a datagram had more than `out` holds.
pub unsafe fn recvfrom(
    fd: i32,
    out: &mut [u8],
    flags: i32,
    src_addr: *mut u8,
    src_len: *mut u32,
) -> Result<(usize, bool), i32> {
    if flags & !MSG_KNOWN != 0 {
        return Err(EOPNOTSUPP);
    }
    // SAFETY: the caller's address buffer and length pointer.
    let (mut done, cut) = unsafe { recv_once(fd, out, flags, src_addr, src_len)? };
    let all = flags & MSG_WAITALL != 0
        && flags & (MSG_PEEK | MSG_DONTWAIT) == 0
        && with_sock(&socket_of(fd)?, |s| Ok(s.sock_type == SOCK_STREAM && !s.nonblocking))?;
    while all && done != 0 && done < out.len() {
        // SAFETY: no address is asked for.
        match unsafe { recv_once(fd, &mut out[done..], flags, core::ptr::null_mut(), core::ptr::null_mut()) } {
            Ok((0, _)) | Err(_) => break,
            Ok((n, _)) => done += n,
        }
    }
    Ok((done, cut))
}

unsafe fn recv_once(
    fd: i32,
    out: &mut [u8],
    flags: i32,
    src_addr: *mut u8,
    src_len: *mut u32,
) -> Result<(usize, bool), i32> {
    let f = socket_of(fd)?;
    let mut until = None;
    loop {
        let epoch = EPOCH.load(Ordering::Acquire);
        enum RecvStep {
            Done(usize, bool, i32, Option<NetAddr>),
            Retry,
            Sleep,
        }
        let step = with_sock(&f, |s| {
            let domain = s.domain;
            let nonblocking = s.nonblocking || (flags & MSG_DONTWAIT) != 0;
            let timeout = s.read_timeout;
            if matches!(s.state, State::TcpConnecting { .. }) {
                if !poll_connect_progress(s)? {
                    if nonblocking {
                        return Err(EAGAIN);
                    }
                    if until.is_none() {
                        until = Some(deadline(timeout));
                    }
                    return Ok(RecvStep::Sleep);
                }
            }
            match &mut s.state {
                State::TcpConnected {
                    s: stream,
                    peer,
                    read_shut,
                    ..
                } => {
                    if !s.peeked.is_empty() {
                        let n = s.peeked.len().min(out.len());
                        out[..n].copy_from_slice(&s.peeked[..n]);
                        if flags & MSG_PEEK == 0 {
                            s.peeked.drain(..n);
                        }
                        return Ok(RecvStep::Done(n, false, domain, Some(*peer)));
                    }
                    if *read_shut || out.is_empty() {
                        return Ok(RecvStep::Done(0, false, domain, Some(*peer)));
                    }
                    match stream.read(out) {
                        Ok(Read::Bytes(n)) => {
                            if flags & MSG_PEEK != 0 {
                                s.peeked.extend_from_slice(&out[..n]);
                            }
                            Ok(RecvStep::Done(n, false, domain, Some(*peer)))
                        }
                        Ok(Read::Closed(0)) => Ok(RecvStep::Done(0, false, domain, Some(*peer))),
                        Ok(Read::Closed(r)) => Err(reason(r)),
                        Err(_) => Err(EIO),
                        Ok(Read::Empty) if nonblocking => Err(EAGAIN),
                        Ok(Read::Empty) => {
                            if until.is_none() {
                                until = Some(deadline(timeout));
                            }
                            Ok(if stream.sleep_read() {
                                RecvStep::Sleep
                            } else {
                                RecvStep::Retry
                            })
                        }
                    }
                }
                State::Udp { sock, peeked, .. } => {
                    if let Some((data, from)) = peeked.as_ref() {
                        let n = data.len().min(out.len());
                        out[..n].copy_from_slice(&data[..n]);
                        let (from, cut) = (*from, n < data.len());
                        if flags & MSG_PEEK == 0 {
                            *peeked = None;
                        }
                        return Ok(RecvStep::Done(n, cut, domain, Some(from)));
                    }
                    let Some(u) = sock.as_mut() else {
                        return Err(if nonblocking { EAGAIN } else { EINVAL });
                    };
                    let mut tmp = [0u8; udp::MAX_DATAGRAM];
                    match u.recv_from_v2(&mut tmp) {
                        Ok((n, from)) => {
                            let from = NetAddr::from_udp(&from);
                            let keep = n.min(out.len());
                            out[..keep].copy_from_slice(&tmp[..keep]);
                            if flags & MSG_PEEK != 0 {
                                *peeked = Some((tmp[..n].to_vec(), from));
                            }
                            Ok(RecvStep::Done(keep, keep < n, domain, Some(from)))
                        }
                        Err(UdpFailure::Refused(UdpError::WouldBlock)) if nonblocking => {
                            Err(EAGAIN)
                        }
                        Err(UdpFailure::Refused(UdpError::WouldBlock)) => {
                            if until.is_none() {
                                until = Some(deadline(timeout));
                            }
                            Ok(if u.sleep_read() {
                                RecvStep::Sleep
                            } else {
                                RecvStep::Retry
                            })
                        }
                        Err(e) => Err(udp_failure(e)),
                    }
                }
                _ => Err(ENOTCONN),
            }
        })?;
        match step {
            RecvStep::Retry => continue,
            RecvStep::Done(n, cut, domain, from) => {
                if let Some(addr) = from
                    && !src_addr.is_null()
                    && !src_len.is_null()
                {
                    // SAFETY: caller's output buffer and length pointer.
                    let max = unsafe { *src_len };
                    unsafe { write_addr(domain, addr, src_addr, max, src_len) };
                }
                return Ok((n, cut));
            }
            RecvStep::Sleep => {
                let d = until.unwrap_or(0);
                block_net(epoch, d);
                if d != 0 && threads::now() >= d {
                    return Err(EAGAIN);
                }
            }
        }
    }
}

pub fn recv(fd: i32, out: &mut [u8], flags: i32) -> Result<usize, i32> {
    // SAFETY: null address pointers are explicitly guarded in `recvfrom`.
    unsafe { recvfrom(fd, out, flags, core::ptr::null_mut(), core::ptr::null_mut()).map(|(n, _)| n) }
}

pub fn send(fd: i32, bytes: &[u8]) -> Result<usize, i32> {
    // SAFETY: null destination address is valid for connected sockets.
    unsafe { sendto(fd, bytes, 0, core::ptr::null(), 0) }
}

pub unsafe fn sendto(
    fd: i32,
    bytes: &[u8],
    flags: i32,
    dest: *const u8,
    dest_len: u32,
) -> Result<usize, i32> {
    if flags & !MSG_KNOWN != 0 {
        return Err(EOPNOTSUPP);
    }
    let explicit = if !dest.is_null() && dest_len > 0 {
        // SAFETY: caller's destination sockaddr buffer.
        Some(unsafe { parse_addr(dest, dest_len)? })
    } else {
        None
    };
    let f = socket_of(fd)?;
    let mut until = None;
    loop {
        let epoch = EPOCH.load(Ordering::Acquire);
        let r = with_sock(&f, |s| {
            let nonblocking = s.nonblocking || (flags & MSG_DONTWAIT) != 0;
            let timeout = s.write_timeout;
            if matches!(s.state, State::TcpConnecting { .. }) {
                if !poll_connect_progress(s)? {
                    if nonblocking {
                        return Err(EAGAIN);
                    }
                    if until.is_none() {
                        until = Some(deadline(timeout));
                    }
                    return Ok(None);
                }
            }
            match &mut s.state {
                State::TcpConnected { s: stream, .. } => {
                    if bytes.is_empty() {
                        return Ok(Some(0));
                    }
                    match stream.write(bytes) {
                        Ok(0) if nonblocking => Err(EAGAIN),
                        Ok(0) => {
                            if until.is_none() {
                                until = Some(deadline(timeout));
                            }
                            Ok(if stream.sleep_write() {
                                None
                            } else {
                                Some(usize::MAX)
                            })
                        }
                        Ok(n) => Ok(Some(n)),
                        Err(Reason::Finished) => Err(EPIPE),
                        Err(r) => Err(reason(r.raw())),
                    }
                }
                State::Udp { .. } => {
                    let target = match explicit {
                        Some(a) => a,
                        None => match &s.state {
                            State::Udp { peer: Some(p), .. } => *p,
                            _ => return Err(EDESTADDRREQ),
                        },
                    };
                    if s.domain == AF_INET && target.v6 {
                        return Err(EAFNOSUPPORT);
                    }
                    let default_bind = NetAddr {
                        v6: s.domain == AF_INET6,
                        hi: 0,
                        lo: 0,
                        port: 0,
                    };
                    ensure_udp_open(s, default_bind)?;
                    let State::Udp { sock: Some(u), .. } = &mut s.state else {
                        return Err(EIO);
                    };
                    let n = u.send_to_v2(target.to_udp(), bytes).map_err(udp_failure)?;
                    Ok(Some(n))
                }
                _ => Err(ENOTCONN),
            }
        })?;
        match r {
            Some(usize::MAX) => continue,
            Some(n) => return Ok(n),
            None => {
                let d = until.unwrap_or(0);
                block_net(epoch, d);
                if d != 0 && threads::now() >= d {
                    return Err(EAGAIN);
                }
            }
        }
    }
}

pub fn shutdown(fd: i32, how: i32) -> Result<(), i32> {
    with_sock(&socket_of(fd)?, |s| {
        let State::TcpConnected {
            s: stream,
            read_shut,
            ..
        } = &mut s.state
        else {
            return Err(ENOTCONN);
        };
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

pub unsafe fn sockname(
    fd: i32,
    a: *mut u8,
    max_len: u32,
    actual_len: *mut u32,
    of_peer: bool,
) -> Result<(), i32> {
    let (domain, addr) = with_sock(&socket_of(fd)?, |s| {
        let domain = s.domain;
        match (&mut s.state, of_peer) {
            (
                State::TcpConnected {
                    s: stream,
                    local,
                    peer,
                    ..
                },
                true,
            )
            | (
                State::TcpConnecting {
                    s: stream,
                    local,
                    peer,
                },
                true,
            ) => {
                if peer.port == 0 {
                    if let Ok((_, loc, rem, _)) =
                        with_tcp(|t| t.conn_state(stream).map_err(failure))
                    {
                        *local = NetAddr::from_tcp(&loc);
                        *peer = NetAddr::from_tcp(&rem);
                    }
                }
                Ok((domain, *peer))
            }
            (State::Udp { peer: Some(p), .. }, true) => Ok((domain, *p)),
            (_, true) => Err(ENOTCONN),
            (State::TcpListening { local, .. }, false) => Ok((domain, *local)),
            (
                State::TcpConnected {
                    s: stream,
                    local,
                    peer,
                    ..
                },
                false,
            )
            | (
                State::TcpConnecting {
                    s: stream,
                    local,
                    peer,
                },
                false,
            ) => {
                if local.port == 0 {
                    if let Ok((_, loc, rem, _)) =
                        with_tcp(|t| t.conn_state(stream).map_err(failure))
                    {
                        *local = NetAddr::from_tcp(&loc);
                        if rem.port != 0 {
                            *peer = NetAddr::from_tcp(&rem);
                        }
                    }
                }
                Ok((domain, *local))
            }
            (State::TcpNew { bind }, false) => Ok((
                domain,
                bind.unwrap_or(NetAddr {
                    v6: domain == AF_INET6,
                    hi: 0,
                    lo: 0,
                    port: 0,
                }),
            )),
            (State::Udp { sock, local, .. }, false) => {
                if let Some(u) = sock.as_mut() {
                    if let Ok(live) = u.local_addr() {
                        *local = NetAddr::from_udp(&live);
                    }
                }
                Ok((domain, *local))
            }
            (State::Done, false) => Ok((
                domain,
                NetAddr {
                    v6: domain == AF_INET6,
                    hi: 0,
                    lo: 0,
                    port: 0,
                },
            )),
        }
    })?;
    // SAFETY: caller's output buffer and length pointer.
    unsafe { write_addr(domain, addr, a, max_len, actual_len) };
    Ok(())
}

fn ns_of(t: timeval) -> u64 {
    (t.tv_sec.max(0) as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add((t.tv_usec.max(0) as u64).saturating_mul(1000))
}

pub unsafe fn setsockopt(
    fd: i32,
    level: i32,
    name: i32,
    v: *const u8,
    len: u32,
) -> Result<(), i32> {
    let read_i32 = || {
        if v.is_null() || (len as usize) < 4 {
            return Err(EINVAL);
        }
        // SAFETY: caller's `int` buffer.
        Ok(unsafe { (v as *const i32).read_unaligned() })
    };
    let read_tv = || {
        if v.is_null() || (len as usize) < core::mem::size_of::<timeval>() {
            return Err(EINVAL);
        }
        // SAFETY: caller's `timeval` buffer.
        Ok(ns_of(unsafe { (v as *const timeval).read_unaligned() }))
    };
    with_sock(&socket_of(fd)?, |s| {
        let mut push_tcp_opts = false;
        match (level, name) {
            (SOL_SOCKET, SO_RCVTIMEO) => s.read_timeout = read_tv()?,
            (SOL_SOCKET, SO_SNDTIMEO) => s.write_timeout = read_tv()?,
            (SOL_SOCKET, SO_REUSEADDR) => {
                s.opts.reuseaddr = read_i32()? != 0;
                push_tcp_opts = true;
            }
            (SOL_SOCKET, SO_KEEPALIVE) => {
                s.opts.keepalive = read_i32()? != 0;
                push_tcp_opts = true;
            }
            (SOL_SOCKET, SO_LINGER) => {
                if v.is_null() || (len as usize) < core::mem::size_of::<linger>() {
                    return Err(EINVAL);
                }
                // SAFETY: caller's `linger` buffer.
                s.opts.linger = unsafe { (v as *const linger).read_unaligned() };
                push_tcp_opts = true;
            }
            (SOL_SOCKET, SO_SNDBUF) => {
                let sz = read_i32()?;
                if sz <= 0 {
                    return Err(EINVAL);
                }
                s.opts.sndbuf_bytes = sz as u32;
                push_tcp_opts = true;
            }
            (SOL_SOCKET, SO_RCVBUF) => {
                let sz = read_i32()?;
                if sz <= 0 {
                    return Err(EINVAL);
                }
                s.opts.rcvbuf_bytes = sz as u32;
                push_tcp_opts = true;
            }
            (IPPROTO_TCP, TCP_NODELAY) => {
                s.opts.nodelay = read_i32()? != 0;
                push_tcp_opts = true;
            }
            (IPPROTO_TCP, TCP_KEEPIDLE) => {
                let sec = read_i32()?;
                if sec <= 0 {
                    return Err(EINVAL);
                }
                s.opts.keepidle_s = sec as u32;
                push_tcp_opts = true;
            }
            (IPPROTO_TCP, TCP_KEEPINTVL) => {
                let sec = read_i32()?;
                if sec <= 0 {
                    return Err(EINVAL);
                }
                s.opts.keepintvl_s = sec as u32;
                push_tcp_opts = true;
            }
            (IPPROTO_TCP, TCP_KEEPCNT) => {
                let cnt = read_i32()?;
                if cnt <= 0 {
                    return Err(EINVAL);
                }
                s.opts.keepcnt = cnt as u32;
                push_tcp_opts = true;
            }
            (IPPROTO_IP, IP_TTL) | (IPPROTO_IPV6, IPV6_UNICAST_HOPS) => {
                let t = read_i32()?;
                if !(1..=255).contains(&t) {
                    return Err(EINVAL);
                }
                s.opts.ttl = t as u32;
                push_tcp_opts = true;
            }
            (IPPROTO_IPV6, IPV6_V6ONLY) => {
                if s.domain != AF_INET6 {
                    return Err(ENOPROTOOPT);
                }
                s.opts.only_v6 = read_i32()? != 0;
                push_tcp_opts = true;
            }
            _ => return Err(ENOPROTOOPT),
        }
        if push_tcp_opts {
            let tcp_v2 = s.opts.to_tcp_options_v2();
            let udp_o = s.opts.to_udp_options();
            match &mut s.state {
                State::TcpConnected { s: stream, .. } | State::TcpConnecting { s: stream, .. } => {
                    let _ = with_tcp(|t| t.set_options_v2(stream, tcp_v2).map_err(failure));
                }
                State::Udp { sock: Some(u), .. } => {
                    let _ = u.set_options(udp_o);
                }
                _ => {}
            }
        }
        Ok(())
    })
}

pub unsafe fn getsockopt(
    fd: i32,
    level: i32,
    name: i32,
    v: *mut u8,
    len: *mut u32,
) -> Result<(), i32> {
    if v.is_null() || len.is_null() {
        return Err(EFAULT);
    }
    enum Val {
        Int(i32),
        Time(u64),
        Ling(linger),
    }
    let val = with_sock(&socket_of(fd)?, |s| match (level, name) {
        (SOL_SOCKET, SO_RCVTIMEO) => Ok(Val::Time(s.read_timeout)),
        (SOL_SOCKET, SO_SNDTIMEO) => Ok(Val::Time(s.write_timeout)),
        (SOL_SOCKET, SO_TYPE) => Ok(Val::Int(s.sock_type)),
        (SOL_SOCKET, SO_DOMAIN) => Ok(Val::Int(s.domain)),
        (SOL_SOCKET, SO_PROTOCOL) => Ok(Val::Int(if s.sock_type == SOCK_STREAM { IPPROTO_TCP } else { IPPROTO_UDP })),
        (SOL_SOCKET, SO_ACCEPTCONN) => Ok(Val::Int(i32::from(matches!(s.state, State::TcpListening { .. })))),
        (SOL_SOCKET, SO_SNDBUF) => Ok(Val::Int(s.opts.sndbuf_bytes as i32)),
        (SOL_SOCKET, SO_RCVBUF) => Ok(Val::Int(s.opts.rcvbuf_bytes as i32)),
        (SOL_SOCKET, SO_ERROR) => {
            if matches!(s.state, State::TcpConnecting { .. }) {
                let _ = poll_connect_progress(s);
            }
            let err = if s.pending_error != 0 {
                core::mem::take(&mut s.pending_error)
            } else if !s.error_reported {
                if let State::TcpConnected { s: stream, .. } = &s.state {
                    let e = stream.failed().map_or(0, |r| reason(r.raw()));
                    if e != 0 {
                        s.error_reported = true;
                    }
                    e
                } else {
                    0
                }
            } else {
                0
            };
            Ok(Val::Int(err))
        }
        (SOL_SOCKET, SO_REUSEADDR) => Ok(Val::Int(i32::from(s.opts.reuseaddr))),
        (SOL_SOCKET, SO_KEEPALIVE) => Ok(Val::Int(i32::from(s.opts.keepalive))),
        (SOL_SOCKET, SO_LINGER) => Ok(Val::Ling(s.opts.linger)),
        (IPPROTO_TCP, TCP_NODELAY) => Ok(Val::Int(i32::from(s.opts.nodelay))),
        (IPPROTO_TCP, TCP_KEEPIDLE) => Ok(Val::Int(s.opts.keepidle_s as i32)),
        (IPPROTO_TCP, TCP_KEEPINTVL) => Ok(Val::Int(s.opts.keepintvl_s as i32)),
        (IPPROTO_TCP, TCP_KEEPCNT) => Ok(Val::Int(s.opts.keepcnt as i32)),
        (IPPROTO_IP, IP_TTL) | (IPPROTO_IPV6, IPV6_UNICAST_HOPS) => Ok(Val::Int(s.opts.ttl as i32)),
        (IPPROTO_IPV6, IPV6_V6ONLY) => {
            if s.domain != AF_INET6 {
                return Err(ENOPROTOOPT);
            }
            Ok(Val::Int(i32::from(s.opts.only_v6)))
        }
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
                if (*len as usize) < core::mem::size_of::<timeval>() {
                    return Err(EINVAL);
                }
                let tv = timeval {
                    tv_sec: (t / 1_000_000_000) as i64,
                    tv_usec: ((t % 1_000_000_000) / 1000) as i64,
                };
                (v as *mut timeval).write_unaligned(tv);
                *len = core::mem::size_of::<timeval>() as u32;
            }
            Val::Ling(l) => {
                if (*len as usize) < core::mem::size_of::<linger>() {
                    return Err(EINVAL);
                }
                (v as *mut linger).write_unaligned(l);
                *len = core::mem::size_of::<linger>() as u32;
            }
        }
    }
    Ok(())
}

/// Only `FIONBIO` on a socket is permitted; any other request is
/// refused, as is any descriptor that is not one.
pub unsafe fn ioctl(fd: i32, request: u64, arg: *mut u8) -> Result<i32, i32> {
    let f = fs::get(fd)?;
    if request != FIONBIO {
        return Err(ENOTTY);
    }
    let mut o = f.lock();
    let Obj::Socket(s) = &mut *o else {
        return Err(ENOTTY);
    };
    if arg.is_null() {
        return Err(EFAULT);
    }
    // SAFETY: caller's `int *` for `FIONBIO`.
    let on = unsafe { (arg as *const i32).read_unaligned() } != 0;
    s.nonblocking = on;
    Ok(0)
}

/// Check readiness of one fd for `poll()`, returning `(revents, is_net_socket)`.
fn check_poll_fd(fd: i32, events: i16) -> (i16, bool) {
    if fd < 0 {
        return (0, false);
    }
    let Ok(f) = fs::get(fd) else {
        return (POLLNVAL, false);
    };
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
            (rev, false)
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
            (rev, false)
        }
        Obj::Socket(s) => {
            let rev = match &mut s.state {
                State::TcpConnecting { .. } => match poll_connect_progress(s) {
                    Ok(true) => events & POLLOUT,
                    Ok(false) => 0,
                    Err(_) => (events & POLLOUT) | POLLERR | POLLHUP,
                },
                State::TcpConnected {
                    s: stream,
                    read_shut,
                    ..
                } => {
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
                State::TcpListening {
                    listener, accepted, ..
                } => {
                    if events & POLLIN != 0 {
                        if accepted.is_some() {
                            POLLIN
                        } else if with_tcp(|t| Ok(t.accept_ready())).unwrap_or(false) {
                            if let Ok(Some(st)) = with_tcp(|t| t.accept(*listener).map_err(failure))
                            {
                                *accepted = Some(st);
                                POLLIN
                            } else {
                                0
                            }
                        } else {
                            0
                        }
                    } else {
                        0
                    }
                }
                State::Udp { sock, peeked, .. } => {
                    let mut rev = 0;
                    if events & POLLIN != 0 {
                        if peeked.is_some() {
                            rev |= POLLIN;
                        } else if let Some(u) = sock.as_mut() {
                            if !u.sleep_read() {
                                rev |= POLLIN;
                            }
                        }
                    }
                    if events & POLLOUT != 0 {
                        rev |= POLLOUT;
                    }
                    rev
                }
                State::Done => POLLHUP,
                State::TcpNew { .. } => 0,
            };
            (rev, true)
        }
        Obj::File { .. } | Obj::Dir { .. } | Obj::Names { .. } => {
            (events & (POLLIN | POLLOUT), false)
        }
        Obj::LoaderFrame { .. } => (events & POLLIN, false),
        Obj::ProcessPipe { end, .. } => end.poll(events),
        Obj::Log | Obj::Sink => (events & POLLOUT, false),
        Obj::Empty => (events & POLLIN, false),
    }
}

pub fn poll(fds: &mut [pollfd], timeout_ns: i64) -> Result<i32, i32> {
    let end = if timeout_ns < 0 {
        0u64
    } else if timeout_ns == 0 {
        1u64
    } else {
        threads::now().saturating_add(timeout_ns as u64)
    };
    // Empty `fds` with positive timeout sleeps directly without waking on unrelated sockets (0% CPU).
    if fds.is_empty() {
        if timeout_ns == 0 {
            return Ok(0);
        }
        if end > 1 {
            loop {
                let now = threads::now();
                if now >= end {
                    return Ok(0);
                }
                let epoch = EPOCH.load(Ordering::Acquire);
                let _ =
                    threads::futex_wait(EPOCH.as_ptr() as usize, epoch, Some((end - now).max(1)));
            }
        }
    }
    let _poller = Poller::new();
    loop {
        let epoch = EPOCH.load(Ordering::Acquire);
        let mut ready = 0i32;
        let mut has_net = false;
        for p in fds.iter_mut() {
            let (rev, is_net) = check_poll_fd(p.fd, p.events);
            p.revents = rev;
            if is_net {
                has_net = true;
            }
            if rev != 0 {
                ready += 1;
            }
        }
        if ready > 0 || timeout_ns == 0 {
            return Ok(ready);
        }
        if end > 1 && threads::now() >= end {
            return Ok(0);
        }
        if has_net && existing_net_note().is_some() {
            block_net(epoch, if end > 1 { end } else { 0 });
        } else {
            let left = if end > 1 {
                Some(end.saturating_sub(threads::now()).max(1))
            } else {
                None
            };
            let _ = threads::futex_wait(EPOCH.as_ptr() as usize, epoch, left);
        }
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
    let mut buf = [SilicaDnsAddrAbi::default(); 16];
    let want = out_addrs_be.len().min(buf.len());
    let n = dns_lookup_v2(hostname, AF_INET, &mut buf[..want])?;
    let mut k = 0;
    for a in &buf[..n] {
        if a.v6 == 0 && k < out_addrs_be.len() {
            out_addrs_be[k] = u32::from_ne_bytes([a.addr[0], a.addr[1], a.addr[2], a.addr[3]]);
            k += 1;
        }
    }
    Ok(k)
}

/// Dual-stack IPv4+IPv6 DNS lookup (`AF_INET`, `AF_INET6`, or `AF_UNSPEC`).
pub fn dns_lookup_v2(
    hostname: &str,
    family: i32,
    out_addrs: &mut [SilicaDnsAddrAbi],
) -> Result<usize, i32> {
    let cap = dns_cap()?;
    let hostname = hostname.strip_suffix('.').unwrap_or(hostname);
    let kind = match family {
        AF_INET => QueryKind::A,
        AF_INET6 => QueryKind::Aaaa,
        AF_UNSPEC => QueryKind::Both,
        _ => return Err(EAFNOSUPPORT),
    };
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
    let qid = match client.query_v2(hostname, kind, ready_handle) {
        Ok(r) => r.query_id,
        Err(e) => {
            // SAFETY: query failed before stack could signal `note`.
            unsafe { note.destroy() };
            return Err(dns_error(e));
        }
    };
    let result = loop {
        match client.poll_v2(qid) {
            Ok(r) => {
                let mut n = 0;
                for (dst, ip) in out_addrs.iter_mut().zip(r.addrs.iter()) {
                    let mut entry = SilicaDnsAddrAbi::default();
                    if ip.v6 {
                        entry.v6 = 1;
                        entry.addr[..8].copy_from_slice(&ip.hi.to_be_bytes());
                        entry.addr[8..].copy_from_slice(&ip.lo.to_be_bytes());
                    } else {
                        entry.v6 = 0;
                        let v4 = ((ip.hi >> 32) as u32).to_be_bytes();
                        entry.addr[..4].copy_from_slice(&v4);
                    }
                    *dst = entry;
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
    // SAFETY: query completed (`poll_v2` freed its slot), so nothing signals `note`.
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
