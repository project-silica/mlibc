//! Native Silica capability, IPC, shared-frame, and child-process bridge for
//! `amd64-projectsilica-silica` Rust `std` / C++20 programs.
//!
//! All calls share the single `silica_rt` runtime initialized by `silica-sysdeps`
//! (one Untyped allocator, one CapSpace bitmap, one VA allocator, one per-thread
//! IPC buffer), so native `std` applications (such as `silica-media-decoder` and
//! `servo`) can use generated `silica-protocols` clients/servers, lend/map `Frame`s,
//! wait on `Notification`s, and spawn isolated children via `silica_proc::spawn`
//! without linking a second conflicting `silica_rt`.

use libc::*;
use crate::sync::Lock;
use crate::command::{Command, DirGrant, Given, Start};
use crate::command_record::{Access, outermost};
use crate::process_pipe::{self, Session};
pub use crate::process_pipe::Relays;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use crate::threads;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicPtr, AtomicUsize, Ordering};
use silica_idl_rt::{CapList, MAX_CAPS, MAX_MESSAGE, Transport, TransportError};
use silica_proc::{Child, Grant, Parent, Prepared, Program, SpawnError};
use silica_rt::ProcessInfo;
use silica_rt::ipc::{Channel, Handle, free_slot, release_slot};
use silica_rt::mem::{Lent, Memory, Object};
use silica_rt::slots;
use silica_rt::sys::{self, Cap, MsgInfo, ObjectType, Rights, Wait};

static PROCESS_INFO: AtomicPtr<ProcessInfo> = AtomicPtr::new(core::ptr::null_mut());
static SPAWN_SCRATCH: AtomicUsize = AtomicUsize::new(0);
static SPAWN_LOCK: Lock<()> = Lock::new(());

/// Why a program was not started, as an error number: the kernel's own, and
/// one each for an image that is no program and for too much of something.
fn spawn_errno(e: SpawnError) -> i32 {
    match e {
        SpawnError::Image(_) | SpawnError::Segment => ENOEXEC,
        SpawnError::TooMany => E2BIG,
        SpawnError::NoSlot => EMFILE,
        SpawnError::Kernel(e) => e as i32,
    }
}

/// O(1) generational slab mapping non-zero opaque `u64` handles `(gen << 32) | (idx + 1)`
/// to owned runtime objects, eliminating O(N) scans and preventing ABA handle reuse.
struct Slab<T> {
    slots: Vec<SlabEntry<T>>,
    free: Vec<u32>,
}

struct SlabEntry<T> {
    epoch: u32,
    val: Option<T>,
}

impl<T> Slab<T> {
    const fn new() -> Self {
        Self { slots: Vec::new(), free: Vec::new() }
    }

    fn insert(&mut self, val: T) -> u64 {
        if let Some(idx) = self.free.pop() {
            let entry = &mut self.slots[idx as usize];
            entry.epoch = entry.epoch.wrapping_add(1).max(1);
            entry.val = Some(val);
            ((entry.epoch as u64) << 32) | ((idx as u64) + 1)
        } else {
            let idx = self.slots.len() as u32;
            self.slots.push(SlabEntry { epoch: 1, val: Some(val) });
            (1u64 << 32) | ((idx as u64) + 1)
        }
    }

    fn decode(id: u64) -> Option<(usize, u32)> {
        let epoch = (id >> 32) as u32;
        let idx1 = (id & 0xFFFF_FFFF) as u32;
        if epoch == 0 || idx1 == 0 {
            return None;
        }
        Some(((idx1 - 1) as usize, epoch))
    }

    fn get_mut(&mut self, id: u64) -> Option<&mut T> {
        let (idx, epoch) = Self::decode(id)?;
        let entry = self.slots.get_mut(idx)?;
        if entry.epoch != epoch {
            return None;
        }
        entry.val.as_mut()
    }

    fn remove(&mut self, id: u64) -> Option<T> {
        let (idx, epoch) = Self::decode(id)?;
        let entry = self.slots.get_mut(idx)?;
        if entry.epoch != epoch {
            return None;
        }
        let v = entry.val.take()?;
        entry.epoch = entry.epoch.wrapping_add(1).max(1);
        self.free.push(idx as u32);
        Some(v)
    }
}

static OBJECTS: Lock<Slab<Object>> = Lock::new(Slab::new());
static MEMORIES: Lock<Slab<Memory>> = Lock::new(Slab::new());
static LENTS: Lock<Slab<Lent>> = Lock::new(Slab::new());
struct ChildEntry {
    child: Child,
    /// Whose code it runs, if it was not started from bytes.
    program: Option<Arc<Prepared>>,
    streams: Option<Arc<Session>>,
    /// Ends before the child's end is told, so its output is all there by then.
    relays: Option<Relays>,
    given: Option<Given>,
}
static CHILDREN: Lock<Slab<ChildEntry>> = Lock::new(Slab::new());
static PREPARED: Lock<Slab<Arc<Prepared>>> = Lock::new(Slab::new());

pub fn init(info: &'static ProcessInfo) {
    PROCESS_INFO.store(info as *const ProcessInfo as *mut ProcessInfo, Ordering::Release);
}

/// Export the kernel-sanitized lowest-common-denominator CPU ISA feature block
/// directly from `ProcessInfo::cpu_features` (zero syscalls).
///
/// Consumed by `<silica/cpu.h>`, `compiler-rt` (`__aarch64_have_lse_atomics`
/// and FMV), and crypto/SIMD runtimes (BoringSSL, NSS, Skia, V8, SpiderMonkey).
#[unsafe(no_mangle)]
pub extern "C" fn __silica_sys_cpu_features(out: *mut u64) {
    if out.is_null() {
        return;
    }
    let feats = process_info().map_or([0u64; 4], |i| i.cpu_features);
    // SAFETY: caller passes a valid writable `uint64_t out[4]` buffer per `<silica/cpu.h>`.
    unsafe {
        core::ptr::copy_nonoverlapping(feats.as_ptr(), out, 4);
    }
}

pub fn main_stack_info() -> Option<(usize, usize)> {
    let info = process_info()?;
    if info.stack_base != 0 && info.stack_size != 0 {
        Some((info.stack_base as usize, info.stack_size as usize))
    } else {
        None
    }
}

pub fn process_info() -> Option<&'static ProcessInfo> {
    let p = PROCESS_INFO.load(Ordering::Acquire);
    if p.is_null() {
        None
    } else {
        // SAFETY: stored from `&'static ProcessInfo` during startup.
        Some(unsafe { &*p })
    }
}

fn obj_type_to_u32(ty: ObjectType) -> u32 {
    match ty {
        ObjectType::Untyped => 1,
        ObjectType::CapSpace => 2,
        ObjectType::Thread => 3,
        ObjectType::AddressSpace => 4,
        ObjectType::Frame => 5,
        ObjectType::Endpoint => 6,
        ObjectType::Notification => 7,
        ObjectType::SchedContext => 8,
        ObjectType::Hw => 9,
        ObjectType::Vcpu => 10,
    }
}

fn u32_to_obj_type(v: u32) -> Option<ObjectType> {
    Some(match v {
        1 => ObjectType::Untyped,
        2 => ObjectType::CapSpace,
        3 => ObjectType::Thread,
        4 => ObjectType::AddressSpace,
        5 => ObjectType::Frame,
        6 => ObjectType::Endpoint,
        7 => ObjectType::Notification,
        8 => ObjectType::SchedContext,
        9 => ObjectType::Hw,
        10 => ObjectType::Vcpu,
        _ => return None,
    })
}

fn wait_from_mode(mode: u32, wait_ns: u64) -> Wait {
    match mode {
        0 => Wait::Poll,
        1 => Wait::Forever,
        _ => Wait::Until(threads::now().saturating_add(wait_ns).max(2)),
    }
}

fn transport_err_code(e: TransportError) -> i32 {
    match e {
        TransportError::TooLarge => -1,
        TransportError::PeerGone => -2,
        TransportError::Revoked => -3,
        TransportError::PermissionDenied => -4,
        TransportError::Cancelled => -5,
        TransportError::MalformedReply => -6,
        TransportError::ReplyTooLarge => -7,
        TransportError::UnknownMethod => -8,
        TransportError::MalformedRequest => -9,
        TransportError::UnknownField => -10,
    }
}

#[repr(C)]
pub struct NativeGrant {
    pub cap: u64,
    pub rights: u32,
    pub give: u32,
    pub badge: u64,
}

#[unsafe(no_mangle)]
pub extern "C" fn __silica_sys_native_first_grant() -> u64 {
    slots::FIRST_GRANT
}

#[unsafe(no_mangle)]
pub extern "C" fn __silica_sys_native_arg(idx: usize) -> u64 {
    process_info().and_then(|i| i.args.get(idx).copied()).unwrap_or(0)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __silica_sys_native_option(
    key_ptr: *const u8,
    key_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> isize {
    if key_ptr.is_null() {
        return -1;
    }
    // SAFETY: caller's key bytes.
    let Ok(key) = core::str::from_utf8(unsafe { core::slice::from_raw_parts(key_ptr, key_len) }) else {
        return -1;
    };
    let Some(val) = silica_rt::option(key) else {
        return -1;
    };
    let bytes = val.as_bytes();
    if !out_ptr.is_null() && out_cap > 0 {
        let n = bytes.len().min(out_cap);
        // SAFETY: caller's writable buffer of at least `out_cap` bytes.
        unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), out_ptr, n) };
    }
    bytes.len() as isize
}

/// Give the file or directory capability in `slot`, received while running, a
/// path in this program's file tree, and take the slot over. Writes the path to
/// `out_ptr` and returns its length, or a negative error (the slot then stays
/// the caller's).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __silica_sys_native_name_cap(
    slot: u64,
    name_ptr: *const u8,
    name_len: usize,
    is_dir: bool,
    out_ptr: *mut u8,
    out_cap: usize,
) -> isize {
    /// `/picked-` and a 32-bit number and `/`, before the name.
    const PREFIX: usize = 19;
    if slot == 0 || name_ptr.is_null() || out_ptr.is_null() || out_cap < name_len.saturating_add(PREFIX) {
        return -(EINVAL as isize);
    }
    // SAFETY: caller's name bytes.
    let Ok(name) = core::str::from_utf8(unsafe { core::slice::from_raw_parts(name_ptr, name_len) }) else {
        return -(EINVAL as isize);
    };
    match crate::fs::name_cap(Cap(slot), name, is_dir) {
        Ok(path) => {
            // SAFETY: caller's writable buffer of at least `out_cap` bytes, which the check above found large enough.
            unsafe { core::ptr::copy_nonoverlapping(path.as_ptr(), out_ptr, path.len()) };
            path.len() as isize
        }
        Err(e) => -(e as isize),
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __silica_sys_native_cap_inspect(
    slot: u64,
    ty_out: *mut u32,
    size_bits_out: *mut u8,
) -> i32 {
    match sys::inspect_slot(slots::SPACE, slot) {
        Ok(Some(info)) => {
            if !ty_out.is_null() {
                // SAFETY: caller's output pointer.
                unsafe { ty_out.write(obj_type_to_u32(info.ty)) };
            }
            if !size_bits_out.is_null() {
                // SAFETY: caller's output pointer.
                unsafe { size_bits_out.write(info.bits) };
            }
            0
        }
        _ => ENOENT,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn __silica_sys_native_cap_free_slot() -> u64 {
    free_slot().unwrap_or(0)
}

#[unsafe(no_mangle)]
pub extern "C" fn __silica_sys_native_cap_release_slot(slot: u64) {
    if slot != 0 {
        release_slot(slot);
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn __silica_sys_native_cap_derive(dst_slot: u64, src_slot: u64, rights: u32, badge: u64) -> i32 {
    match sys::cap_derive(slots::SPACE, dst_slot, Cap(src_slot), Rights(rights as u8), badge) {
        Ok(()) => 0,
        Err(_) => EACCES,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn __silica_sys_native_cap_delete(slot: u64) -> i32 {
    if slot == 0 {
        return EINVAL;
    }
    // SAFETY: caller relinquishes ownership of `slot`.
    match unsafe { sys::cap_delete(Cap(slot)) } {
        Ok(()) => 0,
        Err(_) => EINVAL,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn __silica_sys_native_cap_revoke(slot: u64) -> i32 {
    if slot == 0 {
        return EINVAL;
    }
    // SAFETY: caller revokes derived children of `slot`.
    match unsafe { sys::cap_revoke(Cap(slot)) } {
        Ok(()) => 0,
        Err(_) => EINVAL,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn __silica_sys_native_cap_notice(
    watched_slot: u64,
    note_cap: u64,
    notice_slot: u64,
    bits: u64,
) -> i32 {
    if watched_slot == 0 || note_cap == 0 || notice_slot == 0 || bits == 0 {
        return EINVAL;
    }
    match sys::cap_notice(Cap(watched_slot), Cap(note_cap), Cap(notice_slot), bits) {
        Ok(()) => 0,
        Err(sys::Error::NoRights) => EACCES,
        Err(sys::Error::InUse) => EBUSY,
        Err(_) => EINVAL,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn __silica_sys_native_sched_count() -> usize {
    silica_rt::thread::sched_count()
}

#[unsafe(no_mangle)]
pub extern "C" fn __silica_sys_native_sched_cap(idx: usize) -> u64 {
    silica_rt::thread::sched_cap(idx).map_or(0, |c| c.0)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __silica_sys_native_obj_new(ty: u32, bits: u8, slot_out: *mut u64) -> u64 {
    let Some(obj_ty) = u32_to_obj_type(ty) else { return 0 };
    if slot_out.is_null() {
        return 0;
    }
    let Ok(obj) = Object::new(obj_ty, bits) else { return 0 };
    let cap = obj.cap().0;
    let id = OBJECTS.lock().insert(obj);
    // SAFETY: caller's output pointer.
    unsafe { slot_out.write(cap) };
    id
}

#[unsafe(no_mangle)]
pub extern "C" fn __silica_sys_native_obj_destroy(handle_id: u64) -> i32 {
    let removed = OBJECTS.lock().remove(handle_id);
    let Some(obj) = removed else { return ENOENT };
    // SAFETY: caller no longer uses the object.
    unsafe { obj.destroy() };
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn __silica_sys_native_watch_low(mark: u64, cap: u64) {
    silica_rt::mem::watch_low(mark, Cap(cap));
}

#[unsafe(no_mangle)]
pub extern "C" fn __silica_sys_native_trim() -> u64 {
    silica_rt::mem::trim()
}

#[unsafe(no_mangle)]
pub extern "C" fn __silica_sys_native_notify_signal(cap: u64) -> i32 {
    match sys::signal(Cap(cap)) {
        Ok(()) => 0,
        Err(_) => EINVAL,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __silica_sys_native_notify_wait(
    cap: u64,
    wait_mode: u32,
    wait_ns: u64,
    badge_out: *mut u64,
) -> i32 {
    match sys::recv(Cap(cap), wait_from_mode(wait_mode, wait_ns)) {
        Ok(m) => {
            if !badge_out.is_null() {
                // SAFETY: caller's output pointer.
                unsafe { badge_out.write(m.badge) };
            }
            0
        }
        Err(sys::Error::WouldBlock) => EAGAIN,
        Err(sys::Error::Timeout) => ETIMEDOUT,
        Err(_) => EIO,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __silica_sys_native_mem_alloc(
    bits: u8,
    cap_out: *mut u64,
    addr_out: *mut usize,
) -> u64 {
    if cap_out.is_null() || addr_out.is_null() {
        return 0;
    }
    let Ok(mem) = Memory::new(bits) else { return 0 };
    let cap = mem.frame().0;
    let addr = mem.addr();
    let id = MEMORIES.lock().insert(mem);
    // SAFETY: caller's output pointers.
    unsafe {
        cap_out.write(cap);
        addr_out.write(addr);
    }
    id
}

#[unsafe(no_mangle)]
pub extern "C" fn __silica_sys_native_mem_free(handle_id: u64) -> i32 {
    let removed = MEMORIES.lock().remove(handle_id);
    if let Some(m) = removed {
        drop(m);
        0
    } else {
        ENOENT
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __silica_sys_native_peer_map(
    frame_cap: u64,
    bits: u8,
    writable: i32,
    addr_out: *mut usize,
) -> u64 {
    if addr_out.is_null() {
        return 0;
    }
    let rights = if writable != 0 { Rights(Rights::READ.0 | Rights::WRITE.0) } else { Rights::READ };
    let Ok(lent) = Lent::map(Cap(frame_cap), bits, rights) else { return 0 };
    let addr = lent.region().addr();
    let id = LENTS.lock().insert(lent);
    // SAFETY: caller's output pointer.
    unsafe { addr_out.write(addr) };
    id
}

#[unsafe(no_mangle)]
pub extern "C" fn __silica_sys_native_peer_unmap(handle_id: u64) -> i32 {
    let removed = LENTS.lock().remove(handle_id);
    if let Some(l) = removed {
        drop(l);
        0
    } else {
        ENOENT
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __silica_sys_native_ipc_call(
    endpoint: u64,
    req_ptr: *const u8,
    req_len: usize,
    req_caps: *const u64,
    req_cap_count: usize,
    rep_ptr: *mut u8,
    rep_cap: usize,
    rep_len_out: *mut usize,
    rep_caps_out: *mut u64,
    rep_cap_count_out: *mut usize,
    limit_ns: u64,
) -> i32 {
    if req_len > MAX_MESSAGE || req_cap_count > MAX_CAPS || rep_len_out.is_null() || rep_cap_count_out.is_null() {
        return -1;
    }
    if (req_len > 0 && req_ptr.is_null()) || (req_cap_count > 0 && req_caps.is_null()) {
        return -11;
    }
    let mut ch = if limit_ns == 0 {
        Channel::new(Cap(endpoint))
    } else {
        Channel::within(Cap(endpoint), limit_ns)
    };
    let mut msg = Channel::message();
    if req_len > 0 {
        // SAFETY: caller's request slice of `req_len` bytes.
        let src = unsafe { core::slice::from_raw_parts(req_ptr, req_len) };
        msg.as_mut()[..req_len].copy_from_slice(src);
    }
    let mut caps = CapList::<Handle>::new();
    for i in 0..req_cap_count {
        // SAFETY: caller's `req_cap_count` capability slots, transferred into `Handle`.
        let slot = unsafe { *req_caps.add(i) };
        let _ = caps.push(Handle::new(Cap(slot)));
    }
    let mut reply_caps = CapList::<Handle>::new();
    let n = match ch.call(msg.as_mut(), req_len, caps, &mut reply_caps) {
        Ok(n) => n,
        Err(e) => return transport_err_code(e),
    };
    if n > rep_cap {
        return -7;
    }
    if n > 0 && !rep_ptr.is_null() {
        // SAFETY: caller's reply buffer of at least `rep_cap` bytes.
        unsafe { core::ptr::copy_nonoverlapping(msg.as_mut().as_ptr(), rep_ptr, n) };
    }
    let mut out_n = 0usize;
    for i in 0..reply_caps.len() {
        if let Some(h) = reply_caps.take(i) {
            if !rep_caps_out.is_null() {
                // SAFETY: caller's array of at least `MAX_CAPS` slots.
                unsafe { rep_caps_out.add(out_n).write(h.into_cap().0) };
                out_n += 1;
            }
        }
    }
    // SAFETY: caller's output pointers.
    unsafe {
        rep_len_out.write(n);
        rep_cap_count_out.write(out_n);
    }
    0
}

pub type ServeCallback = unsafe extern "C" fn(
    ctx: *mut core::ffi::c_void,
    badge: u64,
    req_ptr: *const u8,
    req_len: usize,
    req_caps: *const u64,
    req_cap_count: usize,
    rep_ptr: *mut u8,
    rep_cap: usize,
    rep_caps_out: *mut u64,
    rep_cap_count_out: *mut usize,
) -> usize;

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __silica_sys_native_ipc_serve(
    endpoint: u64,
    ctx: *mut core::ffi::c_void,
    cb: ServeCallback,
) -> ! {
    silica_rt::ipc::serve(Cap(endpoint), |badge, req, mut caps, rep, rep_caps| {
        let mut in_caps = [0u64; MAX_CAPS];
        let mut in_n = 0usize;
        for i in 0..caps.len() {
            if let Some(h) = caps.take(i) {
                in_caps[in_n] = h.into_cap().0;
                in_n += 1;
            }
        }
        let mut out_caps = [0u64; MAX_CAPS];
        let mut out_n = 0usize;
        // SAFETY: caller's server callback.
        let n = unsafe {
            cb(
                ctx,
                badge,
                req.as_ptr(),
                req.len(),
                in_caps.as_ptr(),
                in_n,
                rep.as_mut_ptr(),
                rep.len(),
                out_caps.as_mut_ptr(),
                &mut out_n,
            )
        };
        for &slot in out_caps.iter().take(out_n.min(MAX_CAPS)) {
            if slot != 0 {
                let _ = rep_caps.push(Handle::new(Cap(slot)));
            }
        }
        n.min(rep.len())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __silica_sys_native_ipc_serve_until(
    endpoint: u64,
    stop_note: u64,
    ctx: *mut core::ffi::c_void,
    cb: ServeCallback,
) -> i32 {
    let r = silica_rt::ipc::serve_until(Cap(endpoint), Cap(stop_note), |badge, req, mut caps, rep, rep_caps| {
        let mut in_caps = [0u64; MAX_CAPS];
        let mut in_n = 0usize;
        for i in 0..caps.len() {
            if let Some(h) = caps.take(i) {
                in_caps[in_n] = h.into_cap().0;
                in_n += 1;
            }
        }
        let mut out_caps = [0u64; MAX_CAPS];
        let mut out_n = 0usize;
        // SAFETY: caller's server callback.
        let n = unsafe {
            cb(
                ctx,
                badge,
                req.as_ptr(),
                req.len(),
                in_caps.as_ptr(),
                in_n,
                rep.as_mut_ptr(),
                rep.len(),
                out_caps.as_mut_ptr(),
                &mut out_n,
            )
        };
        for &slot in out_caps.iter().take(out_n.min(MAX_CAPS)) {
            if slot != 0 {
                let _ = rep_caps.push(Handle::new(Cap(slot)));
            }
        }
        n.min(rep.len())
    });
    if r.is_ok() { 0 } else { EIO }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __silica_sys_native_raw_send(
    ep: u64,
    label: u64,
    words_ptr: *const u64,
    word_count: usize,
    caps_ptr: *const u64,
    cap_count: usize,
) -> i32 {
    if word_count > 4 || cap_count > MAX_CAPS {
        return EINVAL;
    }
    let mut words = [0u64; 4];
    if word_count > 0 {
        if words_ptr.is_null() {
            return EINVAL;
        }
        for i in 0..word_count {
            words[i] = unsafe { *words_ptr.add(i) };
        }
    }
    let mut caps = CapList::<Handle>::new();
    if cap_count > 0 {
        if caps_ptr.is_null() {
            return EINVAL;
        }
        for i in 0..cap_count {
            let slot = unsafe { *caps_ptr.add(i) };
            let _ = caps.push(Handle::new(Cap(slot)));
        }
    }
    match silica_rt::ipc::raw_send_caps(Cap(ep), label, words, word_count, caps) {
        Ok(()) => 0,
        Err(sys::Error::WouldBlock) => EAGAIN,
        Err(sys::Error::NoRights) => EACCES,
        Err(_) => EIO,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __silica_sys_native_raw_call(
    ep: u64,
    label: u64,
    words_ptr: *const u64,
    word_count: usize,
    caps_ptr: *const u64,
    cap_count: usize,
    limit_ns: u64,
    rep_label_out: *mut u64,
    rep_words_out: *mut u64,
    rep_caps_out: *mut u64,
    rep_cap_count_out: *mut usize,
) -> i32 {
    if word_count > 4 || cap_count > MAX_CAPS {
        return EINVAL;
    }
    let mut words = [0u64; 4];
    if word_count > 0 {
        if words_ptr.is_null() {
            return EINVAL;
        }
        for i in 0..word_count {
            words[i] = unsafe { *words_ptr.add(i) };
        }
    }
    let mut caps = CapList::<Handle>::new();
    if cap_count > 0 {
        if caps_ptr.is_null() {
            return EINVAL;
        }
        for i in 0..cap_count {
            let slot = unsafe { *caps_ptr.add(i) };
            let _ = caps.push(Handle::new(Cap(slot)));
        }
    }
    let mut rep_caps = CapList::<Handle>::new();
    match silica_rt::ipc::raw_call_caps(Cap(ep), label, words, word_count, caps, limit_ns, &mut rep_caps) {
        Ok(m) => {
            if !rep_label_out.is_null() {
                unsafe { rep_label_out.write(m.info.label()) };
            }
            if !rep_words_out.is_null() {
                for i in 0..4 {
                    unsafe { rep_words_out.add(i).write(m.words[i]) };
                }
            }
            let mut out_n = 0usize;
            for i in 0..rep_caps.len() {
                if let Some(h) = rep_caps.take(i) {
                    if !rep_caps_out.is_null() {
                        unsafe { rep_caps_out.add(out_n).write(h.into_cap().0) };
                        out_n += 1;
                    }
                }
            }
            if !rep_cap_count_out.is_null() {
                unsafe { rep_cap_count_out.write(out_n) };
            }
            0
        }
        Err(sys::Error::Timeout) => ETIMEDOUT,
        Err(sys::Error::NoRights) => EACCES,
        Err(_) => EIO,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __silica_sys_native_raw_recv_caps(
    ep: u64,
    wait_mode: u32,
    wait_ns: u64,
    badge_out: *mut u64,
    label_out: *mut u64,
    words_out: *mut u64,
    caps_out: *mut u64,
    cap_count_out: *mut usize,
) -> i32 {
    let mut recv_caps = CapList::<Handle>::new();
    match silica_rt::ipc::raw_recv_caps(Cap(ep), wait_from_mode(wait_mode, wait_ns), &mut recv_caps) {
        Ok(m) => {
            if !badge_out.is_null() {
                unsafe { badge_out.write(m.badge) };
            }
            if !label_out.is_null() {
                unsafe { label_out.write(m.info.label()) };
            }
            if !words_out.is_null() {
                for i in 0..4 {
                    unsafe { words_out.add(i).write(m.words[i]) };
                }
            }
            let mut out_n = 0usize;
            for i in 0..recv_caps.len() {
                if let Some(h) = recv_caps.take(i) {
                    if !caps_out.is_null() {
                        unsafe { caps_out.add(out_n).write(h.into_cap().0) };
                        out_n += 1;
                    }
                }
            }
            if !cap_count_out.is_null() {
                unsafe { cap_count_out.write(out_n) };
            }
            0
        }
        Err(sys::Error::WouldBlock) => EAGAIN,
        Err(sys::Error::Timeout) => ETIMEDOUT,
        Err(_) => EIO,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __silica_sys_native_raw_reply_caps(
    label: u64,
    words_ptr: *const u64,
    word_count: usize,
    caps_ptr: *const u64,
    cap_count: usize,
) -> i32 {
    if word_count > 4 || cap_count > MAX_CAPS {
        return EINVAL;
    }
    let mut words = [0u64; 4];
    if word_count > 0 {
        if words_ptr.is_null() {
            return EINVAL;
        }
        for i in 0..word_count {
            words[i] = unsafe { *words_ptr.add(i) };
        }
    }
    let mut caps = CapList::<Handle>::new();
    if cap_count > 0 {
        if caps_ptr.is_null() {
            return EINVAL;
        }
        for i in 0..cap_count {
            let slot = unsafe { *caps_ptr.add(i) };
            let _ = caps.push(Handle::new(Cap(slot)));
        }
    }
    match silica_rt::ipc::raw_reply_caps(label, words, word_count, caps) {
        Ok(()) => 0,
        Err(_) => EIO,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __silica_sys_native_raw_recv(
    ep: u64,
    wait_mode: u32,
    wait_ns: u64,
    badge_out: *mut u64,
    label_out: *mut u64,
    words_out: *mut u64,
) -> i32 {
    match sys::recv(Cap(ep), wait_from_mode(wait_mode, wait_ns)) {
        Ok(m) => {
            if !badge_out.is_null() {
                unsafe { badge_out.write(m.badge) };
            }
            if !label_out.is_null() {
                unsafe { label_out.write(m.info.label()) };
            }
            if !words_out.is_null() {
                for i in 0..4 {
                    unsafe { words_out.add(i).write(m.words[i]) };
                }
            }
            0
        }
        Err(sys::Error::WouldBlock) => EAGAIN,
        Err(sys::Error::Timeout) => ETIMEDOUT,
        Err(_) => EIO,
    }
}

/// The sole receiver for a child with redirected standard streams. Only
/// the parent's original notification capability can set bit 0. A child's
/// write-only capability wakes local readers but cannot supply an exit.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __silica_sys_native_proc_listen(
    ep: u64,
    event: u64,
    badge: *mut u64,
    label: *mut u64,
    words: *mut u64,
) -> i32 {
    if badge.is_null() || label.is_null() || words.is_null() {
        return EINVAL;
    }
    loop {
        let message = match sys::recv_listening(Cap(ep), Cap(event), sys::Wait::Forever) {
            Ok(m) => m,
            Err(_) => return EIO,
        };
        if let Some(signals) = message.signals() {
            if signals & 1 != 0 { return ECANCELED; }
            if signals & process_pipe::READY != 0 { crate::net::wake_pollers(); }
            continue;
        }
        // SAFETY: the caller supplies places for two scalars and four
        // message words, live until this invocation returns.
        unsafe {
            badge.write(message.badge);
            label.write(message.info.label());
            words.copy_from_nonoverlapping(message.words.as_ptr(), 4);
        }
        return 0;
    }
}

fn ensure_spawn_scratch() -> Option<usize> {
    match SPAWN_SCRATCH.load(Ordering::Relaxed) {
        0 => {
            let addr = silica_rt::mem::reserve(1 << 21, 1 << 21)?;
            SPAWN_SCRATCH.store(addr, Ordering::Relaxed);
            Some(addr)
        }
        addr => Some(addr),
    }
}

#[repr(C)]
#[derive(Default)]
pub struct NativeSpawnEx {
    pub image_ptr: *const u8,
    pub image_len: usize,
    pub prepared_handle: u64,
    pub interp_ptr: *const u8,
    pub interp_len: usize,
    /// 0: half of what is free.
    pub mem_bits: u8,
    pub aspace_bits: u8,
    pub space_bits: u8,
    pub stack_bits: u8,
    pub isolated: u32,
    pub id: u64,
    pub exit_ep: u64,
    pub fault_ep: u64,
    pub sched_cap: u64,
    pub sched_extra_ptr: *const u64,
    pub sched_extra_count: usize,
    pub grants_ptr: *const NativeGrant,
    pub grant_count: usize,
    pub args_ptr: *const u64,
    pub opts_ptr: *const u8,
    pub opts_len: usize,
}

/// Load an executable once for the programs started from it to share.
/// Load the program `image` once, for all the children started from it.
fn load(image: &[u8]) -> Result<Arc<Prepared>, i32> {
    if image.is_empty() {
        return Err(ENOEXEC);
    }
    let info = process_info().ok_or(EIO)?;
    let _guard = SPAWN_LOCK.lock();
    let scratch = ensure_spawn_scratch().ok_or(ENOMEM)?;
    Prepared::new(&Parent::of(info, Cap::NONE, scratch), image).map(Arc::new).map_err(spawn_errno)
}

/// A program opened lately: its path, which file was there, and the program.
type Opened = (String, [u64; 4], Arc<Prepared>);
/// A build starts a few programs, each many times over.
static OPENED: Lock<Vec<Opened>> = Lock::new(Vec::new());
const OPENED_KEPT: usize = 3;

/// The program in the file at `path`. Loaded again only if another file is
/// there than was, or it was changed.
fn open_program(path: &[u8]) -> Result<Arc<Prepared>, i32> {
    let fd = crate::fs::openat(AT_FDCWD, path, O_RDONLY | O_CLOEXEC)?;
    let found = program_at(fd, crate::fs::absolute(path)?);
    let _ = crate::fs::close(fd);
    found
}

fn program_at(fd: i32, path: String) -> Result<Arc<Prepared>, i32> {
    let file = crate::fs::stat_fd(fd)?;
    if file.kind != S_IFREG {
        return Err(EACCES);
    }
    let version = [file.volume, file.id, file.size, file.modified_ns];
    let mut opened = OPENED.lock();
    if let Some(at) = opened.iter().position(|(p, v, _)| *p == path && *v == version) {
        let found = opened.remove(at);
        let program = found.2.clone();
        opened.push(found);
        return Ok(program);
    }
    opened.retain(|(p, ..)| *p != path);
    let size = usize::try_from(file.size).map_err(|_| ENOMEM)?;
    let map_and_load = || {
        // From the file service's memory: only what children write is copied
        // more than once.
        let at = crate::mem::vm_map(core::ptr::null_mut(), size.max(1), PROT_READ, MAP_PRIVATE, fd, 0)?;
        // SAFETY: just mapped, readable, and unmapped below. If the file is
        // written meanwhile its bytes change: `load` uses each number in it
        // once.
        let program = load(unsafe { core::slice::from_raw_parts(at, size) });
        let _ = crate::mem::vm_unmap(at, size.max(1));
        program
    };
    let program = match map_and_load() {
        Err(ENOMEM) if !opened.is_empty() => {
            // What nothing runs from is only kept in case.
            opened.clear();
            map_and_load()?
        }
        program => program?,
    };
    if opened.len() == OPENED_KEPT {
        opened.remove(0);
    }
    opened.push((path, version, program.clone()));
    Ok(program)
}

/// The program a command names: at that path, or by that name in the first
/// directory `search` lists (as `PATH` does) that has it. It must be where
/// this program was given programs to run.
pub fn find_program(name: &[u8], search: Option<&[u8]>) -> Result<Arc<Prepared>, i32> {
    if name.contains(&b'/') {
        crate::fs::may_run(name)?;
        return open_program(name);
    }
    if name.is_empty() {
        return Err(ENOENT);
    }
    // Without any such place it does not matter where it looks.
    if let Err(ENOTSUP) = crate::fs::may_run(b"/") {
        return Err(ENOTSUP);
    }
    let mut error = ENOENT;
    for dir in search.unwrap_or_default().split(|b| *b == b':').filter(|dir| !dir.is_empty()) {
        let path = [dir, b"/", name].concat();
        match crate::fs::may_run(&path).and_then(|()| open_program(&path)) {
            Err(ENOENT | EACCES | ENOTDIR) => {}
            Err(e) => error = e,
            found => return found,
        }
    }
    Err(error)
}

/// Hand the caller a program: the handle `prepare_free` takes.
///
/// # Safety
/// `out` is writable.
unsafe fn hand_over(program: Result<Arc<Prepared>, i32>, out: *mut u64) -> i32 {
    match program {
        Ok(program) => {
            // SAFETY: the caller's.
            unsafe { out.write(PREPARED.lock().insert(program)) };
            0
        }
        Err(e) => e,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __silica_sys_native_proc_load(
    image_ptr: *const u8,
    image_len: usize,
    prepared_out: *mut u64,
) -> i32 {
    if prepared_out.is_null() || image_ptr.is_null() && image_len != 0 {
        return EINVAL;
    }
    // SAFETY: caller's ELF image bytes and its place for the handle.
    unsafe {
        let image = if image_len == 0 { &[] } else { core::slice::from_raw_parts(image_ptr, image_len) };
        hand_over(load(image), prepared_out)
    }
}

/// Load the program in the file at `path`, or take it as it was loaded before.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __silica_sys_native_proc_open(path: *const u8, len: usize, prepared_out: *mut u64) -> i32 {
    if prepared_out.is_null() || path.is_null() {
        return EINVAL;
    }
    // SAFETY: the caller's path and its place for the handle.
    unsafe { hand_over(open_program(core::slice::from_raw_parts(path, len)), prepared_out) }
}

/// Load the program a command names ([`find_program`]). `ENOTSUP`: this
/// program was given no directory of programs to run.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __silica_sys_native_proc_find(
    name: *const u8,
    len: usize,
    search: *const u8,
    search_len: usize,
    prepared_out: *mut u64,
) -> i32 {
    if prepared_out.is_null() || name.is_null() {
        return EINVAL;
    }
    // SAFETY: the caller's strings and its place for the handle.
    unsafe {
        let search = (!search.is_null()).then(|| core::slice::from_raw_parts(search, search_len));
        hand_over(find_program(core::slice::from_raw_parts(name, len), search), prepared_out)
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn __silica_sys_native_proc_prepare_free(prep_handle: u64) -> i32 {
    if PREPARED.lock().remove(prep_handle).is_some() { 0 } else { ENOENT }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __silica_sys_native_proc_spawn_ex(spec_ptr: *const NativeSpawnEx, child_out: *mut u64) -> i32 {
    if spec_ptr.is_null() || child_out.is_null() {
        return EINVAL;
    }
    // SAFETY: the caller's record, borrowed for this call.
    match unsafe { spawn(&*spec_ptr, None) } {
        Ok((child, program)) => {
            let entry = ChildEntry { child, program, streams: None, relays: None, given: None };
            // SAFETY: the caller's place for the handle, checked above.
            unsafe { child_out.write(CHILDREN.lock().insert(entry)) };
            0
        }
        Err(e) => e,
    }
}

/// Whether the caller may start the program at `path` by its name, which its
/// parent decided: 0, `EACCES`, or `ENOTSUP` for none at all.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __silica_sys_native_may_run(path: *const u8, len: usize) -> i32 {
    if path.is_null() {
        return EINVAL;
    }
    // SAFETY: the caller's path, borrowed for this call.
    crate::fs::may_run(unsafe { core::slice::from_raw_parts(path, len) }).err().unwrap_or(0)
}

#[repr(C)]
pub struct NativeBytes {
    pub ptr: *const u8,
    pub len: usize,
}

impl NativeBytes {
    /// # Safety
    /// `ptr` is null or `len` readable bytes for as long as `'a`.
    unsafe fn get<'a>(&self) -> Option<&'a [u8]> {
        // SAFETY: the caller's.
        (!self.ptr.is_null()).then(|| unsafe { core::slice::from_raw_parts(self.ptr, self.len) })
    }
}

#[repr(C)]
pub struct NativeDir {
    /// Its name in the root of the command's tree.
    pub name: NativeBytes,
    /// Where it is in the caller's.
    pub path: NativeBytes,
    /// 0: to read only. 1: to change as well. 2: to read, and to start the
    /// programs in it by name.
    pub access: u64,
}

/// What a command gets beside its image and memory. No string has a NUL.
#[repr(C)]
pub struct NativeCommand {
    pub args: *const NativeBytes,
    pub arg_count: usize,
    /// `name=value` each.
    pub env: *const NativeBytes,
    pub env_count: usize,
    pub dirs: *const NativeDir,
    pub dir_count: usize,
    /// In the caller's tree. Null: the caller's own, where the command is
    /// given it, and the root of its tree otherwise.
    pub cwd: NativeBytes,
    pub modes: u64,
    pub event: u64,
    /// Not 0: every directory of the caller's, by the names it has them by.
    /// 1: with the same rights. 2: to read only. `dirs` is empty then.
    pub all_dirs: u64,
    /// The caller's descriptor for each stream that `modes` names no pipe
    /// and no null device for: its own is `{0, 1, 2}`. The last is 1 if the
    /// command may use the network as the caller may, and 0 if not at all.
    pub fds: [i32; 4],
}

/// Whether a command with these streams needs `NativeCommand::event`: 1, 0,
/// or a negative error.
///
/// # Safety
/// `fds` is three descriptors.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __silica_sys_native_proc_needs_event(modes: u64, fds: *const i32) -> i32 {
    if fds.is_null() {
        return -EINVAL;
    }
    // SAFETY: the caller's three.
    let fds = unsafe { fds.cast::<[i32; 3]>().read() };
    process_pipe::needs_event(modes, fds).map_or_else(|e| -e, i32::from)
}

/// # Safety
/// `ptr` is null or `len` values that stay for as long as `'a`.
unsafe fn values<'a, T>(ptr: *const T, len: usize) -> Result<&'a [T], i32> {
    match (ptr.is_null(), len) {
        (_, 0) => Ok(&[]),
        (true, _) => Err(EINVAL),
        // SAFETY: the caller's.
        (false, _) => Ok(unsafe { core::slice::from_raw_parts(ptr, len) }),
    }
}

/// # Safety
/// As [`values`], for the array and for every string in it.
unsafe fn strings<'a>(ptr: *const NativeBytes, len: usize) -> Result<Vec<&'a [u8]>, i32> {
    // SAFETY: the caller's.
    unsafe { values(ptr, len)?.iter().map(|s| s.get().ok_or(EINVAL)).collect() }
}

/// Start `spec`'s image as `command`. `spec` names no grants, arguments or
/// options of its own: a command is given exactly what its record says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __silica_sys_native_proc_spawn_command(
    spec_ptr: *const NativeSpawnEx,
    command: *const NativeCommand,
    child_out: *mut u64,
    descriptors: *mut i32,
) -> i32 {
    if spec_ptr.is_null() || command.is_null() || child_out.is_null() || descriptors.is_null() {
        return EINVAL;
    }
    // SAFETY: the caller's records, borrowed for this call.
    let (spec, command) = unsafe { (&*spec_ptr, &*command) };
    let [stdin, stdout, stderr, network @ (0 | 1)] = command.fds else { return EINVAL };
    if spec.grant_count != 0 || !spec.args_ptr.is_null() || spec.opts_len != 0 {
        return EINVAL;
    }
    let given = match (command.all_dirs, command.dir_count) {
        (0, _) => Vec::new(),
        (1, 0) => all_dirs(),
        (2, 0) => all_dirs_to_read(),
        _ => return EINVAL,
    };
    // SAFETY: every array and string in the record is the caller's, for the
    // length it says, for this call.
    let read = || unsafe {
        let dirs = values(command.dirs, command.dir_count)?;
        Ok::<_, i32>(Command {
            args: strings(command.args, command.arg_count)?,
            env: strings(command.env, command.env_count)?,
            dirs: dirs
                .iter()
                .map(|d| {
                    let (name, path) = (d.name.get().ok_or(EINVAL)?, d.path.get().ok_or(EINVAL)?);
                    Ok(DirGrant { name, path, access: Access::from_word(d.access).ok_or(EINVAL)? })
                })
                .chain(given.iter().map(|d| Ok(d.grant())))
                .collect::<Result<_, i32>>()?,
            cwd: command.cwd.get(),
            network: network == 1,
        })
    };
    let event = Cap(command.event);
    // SAFETY: `spec`'s and the record's are the caller's, for this call.
    let started = read().and_then(|c| unsafe { spawn_command(spec, &c, command.modes, event, [stdin, stdout, stderr]) });
    match started {
        Ok(Spawned { handle, fds }) => {
            // SAFETY: the caller's places for the handle and for three
            // descriptors, of which it takes over the nonnegative ones.
            unsafe {
                child_out.write(handle);
                descriptors.copy_from_nonoverlapping(fds.as_ptr(), 3);
            }
            0
        }
        Err(e) => e,
    }
}

/// A directory of this program's, by its absolute path wherever it is now.
struct GivenDir(String, Access);

impl GivenDir {
    fn grant(&self) -> DirGrant<'_> {
        let path = self.0.as_bytes();
        DirGrant { name: &path[1..], path, access: self.1 }
    }
}

fn all_dirs() -> Vec<GivenDir> {
    crate::fs::given_dirs().into_iter().map(|(name, access)| GivenDir(format!("/{name}"), access)).collect()
}

fn all_dirs_to_read() -> Vec<GivenDir> {
    let dirs = all_dirs();
    let names: Vec<_> = dirs.iter().map(|dir| dir.0.as_str()).collect();
    let give = outermost(&names);
    dirs.into_iter().zip(give).filter(|(_, give)| *give).map(|(dir, _)| GivenDir(dir.0, Access::Read)).collect()
}

/// A command that runs: its handle, and this program's ends of its pipes.
pub struct Spawned {
    pub handle: u64,
    pub fds: [i32; 3],
}

/// # Safety
/// Everything `spec` points to is there for as long as it says.
unsafe fn spawn_command(
    spec: &NativeSpawnEx,
    command: &Command<'_>,
    modes: u64,
    event: Cap,
    fds: [i32; 3],
) -> Result<Spawned, i32> {
    let Start { mut streams, grants, args, given } = Start::new(command, modes, event, fds)?;
    // SAFETY: the caller's.
    let (child, program) = unsafe { spawn(spec, Some((&grants, args)))? };
    let entry =
        ChildEntry { child, program, streams: streams.session.clone(), relays: streams.relays.take(), given: Some(given) };
    Ok(Spawned { handle: CHILDREN.lock().insert(entry), fds: streams.commit() })
}

/// Start `program` as a command with every directory and the network of this
/// program's, its descriptors `fds` as streams and half the memory that is free.
pub fn spawn_program(
    program: Arc<Prepared>,
    id: u64,
    endpoint: Cap,
    event: Cap,
    args: Vec<&[u8]>,
    env: Vec<&[u8]>,
    cwd: Option<&[u8]>,
    fds: [i32; 3],
) -> Result<Spawned, i32> {
    let given = all_dirs();
    let command = Command { args, env, dirs: given.iter().map(GivenDir::grant).collect(), cwd, network: true };
    let prepared_handle = PREPARED.lock().insert(program);
    let spec =
        NativeSpawnEx { prepared_handle, id, exit_ep: endpoint.0, fault_ep: endpoint.0, ..NativeSpawnEx::default() };
    // SAFETY: `spec` points to nothing.
    let started = unsafe { spawn_command(&spec, &command, 0, event, fds) };
    PREPARED.lock().remove(prepared_handle);
    started
}

/// Spawn `spec`, with the grants and argument words of `command` if it is one.
///
/// # Safety
/// Everything `spec` points to is there for as long as it says.
unsafe fn spawn(
    spec: &NativeSpawnEx,
    command: Option<(&[Grant], [u64; 8])>,
) -> Result<(Child, Option<Arc<Prepared>>), i32> {
    if spec.prepared_handle == 0 && (spec.image_ptr.is_null() || spec.image_len == 0) {
        return Err(EINVAL);
    }
    let info = process_info().ok_or(EIO)?;
    let _guard = SPAWN_LOCK.lock();
    let scratch = ensure_spawn_scratch().ok_or(ENOMEM)?;
    let mut parent = Parent::of(info, Cap(spec.exit_ep), scratch);
    parent.fault = Cap(spec.fault_ep);

    let image = if !spec.image_ptr.is_null() && spec.image_len > 0 {
        // SAFETY: caller's ELF image slice.
        unsafe { core::slice::from_raw_parts(spec.image_ptr, spec.image_len) }
    } else {
        &[]
    };
    let interp = if !spec.interp_ptr.is_null() && spec.interp_len > 0 {
        // SAFETY: caller's dynamic interpreter ELF slice.
        Some(unsafe { core::slice::from_raw_parts(spec.interp_ptr, spec.interp_len) })
    } else {
        None
    };
    let mut grants = Vec::with_capacity(spec.grant_count);
    if spec.grant_count > 0 && !spec.grants_ptr.is_null() {
        let slice = unsafe { core::slice::from_raw_parts(spec.grants_ptr, spec.grant_count) };
        for g in slice {
            if g.cap == 0 {
                grants.push(Grant::none());
            } else if g.give != 0 {
                grants.push(Grant::give(Cap(g.cap)));
            } else if g.badge != 0 {
                grants.push(Grant::badged(Cap(g.cap), Rights(g.rights as u8), g.badge));
            } else {
                grants.push(Grant::lend(Cap(g.cap), Rights(g.rights as u8)));
            }
        }
    }
    let mut sched_extra = Vec::with_capacity(spec.sched_extra_count);
    if spec.sched_extra_count > 0 && !spec.sched_extra_ptr.is_null() {
        let slice = unsafe { core::slice::from_raw_parts(spec.sched_extra_ptr, spec.sched_extra_count) };
        for &c in slice {
            sched_extra.push(Cap(c));
        }
    }
    let mut args = [0u64; 8];
    if !spec.args_ptr.is_null() {
        let slice = unsafe { core::slice::from_raw_parts(spec.args_ptr, 8) };
        args.copy_from_slice(slice);
    }
    let opts = if spec.opts_len > 0 && !spec.opts_ptr.is_null() {
        unsafe { core::slice::from_raw_parts(spec.opts_ptr, spec.opts_len) }
    } else {
        &[]
    };

    let program = match spec.prepared_handle {
        0 => None,
        handle => Some(PREPARED.lock().get_mut(handle).ok_or(EINVAL)?.clone()),
    };

    let mut prog = Program::new(image, spec.id);
    prog.mem_bits = match spec.mem_bits {
        // The child pays for all it does from this, and gives it back whole
        // when it ends.
        0 => (silica_rt::mem::available() / 2).checked_ilog2().ok_or(ENOMEM)? as u8,
        bits => bits,
    };
    if spec.aspace_bits != 0 {
        prog.aspace_bits = spec.aspace_bits;
    } else if command.is_some() {
        prog.aspace_bits = 17;
    }
    if spec.space_bits != 0 {
        prog.space_bits = spec.space_bits;
    }
    if spec.stack_bits != 0 {
        prog.stack_bits = spec.stack_bits;
    }
    prog.isolated = spec.isolated != 0;
    if spec.sched_cap != 0 {
        prog.sched = Some(Cap(spec.sched_cap));
    }
    prog.sched_extra = &sched_extra;
    prog.prepared = program.as_deref();
    prog.interp = interp;
    prog.grants = &grants;
    prog.args = args;
    prog.options = opts;
    if let Some((grants, args)) = command {
        prog.grants = grants;
        prog.args = args;
    }
    let child = silica_proc::spawn(&parent, &prog).map_err(spawn_errno)?;
    Ok((child, program))
}

/// What is left of a child once its memory is back.
pub struct Ended {
    whole: bool,
    /// What still passes on the last of its output; dropped, it has.
    pub relays: Option<Relays>,
}

/// End child `handle`, if it runs still, and take its memory back.
pub fn end(handle: u64) -> Option<Ended> {
    let ChildEntry { child, program, streams, relays, given } = CHILDREN.lock().remove(handle)?;
    let whole = child.destroy().is_ok();
    drop(program);
    if let Some(session) = streams {
        session.finish();
    }
    drop(given);
    let _ = silica_rt::mem::trim();
    Some(Ended { whole, relays })
}

#[unsafe(no_mangle)]
pub extern "C" fn __silica_sys_native_proc_destroy(child_handle: u64) -> i32 {
    match end(child_handle) {
        None => ENOENT,
        Some(Ended { whole: true, .. }) => 0,
        Some(_) => EIO,
    }
}

/// Whether `message`, a fault of child `handle`, was one on memory taken
/// back, which it goes on from.
pub fn answer_peer_fault(handle: u64, message: &sys::Message) -> bool {
    CHILDREN.lock().get_mut(handle).is_some_and(|entry| entry.child.answer_peer_fault(message))
}

#[unsafe(no_mangle)]
pub extern "C" fn __silica_sys_native_proc_answer_peer_fault(
    child_handle: u64,
    label: u64,
    w0: u64,
    w1: u64,
    w2: u64,
    w3: u64,
) -> i32 {
    let words = [w0, w1, w2, w3];
    i32::from(answer_peer_fault(child_handle, &sys::Message { info: MsgInfo::new(label, 4), badge: 0, words }))
}
