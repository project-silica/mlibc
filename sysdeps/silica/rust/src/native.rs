//! Native Silica capability, IPC, shared-frame, and child-process bridge for
//! `x86_64-unknown-silica` Rust `std` / C++20 programs.
//!
//! All calls share the single `silica_rt` runtime initialized by `silica-sysdeps`
//! (one Untyped allocator, one CapSpace bitmap, one VA allocator, one per-thread
//! IPC buffer), so native `std` applications (such as `silica-media-decoder` and
//! `servo`) can use generated `silica-protocols` clients/servers, lend/map `Frame`s,
//! wait on `Notification`s, and spawn isolated children via `silica_proc::spawn`
//! without linking a second conflicting `silica_rt`.

use crate::errno::*;
use crate::sync::Lock;
use crate::threads;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicPtr, AtomicU64, AtomicUsize, Ordering};
use silica_idl_rt::{CapList, MAX_CAPS, MAX_MESSAGE, Transport, TransportError};
use silica_proc::{Child, Grant, Parent, Program};
use silica_rt::ProcessInfo;
use silica_rt::ipc::{Channel, Handle, free_slot, release_slot};
use silica_rt::mem::{Lent, Memory, Object};
use silica_rt::slots;
use silica_rt::sys::{self, Cap, MsgInfo, ObjectType, Rights, Wait};

static PROCESS_INFO: AtomicPtr<ProcessInfo> = AtomicPtr::new(core::ptr::null_mut());
static NEXT_ID: AtomicU64 = AtomicU64::new(1);
static SPAWN_SCRATCH: AtomicUsize = AtomicUsize::new(0);
static SPAWN_LOCK: Lock<()> = Lock::new(());

static OBJECTS: Lock<Vec<(u64, Object)>> = Lock::new(Vec::new());
static MEMORIES: Lock<Vec<(u64, Memory)>> = Lock::new(Vec::new());
static LENTS: Lock<Vec<(u64, Lent)>> = Lock::new(Vec::new());
static CHILDREN: Lock<Vec<(u64, Child)>> = Lock::new(Vec::new());

pub fn init(info: &'static ProcessInfo) {
    PROCESS_INFO.store(info as *const ProcessInfo as *mut ProcessInfo, Ordering::Release);
}

fn process_info() -> Option<&'static ProcessInfo> {
    let p = PROCESS_INFO.load(Ordering::Acquire);
    if p.is_null() {
        None
    } else {
        // SAFETY: stored from `&'static ProcessInfo` during startup.
        Some(unsafe { &*p })
    }
}

fn next_handle_id() -> u64 {
    NEXT_ID.fetch_add(1, Ordering::Relaxed)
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
pub unsafe extern "C" fn __silica_sys_native_obj_new(ty: u32, bits: u8, slot_out: *mut u64) -> u64 {
    let Some(obj_ty) = u32_to_obj_type(ty) else { return 0 };
    if slot_out.is_null() {
        return 0;
    }
    let Ok(obj) = Object::new(obj_ty, bits) else { return 0 };
    let cap = obj.cap().0;
    let id = next_handle_id();
    OBJECTS.lock().push((id, obj));
    // SAFETY: caller's output pointer.
    unsafe { slot_out.write(cap) };
    id
}

#[unsafe(no_mangle)]
pub extern "C" fn __silica_sys_native_obj_destroy(handle_id: u64) -> i32 {
    let removed = {
        let mut objs = OBJECTS.lock();
        objs.iter().position(|(id, _)| *id == handle_id).map(|i| objs.swap_remove(i).1)
    };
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
    let id = next_handle_id();
    MEMORIES.lock().push((id, mem));
    // SAFETY: caller's output pointers.
    unsafe {
        cap_out.write(cap);
        addr_out.write(addr);
    }
    id
}

#[unsafe(no_mangle)]
pub extern "C" fn __silica_sys_native_mem_free(handle_id: u64) -> i32 {
    let removed = {
        let mut mems = MEMORIES.lock();
        mems.iter().position(|(id, _)| *id == handle_id).map(|i| mems.swap_remove(i).1)
    };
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
    let id = next_handle_id();
    LENTS.lock().push((id, lent));
    // SAFETY: caller's output pointer.
    unsafe { addr_out.write(addr) };
    id
}

#[unsafe(no_mangle)]
pub extern "C" fn __silica_sys_native_peer_unmap(handle_id: u64) -> i32 {
    let removed = {
        let mut lents = LENTS.lock();
        lents.iter().position(|(id, _)| *id == handle_id).map(|i| lents.swap_remove(i).1)
    };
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
        return -8;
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

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __silica_sys_native_proc_spawn(
    image_ptr: *const u8,
    image_len: usize,
    mem_bits: u8,
    aspace_bits: u8,
    space_bits: u8,
    stack_bits: u8,
    id: u64,
    exit_ep: u64,
    fault_ep: u64,
    grants_ptr: *const NativeGrant,
    grant_count: usize,
    args_ptr: *const u64,
    opts_ptr: *const u8,
    opts_len: usize,
) -> u64 {
    if image_ptr.is_null() || image_len == 0 {
        return 0;
    }
    let Some(info) = process_info() else { return 0 };
    let _guard = SPAWN_LOCK.lock();
    let scratch = match SPAWN_SCRATCH.load(Ordering::Relaxed) {
        0 => {
            let Some(addr) = silica_rt::mem::reserve(1 << 20, 1 << 20) else { return 0 };
            SPAWN_SCRATCH.store(addr, Ordering::Relaxed);
            addr
        }
        addr => addr,
    };
    let mut parent = Parent::of(info, Cap(exit_ep), scratch);
    parent.fault = Cap(fault_ep);

    // SAFETY: caller's ELF image slice.
    let image = unsafe { core::slice::from_raw_parts(image_ptr, image_len) };
    let mut grants = Vec::with_capacity(grant_count);
    if grant_count > 0 && !grants_ptr.is_null() {
        // SAFETY: caller's `NativeGrant` array.
        let slice = unsafe { core::slice::from_raw_parts(grants_ptr, grant_count) };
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
    let mut args = [0u64; 8];
    if !args_ptr.is_null() {
        // SAFETY: caller's 8-element args array.
        let slice = unsafe { core::slice::from_raw_parts(args_ptr, 8) };
        args.copy_from_slice(slice);
    }
    let opts = if opts_len > 0 && !opts_ptr.is_null() {
        // SAFETY: caller's options slice.
        unsafe { core::slice::from_raw_parts(opts_ptr, opts_len) }
    } else {
        &[]
    };
    let mut prog = Program::new(image, id);
    prog.mem_bits = mem_bits;
    if aspace_bits != 0 {
        prog.aspace_bits = aspace_bits;
    }
    if space_bits != 0 {
        prog.space_bits = space_bits;
    }
    if stack_bits != 0 {
        prog.stack_bits = stack_bits;
    }
    prog.grants = &grants;
    prog.args = args;
    prog.options = opts;

    let Ok(child) = silica_proc::spawn(&parent, &prog) else { return 0 };
    let cid = next_handle_id();
    CHILDREN.lock().push((cid, child));
    cid
}

#[unsafe(no_mangle)]
pub extern "C" fn __silica_sys_native_proc_destroy(child_handle: u64) -> i32 {
    let removed = {
        let mut children = CHILDREN.lock();
        children.iter().position(|(id, _)| *id == child_handle).map(|i| children.swap_remove(i).1)
    };
    let Some(child) = removed else { return ENOENT };
    let res = child.destroy();
    let _ = silica_rt::mem::trim();
    if res.is_ok() { 0 } else { EIO }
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
    let mut children = CHILDREN.lock();
    let Some((_, child)) = children.iter_mut().find(|(id, _)| *id == child_handle) else {
        return 0;
    };
    let msg = sys::Message {
        info: MsgInfo::new(label, 4),
        badge: 0,
        words: [w0, w1, w2, w3],
    };
    i32::from(child.answer_peer_fault(&msg))
}
