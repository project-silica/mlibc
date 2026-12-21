//! Silica native `mlibc` sysdeps runtime (`libsilica_sysdeps.a`).
//!
//! Starts the process via `silica_rt::main!`, initializes Silica's Untyped
//! memory, CapSpace, threads, and capability-confined FS/Net tables, builds
//! the SysV startup stack (`argc`/`argv`/`envp`/`auxv`), and hands control to
//! `crt1.o` -> `__mlibc_entry` -> `main`.
//!
//! Exports only `__silica_sys_*` symbols (plus `_start` from `libsys`) so
//! `rust-objcopy` localizes internal Rust `core`/`alloc` symbols and user
//! C/C++/Rust `std` binaries never see symbol collisions.
#![no_std]
#![allow(unsafe_code)]
#![allow(clippy::missing_safety_doc)]

extern crate alloc;

mod dir_grants;
mod faults;
mod flock;
mod fs;
mod loader;
mod mem;
mod native;
mod net;
mod pipe;
mod process_pipe;
mod sync;
mod threads;

use alloc::vec::Vec;
use core::ffi::{CStr, c_char, c_void};
use core::sync::atomic::{AtomicU64, Ordering};
use libc::*;
use silica_rt::ProcessInfo;

static NUM_CPUS: AtomicU64 = AtomicU64::new(1);
static PID: core::sync::atomic::AtomicI32 = core::sync::atomic::AtomicI32::new(1);

#[unsafe(no_mangle)]
pub extern "C" fn __silica_rt_start(
    info: &'static ProcessInfo,
    enter: extern "C" fn(*const usize) -> !,
) -> ! {
    silica_rt::init_process(info);
    let entry_stack = build_entry_stack(info);
    enter(entry_stack)
}

fn c_string(bytes: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(bytes.len() + 1);
    v.extend_from_slice(bytes);
    v.push(0);
    v
}

// A command launched by std has a data-only startup record. Encode each
// argument and environment entry as a separate hexadecimal word so that
// even a value containing " dirs=..." cannot be parsed as a grant by
// silica_rt::option. Reject malformed records before calling user code.
fn command_word(word: &str) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(word.len() / 2 + 1);
    let mut chars = word.chars();
    while let Some(high) = chars.next() {
        let (Some(hi), Some(lo)) = (high.to_digit(16), chars.next().and_then(|c| c.to_digit(16))) else {
            silica_rt::exit(1);
        };
        let byte = (hi * 16 + lo) as u8;
        if byte == 0 {
            silica_rt::exit(1);
        }
        bytes.push(byte);
    }
    bytes.push(0);
    bytes
}

fn build_entry_stack(info: &'static ProcessInfo) -> *const usize {
    NUM_CPUS.store(info.cpus.max(1), Ordering::Relaxed);
    let pid = i32::try_from(info.pid.max(1)).unwrap_or(1);
    PID.store(pid, Ordering::Relaxed);
    native::init(info);
    threads::start_main();
    fs::start(info);

    let mut owned: Vec<Vec<u8>> = Vec::new();
    let mut argv_indices: Vec<usize> = Vec::new();
    let mut env_indices: Vec<usize> = Vec::new();
    let options = silica_rt::options();
    if let Some(record) = options.strip_prefix("command-v1 ") {
        for w in record.split(' ') {
            if let Some(arg) = w.strip_prefix('a') {
                argv_indices.push(owned.len());
                owned.push(command_word(arg));
            } else if let Some(entry) = w.strip_prefix('e') {
                let kv = command_word(entry);
                if kv[0] == b'=' || !kv.contains(&b'=') {
                    silica_rt::exit(1);
                }
                env_indices.push(owned.len());
                owned.push(kv);
            } else {
                silica_rt::exit(1);
            }
        }
        if argv_indices.is_empty() {
            silica_rt::exit(1);
        }
    } else {
        let name = silica_rt::option("name").unwrap_or("program");
        owned.push(c_string(name.as_bytes()));
        argv_indices.push(0);
        for w in options.split_ascii_whitespace() {
            if let Some(arg_val) = w.strip_prefix("arg=") {
                argv_indices.push(owned.len());
                owned.push(c_string(arg_val.as_bytes()));
            } else if w.contains('=') {
                env_indices.push(owned.len());
                owned.push(c_string(w.as_bytes()));
            } else if !w.is_empty() {
                let mut kv = Vec::with_capacity(w.len() + 3);
                kv.extend_from_slice(w.as_bytes());
                kv.extend_from_slice(b"=1\0");
                env_indices.push(owned.len());
                owned.push(kv);
            }
        }
    }
    let mut rand_bytes = alloc::boxed::Box::new([0u8; 16]);
    silica_rt::random::fill(&mut *rand_bytes);
    let rand_ptr = alloc::boxed::Box::leak(rand_bytes).as_ptr() as usize;

    let owned = owned.leak();
    let mut stack: Vec<usize> = Vec::with_capacity(32 + argv_indices.len() + env_indices.len());
    // argc
    stack.push(argv_indices.len());
    // argv[0..argc], NULL
    for idx in argv_indices {
        stack.push(owned[idx].as_ptr() as usize);
    }
    stack.push(0);
    // envp..., NULL
    for idx in env_indices {
        stack.push(owned[idx].as_ptr() as usize);
    }
    stack.push(0);
    let mut aux = |tag: c_ulong, value: usize| stack.extend([tag as usize, value]);
    if info.phdr != 0 && info.phnum != 0 {
        aux(AT_PHDR, info.phdr as usize);
        aux(AT_PHENT, info.phent as usize);
        aux(AT_PHNUM, info.phnum as usize);
    }
    aux(AT_PAGESZ, 4096);
    if info.interp_base != 0 {
        aux(AT_BASE, info.interp_base as usize);
    }
    if info.entry != 0 {
        aux(AT_ENTRY, info.entry as usize);
    }
    aux(AT_RANDOM, rand_ptr);
    aux(AT_NULL, 0);

    stack.leak().as_ptr()
}

/// Bootstrap entry for `ld-silica.so` (dynamic PIE): initializes `silica_rt`,
/// builds the SysV startup stack, and returns it to `rtld_entry.S` -> `interpreterMain`.
#[unsafe(no_mangle)]
pub extern "C" fn __silica_rtld_bootstrap(info: &'static ProcessInfo) -> *const usize {
    // Initialize silica_rt core state (clock, random, IPC, Untyped) without exiting.
    silica_rt::init_process(info);
    build_entry_stack(info)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __silica_sys_loader_open(
    soname: *const c_char,
    len: usize,
    fd_out: *mut i32,
) -> i32 {
    if soname.is_null() || fd_out.is_null() {
        return EFAULT;
    }
    // SAFETY: caller's UTF-8 buffer of `len` bytes.
    let bytes = unsafe { core::slice::from_raw_parts(soname as *const u8, len) };
    let Ok(name) = core::str::from_utf8(bytes) else {
        return EINVAL;
    };
    match loader::open(name) {
        Ok(fd) => {
            // SAFETY: caller's output pointer.
            unsafe { fd_out.write(fd) };
            0
        }
        Err(e) => e,
    }
}

unsafe fn c_bytes<'a>(p: *const c_char) -> Result<&'a [u8], i32> {
    if p.is_null() {
        return Err(EFAULT);
    }
    // SAFETY: caller passes a NUL-terminated C string.
    Ok(unsafe { CStr::from_ptr(p) }.to_bytes())
}

// ---- Core process, logging, clocks, entropy ---------------------------------

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __silica_sys_log(msg: *const c_char, len: usize) {
    if msg.is_null() || len == 0 {
        return;
    }
    // SAFETY: caller's buffer of `len` bytes.
    let bytes = unsafe { core::slice::from_raw_parts(msg as *const u8, len) };
    fs::write_log(bytes);
}

#[unsafe(no_mangle)]
pub extern "C" fn __silica_sys_exit(status: i32) -> ! {
    silica_rt::exit(i64::from(status))
}

#[unsafe(no_mangle)]
pub extern "C" fn __silica_sys_yield() {
    silica_rt::sys::yield_now();
}

#[unsafe(no_mangle)]
pub extern "C" fn __silica_sys_getpid() -> i32 {
    PID.load(Ordering::Relaxed)
}

#[unsafe(no_mangle)]
pub extern "C" fn __silica_sys_gettid() -> i32 {
    threads::gettid()
}

#[unsafe(no_mangle)]
pub extern "C" fn __silica_sys_num_cpus() -> u64 {
    NUM_CPUS.load(Ordering::Relaxed)
}

#[unsafe(no_mangle)]
pub extern "C" fn __silica_sys_mem_available() -> u64 {
    silica_rt::mem::available()
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __silica_sys_clock_get(
    clock: i32,
    secs: *mut i64,
    nanos: *mut i64,
) -> i32 {
    if secs.is_null() || nanos.is_null() {
        return EFAULT;
    }
    let ns = match clock {
        CLOCK_REALTIME | CLOCK_REALTIME_COARSE => {
            silica_rt::time::now().map_or_else(threads::now, |w| w.ns)
        }
        CLOCK_MONOTONIC | CLOCK_MONOTONIC_RAW | CLOCK_MONOTONIC_COARSE | CLOCK_BOOTTIME => {
            threads::now()
        }
        CLOCK_PROCESS_CPUTIME_ID => threads::program_cpu_ns(),
        CLOCK_THREAD_CPUTIME_ID => threads::thread_cpu_ns(),
        _ => return EINVAL,
    };
    // SAFETY: caller's output pointers.
    unsafe {
        secs.write((ns / 1_000_000_000) as i64);
        nanos.write((ns % 1_000_000_000) as i64);
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn __silica_sys_sleep(secs: i64, nanos: i64) -> i32 {
    if secs < 0 || nanos < 0 || nanos >= 1_000_000_000 {
        return EINVAL;
    }
    let ns = (secs as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(nanos as u64);
    threads::sleep_ns(ns);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __silica_sys_getentropy(buf: *mut c_void, len: usize) -> i32 {
    if buf.is_null() && len != 0 {
        return EFAULT;
    }
    if len > 0 {
        // SAFETY: caller's writable buffer of `len` bytes.
        let out = unsafe { core::slice::from_raw_parts_mut(buf as *mut u8, len) };
        silica_rt::random::fill(out);
    }
    0
}

// ---- Memory -----------------------------------------------------------------

#[unsafe(no_mangle)]
pub extern "C" fn __silica_sys_malloc(size: usize) -> *mut c_void {
    mem::heap_malloc(size) as *mut c_void
}

#[unsafe(no_mangle)]
pub extern "C" fn __silica_sys_malloc_aligned(size: usize, align: usize) -> *mut c_void {
    mem::heap_malloc_aligned(size, align) as *mut c_void
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __silica_sys_free(ptr: *mut c_void) {
    // SAFETY: caller's heap pointer.
    unsafe { mem::heap_free(ptr as *mut u8) };
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __silica_sys_realloc(ptr: *mut c_void, size: usize) -> *mut c_void {
    // SAFETY: caller's heap pointer.
    unsafe { mem::heap_realloc(ptr as *mut u8, size) as *mut c_void }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __silica_sys_usable_size(ptr: *mut c_void) -> usize {
    // SAFETY: caller's heap pointer.
    unsafe { mem::heap_usable_size(ptr as *mut u8) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __silica_sys_anon_alloc(size: usize, out: *mut *mut c_void) -> i32 {
    if out.is_null() {
        return EFAULT;
    }
    match mem::anon_alloc(size) {
        Ok(p) => {
            // SAFETY: caller's output pointer.
            unsafe { out.write(p as *mut c_void) };
            0
        }
        Err(e) => e,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn __silica_sys_anon_free(ptr: *mut c_void, size: usize) -> i32 {
    mem::anon_free(ptr as *mut u8, size).err().unwrap_or(0)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __silica_sys_vm_map(
    hint: *mut c_void,
    size: usize,
    prot: i32,
    flags: i32,
    fd: i32,
    offset: i64,
    out: *mut *mut c_void,
) -> i32 {
    if out.is_null() {
        return EFAULT;
    }
    match mem::vm_map(hint as *mut u8, size, prot, flags, fd, offset) {
        Ok(p) => {
            // SAFETY: caller's output pointer.
            unsafe { out.write(p as *mut c_void) };
            0
        }
        Err(e) => e,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn __silica_sys_vm_unmap(ptr: *mut c_void, size: usize) -> i32 {
    mem::vm_unmap(ptr as *mut u8, size).err().unwrap_or(0)
}

#[unsafe(no_mangle)]
pub extern "C" fn __silica_sys_vm_protect(ptr: *mut c_void, size: usize, prot: i32) -> i32 {
    mem::vm_protect(ptr as *mut u8, size, prot)
        .err()
        .unwrap_or(0)
}

#[unsafe(no_mangle)]
pub extern "C" fn __silica_sys_vm_madvise(ptr: *mut c_void, size: usize, advice: i32) -> i32 {
    mem::vm_madvise(ptr as *mut u8, size, advice)
        .err()
        .unwrap_or(0)
}

// ---- Threads, TCB, futex ----------------------------------------------------

#[unsafe(no_mangle)]
pub extern "C" fn __silica_sys_tcb_set(tcb: *mut c_void) -> i32 {
    threads::tcb_set(tcb)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __silica_sys_thread_spawn(
    enter: threads::EnterFn,
    entry: *mut c_void,
    user_arg: *mut c_void,
    tcb: *mut c_void,
    tp: *mut c_void,
    stack_top: *mut c_void,
    stack_alloc_base: *mut c_void,
    stack_alloc_len: usize,
    tid_out: *mut i32,
) -> i32 {
    if tid_out.is_null() {
        return EFAULT;
    }
    match threads::spawn(
        enter,
        entry,
        user_arg,
        tcb,
        tp,
        stack_top,
        stack_alloc_base,
        stack_alloc_len,
    ) {
        Ok(tid) => {
            // SAFETY: caller's output pointer.
            unsafe { tid_out.write(tid) };
            0
        }
        Err(e) => e,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn __silica_sys_threads_reap() {
    threads::reap_dead(false)
}

#[unsafe(no_mangle)]
pub extern "C" fn __silica_sys_threads_reap_wait() {
    threads::reap_dead(true)
}

#[unsafe(no_mangle)]
pub extern "C" fn __silica_sys_thread_exit() -> ! {
    threads::thread_exit()
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __silica_sys_main_stack_info(
    stack_base_out: *mut *mut c_void,
    stack_size_out: *mut usize,
) -> i32 {
    if stack_base_out.is_null() || stack_size_out.is_null() {
        return EINVAL;
    }
    match native::main_stack_info() {
        Some((base, size)) => {
            // SAFETY: caller's output pointers.
            unsafe {
                stack_base_out.write(base as *mut c_void);
                stack_size_out.write(size);
            }
            0
        }
        None => ENOENT,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn __silica_sys_futex_wait(
    word: *mut i32,
    expected: i32,
    has_timeout: i32,
    secs: i64,
    nanos: i64,
) -> i32 {
    let timeout = if has_timeout != 0 {
        if secs < 0 || nanos < 0 || nanos >= 1_000_000_000 {
            return EINVAL;
        }
        Some(
            (secs as u64)
                .saturating_mul(1_000_000_000)
                .saturating_add(nanos as u64),
        )
    } else {
        None
    };
    threads::futex_wait(word as usize, expected as u32, timeout)
}

#[unsafe(no_mangle)]
pub extern "C" fn __silica_sys_futex_wake(word: *mut i32, all: i32) -> i32 {
    threads::futex_wake(word as usize, all != 0)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __silica_sys_thread_setname(tid: i32, name: *const c_char) -> i32 {
    let Ok(bytes) = (unsafe { c_bytes(name) }) else {
        return EFAULT;
    };
    threads::set_name(tid, bytes)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __silica_sys_thread_getname(
    tid: i32,
    buf: *mut c_char,
    len: usize,
) -> i32 {
    if buf.is_null() || len == 0 {
        return EINVAL;
    }
    // SAFETY: caller's writable buffer of `len` bytes.
    let out = unsafe { core::slice::from_raw_parts_mut(buf as *mut u8, len) };
    threads::get_name(tid, out)
}

// ---- Capability-scoped filesystem -------------------------------------------

#[repr(C)]
pub struct SilicaStatAbi {
    pub volume: u64,
    pub id: u64,
    pub size: u64,
    pub modified_ns: u64,
    pub kind: u32,
    pub readonly: i32,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __silica_sys_openat(
    dirfd: i32,
    path: *const c_char,
    flags: i32,
    _mode: u32,
    fd_out: *mut i32,
) -> i32 {
    if fd_out.is_null() {
        return EFAULT;
    }
    // SAFETY: caller's C string.
    let Ok(p) = (unsafe { c_bytes(path) }) else {
        return EFAULT;
    };
    match fs::openat(dirfd, p, flags) {
        Ok(fd) => {
            // SAFETY: caller's output pointer.
            unsafe { fd_out.write(fd) };
            0
        }
        Err(e) => e,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __silica_sys_read(
    fd: i32,
    buf: *mut c_void,
    count: usize,
    out: *mut isize,
) -> i32 {
    if out.is_null() || (buf.is_null() && count != 0) {
        return EFAULT;
    }
    // SAFETY: caller's writable buffer of `count` bytes.
    let slice = if count == 0 {
        &mut [][..]
    } else {
        unsafe { core::slice::from_raw_parts_mut(buf as *mut u8, count) }
    };
    match fs::read(fd, slice) {
        Ok(n) => {
            // SAFETY: caller's output pointer.
            unsafe { out.write(n as isize) };
            0
        }
        Err(e) => e,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __silica_sys_pread(
    fd: i32,
    buf: *mut c_void,
    count: usize,
    offset: i64,
    out: *mut isize,
) -> i32 {
    if out.is_null() || (buf.is_null() && count != 0) {
        return EFAULT;
    }
    if offset < 0 {
        return EINVAL;
    }
    // SAFETY: caller's writable buffer of `count` bytes.
    let slice = if count == 0 {
        &mut [][..]
    } else {
        unsafe { core::slice::from_raw_parts_mut(buf as *mut u8, count) }
    };
    match fs::pread(fd, slice, offset as u64) {
        Ok(n) => {
            // SAFETY: caller's output pointer.
            unsafe { out.write(n as isize) };
            0
        }
        Err(e) => e,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __silica_sys_write(
    fd: i32,
    buf: *const c_void,
    count: usize,
    out: *mut isize,
) -> i32 {
    if out.is_null() || (buf.is_null() && count != 0) {
        return EFAULT;
    }
    // SAFETY: caller's readable buffer of `count` bytes.
    let slice = if count == 0 {
        &[][..]
    } else {
        unsafe { core::slice::from_raw_parts(buf as *const u8, count) }
    };
    match fs::write(fd, slice) {
        Ok(n) => {
            // SAFETY: caller's output pointer.
            unsafe { out.write(n as isize) };
            0
        }
        Err(e) => e,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __silica_sys_pwrite(
    fd: i32,
    buf: *const c_void,
    count: usize,
    offset: i64,
    out: *mut isize,
) -> i32 {
    if out.is_null() || (buf.is_null() && count != 0) {
        return EFAULT;
    }
    if offset < 0 {
        return EINVAL;
    }
    // SAFETY: caller's readable buffer of `count` bytes.
    let slice = if count == 0 {
        &[][..]
    } else {
        unsafe { core::slice::from_raw_parts(buf as *const u8, count) }
    };
    match fs::pwrite(fd, slice, offset as u64) {
        Ok(n) => {
            // SAFETY: caller's output pointer.
            unsafe { out.write(n as isize) };
            0
        }
        Err(e) => e,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __silica_sys_seek(
    fd: i32,
    offset: i64,
    whence: i32,
    new_offset: *mut i64,
) -> i32 {
    if new_offset.is_null() {
        return EFAULT;
    }
    match fs::seek(fd, offset, whence) {
        Ok(pos) => {
            // SAFETY: caller's output pointer.
            unsafe { new_offset.write(pos) };
            0
        }
        Err(e) => e,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn __silica_sys_close(fd: i32) -> i32 {
    fs::close(fd).err().unwrap_or(0)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __silica_sys_stat(
    target: i32,
    fd: i32,
    path: *const c_char,
    _flags: i32,
    out: *mut SilicaStatAbi,
) -> i32 {
    if out.is_null() {
        return EFAULT;
    }
    let r = match target {
        1 => unsafe { c_bytes(path) }.and_then(|p| fs::stat_path(AT_FDCWD, p)),
        2 => fs::stat_fd(fd),
        3 => unsafe { c_bytes(path) }.and_then(|p| fs::stat_path(fd, p)),
        _ => Err(EINVAL),
    };
    match r {
        Ok(s) => {
            // SAFETY: caller's output struct.
            unsafe {
                out.write(SilicaStatAbi {
                    volume: s.volume,
                    id: s.id,
                    size: s.size,
                    modified_ns: s.modified_ns,
                    kind: s.kind,
                    readonly: i32::from(s.readonly),
                });
            }
            0
        }
        Err(e) => e,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __silica_sys_read_entries(
    fd: i32,
    buf: *mut c_void,
    max_size: usize,
    bytes_read: *mut usize,
) -> i32 {
    if bytes_read.is_null() || (buf.is_null() && max_size != 0) {
        return EFAULT;
    }
    // SAFETY: caller's writable buffer of `max_size` bytes.
    let slice = if max_size == 0 {
        &mut [][..]
    } else {
        unsafe { core::slice::from_raw_parts_mut(buf as *mut u8, max_size) }
    };
    match fs::read_entries(fd, slice) {
        Ok(n) => {
            // SAFETY: caller's output pointer.
            unsafe { bytes_read.write(n) };
            0
        }
        Err(e) => e,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __silica_sys_dup(fd: i32, flags: i32, newfd: *mut i32) -> i32 {
    if newfd.is_null() {
        return EFAULT;
    }
    match fs::dup(fd, flags, 0) {
        Ok(n) => {
            // SAFETY: caller's output pointer.
            unsafe { newfd.write(n) };
            0
        }
        Err(e) => e,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn __silica_sys_dup2(fd: i32, flags: i32, newfd: i32) -> i32 {
    fs::dup2(fd, flags, newfd).err().unwrap_or(0)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __silica_sys_fcntl(fd: i32, cmd: i32, arg: i64, result: *mut i32) -> i32 {
    if result.is_null() {
        return EFAULT;
    }
    match fs::fcntl(fd, cmd, arg) {
        Ok(v) => {
            // SAFETY: caller's output pointer.
            unsafe { result.write(v) };
            0
        }
        Err(e) => e,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn __silica_sys_fsync(fd: i32) -> i32 {
    fs::fsync(fd).err().unwrap_or(0)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __silica_sys_truncate(path: *const c_char, size: u64) -> i32 {
    // SAFETY: caller's C string.
    let Ok(p) = (unsafe { c_bytes(path) }) else {
        return EFAULT;
    };
    fs::truncate(p, size).err().unwrap_or(0)
}

#[unsafe(no_mangle)]
pub extern "C" fn __silica_sys_ftruncate(fd: i32, size: u64) -> i32 {
    fs::ftruncate(fd, size).err().unwrap_or(0)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __silica_sys_mkdirat(dirfd: i32, path: *const c_char, _mode: u32) -> i32 {
    // SAFETY: caller's C string.
    let Ok(p) = (unsafe { c_bytes(path) }) else {
        return EFAULT;
    };
    fs::mkdirat(dirfd, p).err().unwrap_or(0)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __silica_sys_unlinkat(dirfd: i32, path: *const c_char, flags: i32) -> i32 {
    // SAFETY: caller's C string.
    let Ok(p) = (unsafe { c_bytes(path) }) else {
        return EFAULT;
    };
    fs::unlinkat(dirfd, p, flags).err().unwrap_or(0)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __silica_sys_renameat(
    olddirfd: i32,
    old_path: *const c_char,
    newdirfd: i32,
    new_path: *const c_char,
    replace: i32,
) -> i32 {
    // SAFETY: caller's C strings.
    let Ok(old) = (unsafe { c_bytes(old_path) }) else {
        return EFAULT;
    };
    let Ok(new) = (unsafe { c_bytes(new_path) }) else {
        return EFAULT;
    };
    fs::renameat(olddirfd, old, newdirfd, new, replace != 0)
        .err()
        .unwrap_or(0)
}

#[unsafe(no_mangle)]
pub extern "C" fn __silica_sys_flock(fd: i32, operation: i32) -> i32 {
    flock::flock(fd, operation).err().unwrap_or(0)
}

#[unsafe(no_mangle)]
pub extern "C" fn __silica_sys_flock_timed(fd: i32, operation: i32, timeout_ns: u64) -> i32 {
    flock::flock_timed(fd, operation, timeout_ns)
        .err()
        .unwrap_or(0)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __silica_sys_getcwd(buf: *mut c_char, size: usize) -> i32 {
    if buf.is_null() || size == 0 {
        return EINVAL;
    }
    // SAFETY: caller's buffer of `size` bytes.
    let slice = unsafe { core::slice::from_raw_parts_mut(buf as *mut u8, size) };
    fs::getcwd(slice).err().unwrap_or(0)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __silica_sys_chdir(path: *const c_char) -> i32 {
    // SAFETY: caller's C string.
    let Ok(p) = (unsafe { c_bytes(path) }) else {
        return EFAULT;
    };
    fs::chdir(p).err().unwrap_or(0)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __silica_sys_pipe(fds: *mut i32, flags: i32) -> i32 {
    if fds.is_null() {
        return EFAULT;
    }
    match fs::pipe(flags) {
        Ok((r, w)) => {
            // SAFETY: caller's 2-element `int` array.
            unsafe {
                fds.write(r);
                fds.add(1).write(w);
            }
            0
        }
        Err(e) => e,
    }
}

// ---- Capability-scoped networking -------------------------------------------

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __silica_sys_socket(
    family: i32,
    ty: i32,
    protocol: i32,
    fd_out: *mut i32,
) -> i32 {
    if fd_out.is_null() {
        return EFAULT;
    }
    match net::socket(family, ty, protocol) {
        Ok(fd) => {
            // SAFETY: caller's output pointer.
            unsafe { fd_out.write(fd) };
            0
        }
        Err(e) => e,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __silica_sys_bind(fd: i32, addr: *const c_void, addrlen: u32) -> i32 {
    // SAFETY: caller's sockaddr buffer.
    unsafe { net::bind(fd, addr as *const u8, addrlen) }
        .err()
        .unwrap_or(0)
}

#[unsafe(no_mangle)]
pub extern "C" fn __silica_sys_listen(fd: i32, _backlog: i32) -> i32 {
    net::listen(fd).err().unwrap_or(0)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __silica_sys_accept(
    fd: i32,
    newfd: *mut i32,
    addr: *mut c_void,
    addrlen: *mut u32,
    flags: i32,
) -> i32 {
    if newfd.is_null() {
        return EFAULT;
    }
    // SAFETY: caller's sockaddr buffer and length pointer.
    match unsafe { net::accept(fd, addr as *mut u8, addrlen, flags) } {
        Ok(n) => {
            // SAFETY: caller's output pointer.
            unsafe { newfd.write(n) };
            0
        }
        Err(e) => e,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __silica_sys_connect(fd: i32, addr: *const c_void, addrlen: u32) -> i32 {
    // SAFETY: caller's sockaddr buffer.
    unsafe { net::connect(fd, addr as *const u8, addrlen) }
        .err()
        .unwrap_or(0)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __silica_sys_sendto(
    fd: i32,
    buf: *const c_void,
    len: usize,
    flags: i32,
    addr: *const c_void,
    addrlen: u32,
    out: *mut isize,
) -> i32 {
    if out.is_null() || (buf.is_null() && len != 0) {
        return EFAULT;
    }
    // SAFETY: caller's readable buffer of `len` bytes.
    let slice = if len == 0 {
        &[][..]
    } else {
        unsafe { core::slice::from_raw_parts(buf as *const u8, len) }
    };
    // SAFETY: destination sockaddr forwarded to `net::sendto`.
    match unsafe { net::sendto(fd, slice, flags, addr as *const u8, addrlen) } {
        Ok(n) => {
            // SAFETY: caller's output pointer.
            unsafe { out.write(n as isize) };
            0
        }
        Err(e) => e,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __silica_sys_recvfrom(
    fd: i32,
    buf: *mut c_void,
    len: usize,
    flags: i32,
    addr: *mut c_void,
    addrlen: *mut u32,
    out: *mut isize,
) -> i32 {
    // SAFETY: the caller's pointers, by the same rules; no flags are asked for.
    unsafe {
        __silica_sys_recvmsg(
            fd,
            buf,
            len,
            flags,
            addr,
            addrlen,
            out,
            core::ptr::null_mut(),
        )
    }
}

/// `__silica_sys_recvfrom`, which also tells in `said` what of `MSG_TRUNC`
/// holds of what was received.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __silica_sys_recvmsg(
    fd: i32,
    buf: *mut c_void,
    len: usize,
    flags: i32,
    addr: *mut c_void,
    addrlen: *mut u32,
    out: *mut isize,
    said: *mut i32,
) -> i32 {
    if out.is_null() || (buf.is_null() && len != 0) {
        return EFAULT;
    }
    // SAFETY: caller's writable buffer of `len` bytes.
    let slice = if len == 0 {
        &mut [][..]
    } else {
        unsafe { core::slice::from_raw_parts_mut(buf as *mut u8, len) }
    };
    // SAFETY: source sockaddr output buffer forwarded to `net::recvfrom`.
    match unsafe { net::recvfrom(fd, slice, flags, addr as *mut u8, addrlen) } {
        Ok((n, cut)) => {
            // SAFETY: caller's output pointers.
            unsafe {
                out.write(n as isize);
                if !said.is_null() {
                    said.write(if cut { MSG_TRUNC } else { 0 });
                }
            }
            0
        }
        Err(e) => e,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn __silica_sys_shutdown(fd: i32, how: i32) -> i32 {
    net::shutdown(fd, how).err().unwrap_or(0)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __silica_sys_sockname(
    fd: i32,
    addr: *mut c_void,
    max_len: u32,
    actual_len: *mut u32,
    of_peer: i32,
) -> i32 {
    // SAFETY: caller's sockaddr buffer and length pointer.
    unsafe { net::sockname(fd, addr as *mut u8, max_len, actual_len, of_peer != 0) }
        .err()
        .unwrap_or(0)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __silica_sys_getsockopt(
    fd: i32,
    level: i32,
    optname: i32,
    buf: *mut c_void,
    len: *mut u32,
) -> i32 {
    // SAFETY: caller's option buffer and length pointer.
    unsafe { net::getsockopt(fd, level, optname, buf as *mut u8, len) }
        .err()
        .unwrap_or(0)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __silica_sys_setsockopt(
    fd: i32,
    level: i32,
    optname: i32,
    buf: *const c_void,
    len: u32,
) -> i32 {
    // SAFETY: caller's option buffer.
    unsafe { net::setsockopt(fd, level, optname, buf as *const u8, len) }
        .err()
        .unwrap_or(0)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __silica_sys_poll(
    fds: *mut libc::pollfd,
    count: usize,
    timeout_ns: i64,
    num_events: *mut i32,
) -> i32 {
    if num_events.is_null() || (fds.is_null() && count != 0) {
        return EFAULT;
    }
    // SAFETY: caller's `pollfd` array of `count` elements.
    let slice = if count == 0 {
        &mut [][..]
    } else {
        unsafe { core::slice::from_raw_parts_mut(fds, count) }
    };
    match net::poll(slice, timeout_ns) {
        Ok(n) => {
            // SAFETY: caller's output pointer.
            unsafe { num_events.write(n) };
            0
        }
        Err(e) => e,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __silica_sys_ioctl(
    fd: i32,
    request: u64,
    arg: *mut c_void,
    result: *mut i32,
) -> i32 {
    if result.is_null() {
        return EFAULT;
    }
    // SAFETY: caller's ioctl argument.
    match unsafe { net::ioctl(fd, request, arg as *mut u8) } {
        Ok(v) => {
            // SAFETY: caller's output pointer.
            unsafe { result.write(v) };
            0
        }
        Err(e) => e,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __silica_sys_dns_lookup(
    hostname: *const c_char,
    addrs_be: *mut u32,
    max_addrs: usize,
    out_count: *mut usize,
) -> i32 {
    if hostname.is_null() || out_count.is_null() || (addrs_be.is_null() && max_addrs != 0) {
        return EFAULT;
    }
    // SAFETY: caller's NUL-terminated hostname string.
    let Ok(name_bytes) = (unsafe { c_bytes(hostname) }) else {
        return EFAULT;
    };
    let Ok(name) = core::str::from_utf8(name_bytes) else {
        return EINVAL;
    };
    // SAFETY: caller's writable `u32` array of `max_addrs` elements.
    let slice = if max_addrs == 0 {
        &mut [][..]
    } else {
        unsafe { core::slice::from_raw_parts_mut(addrs_be, max_addrs) }
    };
    match net::dns_lookup(name, slice) {
        Ok(n) => {
            // SAFETY: caller's output pointer.
            unsafe { out_count.write(n) };
            0
        }
        Err(e) => e,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __silica_sys_dns_lookup_v2(
    hostname: *const c_char,
    family: i32,
    out_addrs: *mut net::SilicaDnsAddrAbi,
    max_addrs: usize,
    out_count: *mut usize,
) -> i32 {
    if hostname.is_null() || out_count.is_null() || (out_addrs.is_null() && max_addrs != 0) {
        return EFAULT;
    }
    // SAFETY: caller's NUL-terminated hostname string.
    let Ok(name_bytes) = (unsafe { c_bytes(hostname) }) else {
        return EFAULT;
    };
    let Ok(name) = core::str::from_utf8(name_bytes) else {
        return EINVAL;
    };
    // SAFETY: caller's writable `SilicaDnsAddrAbi` array of `max_addrs` elements.
    let slice = if max_addrs == 0 {
        &mut [][..]
    } else {
        unsafe { core::slice::from_raw_parts_mut(out_addrs, max_addrs) }
    };
    match net::dns_lookup_v2(name, family, slice) {
        Ok(n) => {
            // SAFETY: caller's output pointer.
            unsafe { out_count.write(n) };
            0
        }
        Err(e) => e,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __silica_sys_inet_configured(ipv4: *mut i32, ipv6: *mut i32) -> i32 {
    let (v4, v6) = net::inet_configured();
    if !ipv4.is_null() {
        // SAFETY: caller's output pointer.
        unsafe { ipv4.write(i32::from(v4)) };
    }
    if !ipv6.is_null() {
        // SAFETY: caller's output pointer.
        unsafe { ipv6.write(i32::from(v6)) };
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn __silica_sys_fault_handle(
    handler: Option<faults::Handler>,
    spawn: faults::Spawn,
) -> i32 {
    faults::handle(handler, spawn).err().unwrap_or(0)
}

#[unsafe(no_mangle)]
pub extern "C" fn __silica_sys_fault_handle_ex(
    handler: Option<faults::HandlerEx>,
    spawn: faults::Spawn,
) -> i32 {
    faults::handle_ex(handler, spawn).err().unwrap_or(0)
}
