use crate::sync::{Lock, SpinLock};
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use libc::*;
use silica_rt::heap::Cache;
use silica_rt::mem::{Object, heap};
use silica_rt::sys::{self, Cap, ObjectType, Wait, block};
use silica_rt::thread::Thread;

pub type EnterFn = unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void);

pub struct Record {
    pub tid: i32,
    note: Object,
    woken: AtomicBool,
    exited: AtomicBool,
    ready_to_reap: AtomicBool,
    start_ns: u64,
    blocked_ns: AtomicU64,
    enter: Option<EnterFn>,
    entry: usize,
    user_arg: usize,
    tcb: usize,
    stack_alloc_base: usize,
    stack_alloc_len: usize,
    thread: Option<Thread>,
    name: SpinLock<[u8; 16]>,
    pub fault_handler: AtomicUsize,
    pub fault_handler_ex: AtomicUsize,
    pub not_brought_in: AtomicUsize,
    cache: UnsafeCell<Cache>,
}

impl Record {
    pub fn cap(&self) -> Cap {
        self.thread
            .as_ref()
            .map_or(silica_rt::slots::THREAD, Thread::cap)
    }
}

unsafe impl Send for Record {}
unsafe impl Sync for Record {}

struct Ptr(*const Record);
unsafe impl Send for Ptr {}

struct OwnedRec(*mut Record);
unsafe impl Send for OwnedRec {}

const FUTEX_BUCKETS: usize = 64;

static NEXT_TID: AtomicI32 = AtomicI32::new(2);
static LIVE_THREADS: AtomicUsize = AtomicUsize::new(1);
static LIVE_MAP: SpinLock<Vec<(i32, Cap, Ptr)>> = SpinLock::new(Vec::new());
static WAITERS: [SpinLock<Vec<(usize, Ptr)>>; FUTEX_BUCKETS] =
    [const { SpinLock::new(Vec::new()) }; FUTEX_BUCKETS];
static DEAD: Lock<Vec<OwnedRec>> = Lock::new(Vec::new());

pub fn donate_to_tid(tid: i32) {
    if tid <= 0 {
        return;
    }
    let cap = LIVE_MAP
        .lock()
        .iter()
        .find(|(t, ..)| *t == tid)
        .map(|(_, c, _)| *c);
    if let Some(c) = cap {
        let _ = sys::thread_donate(c);
    }
}

pub fn for_each_live(mut f: impl FnMut(*const Record, Cap)) {
    for (_, thread, record) in LIVE_MAP.lock().iter() {
        f(record.0, *thread);
    }
}

pub fn clear_my_boost() {
    if is_ready() {
        let _ = sys::thread_clear_boost(me().cap());
    }
}
static UNJOINED: Lock<Vec<usize>> = Lock::new(Vec::new());

unsafe extern "C" {
    fn __rtld_freeTcb(tcb: *mut c_void) -> i32;
}

#[inline]
fn bucket_for(addr: usize) -> &'static SpinLock<Vec<(usize, Ptr)>> {
    let h = (addr >> 2).wrapping_mul(0x9e37_79b9_7f4a_7c15usize);
    &WAITERS[(h >> 58) & (FUTEX_BUCKETS - 1)]
}

#[inline]
pub fn is_ready() -> bool {
    silica_rt::thread::runtime_word() != 0
}

pub fn me() -> &'static Record {
    let w = silica_rt::thread::runtime_word();
    unsafe { &*(w as *const Record) }
}

#[inline]
pub fn with_cache<R>(f: impl FnOnce(&mut Cache) -> R) -> R {
    if !is_ready() {
        return before_threads(f);
    }
    f(unsafe { &mut *me().cache.get() })
}

#[cold]
#[inline(never)]
fn before_threads<R>(f: impl FnOnce(&mut Cache) -> R) -> R {
    let mut cache = Cache::new();
    let r = f(&mut cache);
    heap::flush(&mut cache);
    r
}

pub fn gettid() -> i32 {
    let w = silica_rt::thread::runtime_word();
    if w == 0 {
        return 1;
    }
    unsafe { (*(w as *const Record)).tid }
}

pub fn now() -> u64 {
    silica_rt::clock().now()
}

pub fn program_cpu_ns() -> u64 {
    (0..silica_rt::thread::sched_count())
        .filter_map(silica_rt::thread::sched_cap)
        .filter_map(|c| silica_rt::sys::inspect_sched(c).ok())
        .fold(0, |ns, s| ns.saturating_add(s.consumed))
}

pub fn thread_cpu_ns() -> u64 {
    if !is_ready() {
        return 0;
    }
    let rec = me();
    let elapsed = now().saturating_sub(rec.start_ns);
    elapsed.saturating_sub(rec.blocked_ns.load(Ordering::Relaxed))
}

pub fn set_name(tid: i32, bytes: &[u8]) -> i32 {
    if !is_ready() {
        return 0;
    }
    let rec = me();
    if tid != 0 && tid != rec.tid {
        return ESRCH;
    }
    let mut name = [0u8; 16];
    let n = bytes.len().min(15);
    name[..n].copy_from_slice(&bytes[..n]);
    *rec.name.lock() = name;
    0
}

pub fn get_name(tid: i32, out: &mut [u8]) -> i32 {
    if !is_ready() {
        return ESRCH;
    }
    let rec = me();
    if tid != 0 && tid != rec.tid {
        return ESRCH;
    }
    let name = *rec.name.lock();
    let len = name.iter().position(|&b| b == 0).unwrap_or(15);
    if out.len() <= len {
        return ERANGE;
    }
    out[..len].copy_from_slice(&name[..len]);
    out[len] = 0;
    0
}

fn new_record(
    tid: i32,
    enter: Option<EnterFn>,
    entry: usize,
    user_arg: usize,
    tcb: usize,
    stack_alloc_base: usize,
    stack_alloc_len: usize,
) -> Option<Box<Record>> {
    let note = Object::new(ObjectType::Notification, 0).ok()?;
    Some(Box::new(Record {
        tid,
        note,
        woken: AtomicBool::new(false),
        exited: AtomicBool::new(false),
        ready_to_reap: AtomicBool::new(false),
        start_ns: now(),
        blocked_ns: AtomicU64::new(0),
        enter,
        entry,
        user_arg,
        tcb,
        stack_alloc_base,
        stack_alloc_len,
        thread: None,
        name: SpinLock::new([0u8; 16]),
        fault_handler: AtomicUsize::new(0),
        fault_handler_ex: AtomicUsize::new(0),
        not_brought_in: AtomicUsize::new(0),
        cache: UnsafeCell::new(Cache::new()),
    }))
}

pub fn start_main() {
    let rec =
        Box::into_raw(new_record(1, None, 0, 0, 0, 0, 0).unwrap_or_else(|| silica_rt::exit(-12)));
    LIVE_MAP
        .lock()
        .push((1, silica_rt::slots::THREAD, Ptr(rec)));
    let tp = block::thread_pointer();
    unsafe {
        (tp as *mut usize)
            .byte_offset(block::WORD_AT[block::RUNTIME])
            .write(rec as usize);
    }
}

pub fn tcb_set(tp_ptr: *mut c_void) -> i32 {
    if tp_ptr.is_null() {
        return EINVAL;
    }
    let ipc = block::word(block::IPC_BUFFER);
    let rt = block::word(block::RUNTIME);
    let tp = tp_ptr as usize;
    unsafe {
        block::init(tp, [ipc, rt]);
        block::set(tp);
    }
    0
}

pub fn reap_dead(wait_parked: bool) {
    let mut ready = Vec::new();
    {
        let mut dead = DEAD.lock();
        let mut i = 0;
        while i < dead.len() {
            let rec = unsafe { &*dead[i].0 };
            if !rec.ready_to_reap.load(Ordering::Acquire) {
                i += 1;
                continue;
            }
            if let Some(t) = &rec.thread {
                let parked = || {
                    sys::inspect_thread(t.cap())
                        .is_ok_and(|info| info.state == sys::THREAD_RECEIVING)
                };
                if !parked() {
                    if !wait_parked {
                        i += 1;
                        continue;
                    }
                    while !parked() {
                        sys::yield_now();
                    }
                }
            }
            ready.push(dead.swap_remove(i));
        }
    }
    let mut unjoined = UNJOINED.lock();
    unjoined.retain(|&tcb| unsafe { __rtld_freeTcb(tcb as *mut c_void) } == 0);
    for OwnedRec(ptr) in ready {
        let mut rec = unsafe { Box::from_raw(ptr) };
        let stack_base = rec.stack_alloc_base;
        let stack_len = rec.stack_alloc_len;
        drop(rec.thread.take());
        let Record { note, tcb, .. } = *rec;
        unsafe { note.destroy() };
        if unsafe { __rtld_freeTcb(tcb as *mut c_void) } == 0 {
            unjoined.push(tcb);
        }
        if stack_base != 0 && stack_len != 0 {
            let _ = crate::mem::vm_unmap(stack_base as *mut u8, stack_len);
        }
    }
}

extern "C" fn thread_trampoline(rec_addr: usize) -> ! {
    let rec = unsafe { &*(rec_addr as *const Record) };
    if let Some(enter) = rec.enter {
        unsafe {
            enter(
                rec.entry as *mut c_void,
                rec.user_arg as *mut c_void,
                rec.tcb as *mut c_void,
            )
        };
    }
    thread_exit()
}

pub fn spawn(
    enter: EnterFn,
    entry: *mut c_void,
    user_arg: *mut c_void,
    tcb: *mut c_void,
    tp_ptr: *mut c_void,
    stack_top: *mut c_void,
    stack_alloc_base: *mut c_void,
    stack_alloc_len: usize,
) -> Result<i32, i32> {
    if tcb.is_null() || tp_ptr.is_null() || stack_top.is_null() {
        if !stack_alloc_base.is_null() && stack_alloc_len != 0 {
            let _ = crate::mem::vm_unmap(stack_alloc_base as *mut u8, stack_alloc_len);
        }
        return Err(EINVAL);
    }
    let tid = NEXT_TID.fetch_add(1, Ordering::Relaxed);
    let Some(rec) = new_record(
        tid,
        Some(enter),
        entry as usize,
        user_arg as usize,
        tcb as usize,
        stack_alloc_base as usize,
        stack_alloc_len,
    ) else {
        if !stack_alloc_base.is_null() && stack_alloc_len != 0 {
            let _ = crate::mem::vm_unmap(stack_alloc_base as *mut u8, stack_alloc_len);
        }
        return Err(ENOMEM);
    };
    let rec_ptr = Box::into_raw(rec);
    let tp = tp_ptr as usize;
    let top = (stack_top as usize) & !15;
    let made = unsafe {
        block::init(tp, [0, rec_ptr as usize]);
        Thread::make(thread_trampoline, rec_ptr as usize, top, tp)
    };
    LIVE_THREADS.fetch_add(1, Ordering::AcqRel);
    let started = made.and_then(|thread| {
        let rec = unsafe { &mut *rec_ptr };
        let thread = rec.thread.insert(thread);
        LIVE_MAP.lock().push((tid, thread.cap(), Ptr(rec_ptr)));
        crate::faults::not_inherited(rec_ptr, thread.cap())?;
        thread.run()
    });
    match started {
        Ok(()) => {
            unsafe { (*rec_ptr).ready_to_reap.store(true, Ordering::Release) };
            Ok(tid)
        }
        Err(_) => {
            LIVE_MAP.lock().retain(|(t, ..)| *t != tid);
            LIVE_THREADS.fetch_sub(1, Ordering::AcqRel);
            let mut rec = unsafe { Box::from_raw(rec_ptr) };
            drop(rec.thread.take());
            let stack_base = rec.stack_alloc_base;
            let stack_len = rec.stack_alloc_len;
            let Record { note, .. } = *rec;
            unsafe { note.destroy() };
            if stack_base != 0 && stack_len != 0 {
                let _ = crate::mem::vm_unmap(stack_base as *mut u8, stack_len);
            }
            Err(EAGAIN)
        }
    }
}

pub fn serve_the_others() {
    LIVE_THREADS.fetch_sub(1, Ordering::AcqRel);
}

pub fn thread_exit() -> ! {
    let rec = me();
    with_cache(heap::flush);
    LIVE_MAP.lock().retain(|(t, ..)| *t != rec.tid);
    rec.exited.store(true, Ordering::Release);
    if LIVE_THREADS.fetch_sub(1, Ordering::AcqRel) == 1 {
        silica_rt::exit(0);
    }
    let note = rec.note.cap();
    if rec.thread.is_some() {
        DEAD.lock()
            .push(OwnedRec(rec as *const Record as *mut Record));
    }
    loop {
        let _ = sys::recv(note, Wait::Forever);
    }
}

pub fn futex_wait(addr: usize, expected: u32, timeout_ns: Option<u64>) -> i32 {
    if addr == 0 || !addr.is_multiple_of(4) {
        return EINVAL;
    }
    let me = me();
    let bucket = bucket_for(addr);
    {
        let mut w = bucket.lock();
        if unsafe { (*(addr as *const AtomicU32)).load(Ordering::SeqCst) } != expected {
            return EAGAIN;
        }
        me.woken.store(false, Ordering::Relaxed);
        w.push((addr, Ptr(me)));
    }
    let deadline = timeout_ns.map(|t| now().saturating_add(t));
    loop {
        let wait = deadline.map_or(Wait::Forever, |d| Wait::Until(d.max(2)));
        let t0 = now();
        let r = sys::recv(me.note.cap(), wait);
        me.blocked_ns
            .fetch_add(now().saturating_sub(t0), Ordering::Relaxed);
        if me.woken.load(Ordering::Acquire) {
            return 0;
        }
        if matches!(r, Err(sys::Error::Timeout)) || deadline.is_some_and(|d| now() >= d) {
            let mut w = bucket.lock();
            if let Some(i) = w.iter().position(|e| core::ptr::eq(e.1.0, me)) {
                w.swap_remove(i);
                return ETIMEDOUT;
            }
            return 0;
        }
    }
}

pub fn futex_wake(addr: usize, all: bool) -> i32 {
    let bucket = bucket_for(addr);
    let mut remaining = if all { usize::MAX } else { 1 };
    let mut batch = [Cap::NONE; 16];
    loop {
        let mut count = 0usize;
        {
            let mut w = bucket.lock();
            let mut i = 0;
            while i < w.len() && count < batch.len() && remaining > 0 {
                if w[i].0 == addr {
                    let (_, p) = w.swap_remove(i);
                    let r = unsafe { &*p.0 };
                    r.woken.store(true, Ordering::Release);
                    batch[count] = r.note.cap();
                    count += 1;
                    remaining -= 1;
                } else {
                    i += 1;
                }
            }
        }
        for &c in &batch[..count] {
            let _ = sys::signal(c);
        }
        if count < batch.len() || remaining == 0 {
            break;
        }
    }
    0
}

pub fn sleep_ns(ns: u64) {
    let until = now().saturating_add(ns);
    let rec = me();
    let note = rec.note.cap();
    while now() < until {
        let t0 = now();
        let _ = sys::recv(note, Wait::Until(until.max(2)));
        rec.blocked_ns
            .fetch_add(now().saturating_sub(t0), Ordering::Relaxed);
    }
}
