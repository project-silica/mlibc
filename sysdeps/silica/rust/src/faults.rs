use crate::process_pipe;
use crate::sync::{Lock, SpinLock};
use crate::threads::{self, Record};
use core::ffi::{c_int, c_void};
use core::sync::atomic::{AtomicU64, Ordering};
use libc::*;
use silica_rt::mem::{Object, PEER_BASE, PEER_END};
use silica_rt::slots;
use silica_rt::sys::{
    self, Cap, Error, FAULT_LABEL, FAULT_RESUME, Message, MsgInfo, ObjectType, Rights, Wait,
};

#[repr(C)]
pub struct Fault {
    ip: usize,
    sp: usize,
    fp: usize,
    address: usize,
    kind: c_int,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct FaultAction {
    pub ip: usize,
    pub sp: usize,
    pub arg0: usize,
    pub set_arg0: c_int,
}

pub type Handler = unsafe extern "C" fn(*const Fault) -> usize;

pub type HandlerEx = unsafe extern "C" fn(*const Fault, *mut FaultAction) -> c_int;

const PAGE: u64 = sys::Fault::Page as u64;

const GIVE_BACK: u64 = 1;

static FAULTS: AtomicU64 = AtomicU64::new(0);
static STARTING: Lock<()> = Lock::new(());

pub type Spawn =
    unsafe extern "C" fn(extern "C" fn(*mut c_void) -> *mut c_void, *mut c_void) -> c_int;

fn answering(spawn: Spawn) -> Result<Cap, i32> {
    let _one = STARTING.lock();
    let ep = FAULTS.load(Ordering::Acquire);
    if ep != 0 {
        return Ok(Cap(ep));
    }
    let endpoint = Object::new(ObjectType::Endpoint, 0).map_err(|_| ENOMEM)?;
    let ep = endpoint.cap();
    let err = unsafe { spawn(answer_faults, ep.0 as *mut c_void) };
    if err != 0 {
        unsafe { endpoint.destroy() };
        return Err(err);
    }
    core::mem::forget(endpoint);
    FAULTS.store(ep.0, Ordering::Release);
    Ok(ep)
}

static PAGER: AtomicU64 = AtomicU64::new(0);
static ROUTE: SpinLock<()> = SpinLock::new(());
const BEGIN: u64 = 2;

fn route(rec: *const Record, thread: Cap, ep: Cap) -> Result<(), Error> {
    let slot = silica_rt::ipc::free_slot().ok_or(Error::NoMemory)?;
    let set = sys::cap_derive(slots::SPACE, slot, ep, Rights::WRITE, rec as u64)
        .and_then(|()| sys::thread_configure(thread, Cap::KEEP, Cap::KEEP, Cap(slot), Cap::KEEP));
    let _ = unsafe { sys::cap_delete(Cap(slot)) };
    silica_rt::ipc::release_slot(slot);
    set
}

pub fn page() -> Result<(), i32> {
    if PAGER.load(Ordering::Acquire) != 0 {
        return Ok(());
    }
    let _one = STARTING.lock();
    if PAGER.load(Ordering::Acquire) != 0 {
        return Ok(());
    }
    let endpoint = Object::new(ObjectType::Endpoint, 0).map_err(|_| ENOMEM)?;
    let ep = endpoint.cap();
    if let Err(e) = process_pipe::helper(answer_pages, ep.0 as *mut c_void) {
        unsafe { endpoint.destroy() };
        return Err(e);
    }
    core::mem::forget(endpoint);
    match sys::call(ep, MsgInfo::new(BEGIN, 0), [0; 4]) {
        Ok(m) if m.info.label() == 0 => Ok(()),
        _ => Err(ENOMEM),
    }
}

fn begin(ep: Cap) -> Result<(), Error> {
    let _route = ROUTE.lock();
    PAGER.store(ep.0, Ordering::SeqCst);
    let me = threads::me() as *const Record;
    let mut done = Ok(());
    threads::for_each_live(|rec, thread| {
        if rec != me && done.is_ok() {
            done = route(rec, thread, ep);
        }
    });
    if done.is_err() {
        PAGER.store(0, Ordering::SeqCst);
    }
    done
}

unsafe extern "C" fn answer_pages(ep: *mut c_void) -> *mut c_void {
    let ep = Cap(ep as u64);
    threads::serve_the_others();
    loop {
        let Ok(m) = sys::recv(ep, Wait::Forever) else {
            continue;
        };
        if m.info.label() == BEGIN {
            let failed = begin(ep).is_err();
            let _ = sys::reply(MsgInfo::new(failed as u64, 0), [0; 4]);
            continue;
        }
        let [_, address, access, _] = m.words;
        let page = m.info.label() == FAULT_LABEL + PAGE;
        if page && (PEER_BASE..PEER_END).contains(&address) {
            touch(address);
        } else if !page || !crate::mem::bring_in(address as usize, access) {
            let rec = unsafe { &*(m.badge as *const Record) };
            rec.not_brought_in
                .store(address as usize, Ordering::Release);
            let handled = rec.fault_handler.load(Ordering::Acquire) != 0
                || rec.fault_handler_ex.load(Ordering::Acquire) != 0;
            let _ = if handled {
                route(rec, rec.cap(), Cap(FAULTS.load(Ordering::Acquire)))
            } else {
                set_first_endpoint(rec.cap())
            };
        }
        let _ = sys::reply(MsgInfo::new(0, 1), [FAULT_RESUME, 0, 0, 0]);
    }
}

fn touch(address: u64) {
    unsafe { (address as *const u8).read_volatile() };
}

pub fn handle(handler: Option<Handler>, spawn: Spawn) -> Result<(), i32> {
    install_handler(handler.map(|h| h as usize), false, spawn)
}

pub fn handle_ex(handler: Option<HandlerEx>, spawn: Spawn) -> Result<(), i32> {
    install_handler(handler.map(|h| h as usize), true, spawn)
}

fn install_handler(handler_addr: Option<usize>, extended: bool, spawn: Spawn) -> Result<(), i32> {
    let me = threads::me();
    let Some(addr) = handler_addr else {
        if me.fault_handler.load(Ordering::Relaxed) != 0
            || me.fault_handler_ex.load(Ordering::Relaxed) != 0
        {
            give_back(me, me.cap()).map_err(|_| EIO)?;
            me.fault_handler.store(0, Ordering::Relaxed);
            me.fault_handler_ex.store(0, Ordering::Relaxed);
        }
        return Ok(());
    };
    let ep = answering(spawn)?;
    let had_any = me.fault_handler.load(Ordering::Acquire) != 0
        || me.fault_handler_ex.load(Ordering::Acquire) != 0;
    if extended {
        me.fault_handler.store(0, Ordering::Release);
        me.fault_handler_ex.store(addr, Ordering::Release);
    } else {
        me.fault_handler_ex.store(0, Ordering::Release);
        me.fault_handler.store(addr, Ordering::Release);
    }
    if had_any {
        return Ok(());
    }
    route(me, me.cap(), ep).map_err(|_| {
        me.fault_handler.store(0, Ordering::Relaxed);
        me.fault_handler_ex.store(0, Ordering::Relaxed);
        ENOMEM
    })
}

pub fn not_inherited(rec: *const Record, thread: Cap) -> Result<(), Error> {
    let pager = PAGER.load(Ordering::SeqCst);
    if pager != 0 {
        return route(rec, thread, Cap(pager));
    }
    if !threads::is_ready()
        || (threads::me().fault_handler.load(Ordering::Relaxed) == 0
            && threads::me().fault_handler_ex.load(Ordering::Relaxed) == 0)
    {
        return Ok(());
    }
    give_back(rec, thread)
}

fn give_back(rec: *const Record, thread: Cap) -> Result<(), Error> {
    let ep = Cap(FAULTS.load(Ordering::Acquire));
    let m = sys::call(ep, MsgInfo::new(GIVE_BACK, 2), [thread.0, rec as u64, 0, 0])?;
    if m.info.label() == 0 {
        Ok(())
    } else {
        Err(Error::BadCap)
    }
}

fn unhandled(rec: *const Record, thread: Cap) -> Result<(), Error> {
    let _route = ROUTE.lock();
    match PAGER.load(Ordering::SeqCst) {
        0 => set_first_endpoint(thread),
        pager => route(rec, thread, Cap(pager)),
    }
}

fn set_first_endpoint(thread: Cap) -> Result<(), Error> {
    sys::thread_configure(thread, Cap::KEEP, Cap::KEEP, Cap::SAME, Cap::KEEP)
}

extern "C" fn answer_faults(ep: *mut c_void) -> *mut c_void {
    let ep = Cap(ep as u64);
    threads::serve_the_others();
    loop {
        let Ok(m) = sys::recv(ep, Wait::Forever) else {
            continue;
        };
        if m.info.label() == GIVE_BACK {
            let failed = unhandled(m.words[1] as *const Record, Cap(m.words[0])).is_err();
            let _ = sys::reply(MsgInfo::new(failed as u64, 0), [0; 4]);
        } else {
            let act = decide_action(&m);
            let gone_on = if act.sp != 0 || act.set_arg0 != 0 {
                unsafe { sys::fault_continue_regs(act.ip as u64, act.sp as u64, act.arg0 as u64) }
            } else {
                unsafe { sys::fault_continue(act.ip as u64) }
            };
            if gone_on.is_err() {
                let rec = unsafe { &*(m.badge as *const Record) };
                rec.fault_handler.store(0, Ordering::Release);
                rec.fault_handler_ex.store(0, Ordering::Release);
                let _ = unhandled(rec, rec.cap());
                let _ = sys::reply(MsgInfo::new(0, 1), [FAULT_RESUME, 0, 0, 0]);
            }
        }
    }
}

fn decide_action(m: &Message) -> FaultAction {
    let kind = m.info.label().wrapping_sub(FAULT_LABEL);
    let [ip, address, _, sp] = m.words;
    let rec = unsafe { &*(m.badge as *const Record) };
    if kind == PAGE && (PEER_BASE..PEER_END).contains(&address) {
        touch(address);
        return FaultAction {
            ip: ip as usize,
            ..FaultAction::default()
        };
    }
    let pager = PAGER.load(Ordering::SeqCst);
    let tried = rec.not_brought_in.swap(0, Ordering::AcqRel) == address as usize;
    if kind == PAGE
        && pager != 0
        && !tried
        && crate::mem::is_window(address as usize)
        && route(rec, rec.cap(), Cap(pager)).is_ok()
    {
        return FaultAction {
            ip: ip as usize,
            ..FaultAction::default()
        };
    }
    if let Ok(t) = sys::inspect_thread(rec.cap()) {
        let fault = Fault {
            ip: ip as usize,
            sp: sp as usize,
            fp: t.fp as usize,
            address: address as usize,
            kind: kind as c_int,
        };
        let ex_ptr = rec.fault_handler_ex.load(Ordering::Acquire);
        if ex_ptr != 0 {
            let mut action = FaultAction::default();
            let handler = unsafe { core::mem::transmute::<usize, HandlerEx>(ex_ptr) };
            if unsafe { handler(&fault, &mut action) } != 0 && action.ip != 0 {
                return action;
            }
        } else {
            let fn_ptr = rec.fault_handler.load(Ordering::Acquire);
            if fn_ptr != 0 {
                let handler = unsafe { core::mem::transmute::<usize, Handler>(fn_ptr) };
                let at = unsafe { handler(&fault) };
                if at != 0 {
                    return FaultAction {
                        ip: at,
                        ..FaultAction::default()
                    };
                }
            }
        }
    }
    rec.fault_handler.store(0, Ordering::Release);
    rec.fault_handler_ex.store(0, Ordering::Release);
    let _ = unhandled(rec, rec.cap());
    FaultAction {
        ip: ip as usize,
        ..FaultAction::default()
    }
}
