//! Faults a program expects of its own code (`<silica/fault.h>`).
//!
//! The kernel reports a thread's fault as a call on its behalf to its fault
//! endpoint, which is that of whoever started the program. A thread that has
//! a handler gets one of the program's own instead, where a thread made for it
//! receives: it asks the handler, and answers the kernel where the thread goes
//! on.
//!
//! That thread keeps the endpoint the program began with, and is the only one
//! that can pass it on. A fault the handler does not expect is given back so:
//! the thread gets the first endpoint again and makes the same fault again,
//! and whoever started the program learns of it as of any other.

use crate::sync::Lock;
use crate::threads::{self, Record};
use core::ffi::{c_int, c_void};
use core::sync::atomic::{AtomicU64, Ordering};
use libc::*;
use silica_rt::mem::{Object, PEER_BASE, PEER_END};
use silica_rt::slots;
use silica_rt::sys::{self, Cap, Error, FAULT_LABEL, FAULT_RESUME, Message, MsgInfo, ObjectType, Rights, Wait};

/// `struct silica_fault`.
#[repr(C)]
pub struct Fault {
    ip: usize,
    sp: usize,
    fp: usize,
    address: usize,
    kind: c_int,
}

/// `silica_fault_handler`.
pub type Handler = unsafe extern "C" fn(*const Fault) -> usize;

const PAGE: u64 = sys::Fault::Page as u64;

/// The label of the program's own calls: give the thread in word 0 the fault
/// endpoint the program began with. Below every fault's label.
const GIVE_BACK: u64 = 1;

/// The endpoint the faults come to (0: no thread asked for a handler yet).
static FAULTS: AtomicU64 = AtomicU64::new(0);
static STARTING: Lock<()> = Lock::new(());

/// Starts a thread the C library's way, which nobody joins: an error number.
pub type Spawn = unsafe extern "C" fn(extern "C" fn(*mut c_void) -> *mut c_void, *mut c_void) -> c_int;

/// The endpoint of the thread that answers, started when first needed.
fn answering(spawn: Spawn) -> Result<Cap, i32> {
    let _one = STARTING.lock();
    let ep = FAULTS.load(Ordering::Acquire);
    if ep != 0 {
        return Ok(Cap(ep));
    }
    let endpoint = Object::new(ObjectType::Endpoint, 0).map_err(|_| ENOMEM)?;
    let ep = endpoint.cap();
    // SAFETY: `answer_faults` takes no argument but the endpoint's slot. It is a
    // thread like any other, as the handler it runs is code like any other.
    let err = unsafe { spawn(answer_faults, ep.0 as *mut c_void) };
    if err != 0 {
        // SAFETY: nothing else knows the endpoint.
        unsafe { endpoint.destroy() };
        return Err(err);
    }
    // It lives as long as the program.
    core::mem::forget(endpoint);
    FAULTS.store(ep.0, Ordering::Release);
    Ok(ep)
}

/// `silica_fault_handle`.
pub fn handle(handler: Option<Handler>, spawn: Spawn) -> Result<(), i32> {
    let me = threads::me();
    let Some(handler) = handler else {
        if me.fault_handler.load(Ordering::Relaxed) != 0 {
            give_back(me.cap()).map_err(|_| EIO)?;
            me.fault_handler.store(0, Ordering::Relaxed);
        }
        return Ok(());
    };
    let ep = answering(spawn)?;
    // The old handler answers until here, the new one from here.
    if me.fault_handler.swap(handler as usize, Ordering::AcqRel) != 0 {
        return Ok(());
    }
    let configured = silica_rt::ipc::free_slot().ok_or(Error::NoMemory).and_then(|slot| {
        // The badge says whose fault it is.
        let set = sys::cap_derive(slots::SPACE, slot, ep, Rights::WRITE, me as *const Record as u64)
            .and_then(|()| sys::thread_configure(me.cap(), Cap::KEEP, Cap::KEEP, Cap(slot), Cap::KEEP));
        // SAFETY: the slot was free before; the thread has its own copy now.
        let _ = unsafe { sys::cap_delete(Cap(slot)) };
        silica_rt::ipc::release_slot(slot);
        set
    });
    configured.map_err(|_| {
        me.fault_handler.store(0, Ordering::Relaxed);
        ENOMEM
    })
}

/// A thread the calling one made, and which does not run yet, has the calling
/// thread's fault endpoint. Its faults are not the calling thread's: give it
/// the one the program began with.
pub fn not_inherited(thread: Cap) -> Result<(), Error> {
    if !threads::is_ready() || threads::me().fault_handler.load(Ordering::Relaxed) == 0 {
        return Ok(());
    }
    give_back(thread)
}

fn give_back(thread: Cap) -> Result<(), Error> {
    let ep = Cap(FAULTS.load(Ordering::Acquire));
    let m = sys::call(ep, MsgInfo::new(GIVE_BACK, 1), [thread.0, 0, 0, 0])?;
    if m.info.label() == 0 { Ok(()) } else { Err(Error::BadCap) }
}

fn set_first_endpoint(thread: Cap) -> Result<(), Error> {
    // This thread's own: it never has a handler.
    sys::thread_configure(thread, Cap::KEEP, Cap::KEEP, Cap::SAME, Cap::KEEP)
}

extern "C" fn answer_faults(ep: *mut c_void) -> *mut c_void {
    let ep = Cap(ep as u64);
    loop {
        let Ok(m) = sys::recv(ep, Wait::Forever) else { continue };
        if m.info.label() == GIVE_BACK {
            let failed = set_first_endpoint(Cap(m.words[0])).is_err();
            let _ = sys::reply(MsgInfo::new(failed as u64, 0), [0; 4]);
        } else {
            // SAFETY: where its handler has it go on, or where it was.
            let gone_on = unsafe { sys::fault_continue(goes_on_at(&m)) };
            if gone_on.is_err() {
                // No program may run there, so its handler is broken, and not
                // asked again: the thread makes its fault where it was.
                // SAFETY: the thread stands still, so its record is there.
                let _ = set_first_endpoint(unsafe { &*(m.badge as *const Record) }.cap());
                let _ = sys::reply(MsgInfo::new(0, 1), [FAULT_RESUME, 0, 0, 0]);
            }
        }
    }
}

/// Where the thread whose fault `m` reports goes on.
fn goes_on_at(m: &Message) -> u64 {
    let kind = m.info.label().wrapping_sub(FAULT_LABEL);
    let [ip, address, _, sp] = m.words;
    // SAFETY: the badge `handle` gave the thread's capability; the thread stands
    // still until it is answered, so it has not ended, and its record is there.
    let rec = unsafe { &*(m.badge as *const Record) };
    if kind == PAGE && (PEER_BASE..PEER_END).contains(&address) {
        // Lent memory that was taken back, for which whoever started the
        // program has a page of zeros. This thread asks for it by the same
        // fault, and then it is there for both.
        // SAFETY: no reference is made to it, and nothing is read that matters.
        unsafe { (address as *const u8).read_volatile() };
        return ip;
    }
    if let Ok(t) = sys::inspect_thread(rec.cap()) {
        let fault = Fault { ip: ip as usize, sp: sp as usize, fp: t.fp as usize, address: address as usize, kind: kind as c_int };
        // SAFETY: `handle` stored a `Handler`.
        let handler = unsafe { core::mem::transmute::<usize, Handler>(rec.fault_handler.load(Ordering::Acquire)) };
        // SAFETY: the handler's contract (`<silica/fault.h>`).
        match unsafe { handler(&fault) } {
            0 => {}
            at => return at as u64,
        }
    }
    // Not one it expects: the thread makes the same fault again, to whoever
    // started the program.
    let _ = set_first_endpoint(rec.cap());
    rec.fault_handler.store(0, Ordering::Release);
    ip
}
