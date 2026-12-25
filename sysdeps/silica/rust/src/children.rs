use crate::native::{self, Relays, Spawned};
use crate::sync::Lock;
use crate::{fs, net, process_pipe, threads};
use alloc::vec::Vec;
use core::ffi::{CStr, c_char, c_void};
use core::sync::atomic::{AtomicU32, Ordering};
use libc::*;
use silica_rt::mem::OwnedObject;
use silica_rt::sys::{self, Cap, Fault, ObjectType, Wait};

const EXIT: u64 = 1;

#[repr(C)]
pub struct Action {
    kind: i32,
    fd: i32,
    from: i32,
    flags: i32,
    path: *const c_char,
}

struct Opened(i32);

impl Drop for Opened {
    fn drop(&mut self) {
        let _ = fs::close(self.0);
    }
}

struct Table {
    changed: Vec<(i32, Option<i32>)>,
    opened: Vec<Opened>,
    cwd: Option<Vec<u8>>,
}

impl Table {
    fn get(&self, fd: i32) -> Result<i32, i32> {
        match self.changed.iter().rev().find(|(at, _)| *at == fd) {
            Some((_, own)) => own.ok_or(EBADF),
            None => fs::get(fd).map(|_| fd),
        }
    }

    fn path(&self, path: &[u8]) -> Vec<u8> {
        match &self.cwd {
            Some(cwd) if path.first() != Some(&b'/') => [cwd, b"/".as_slice(), path].concat(),
            _ => path.to_vec(),
        }
    }

    unsafe fn apply(&mut self, action: &Action) -> Result<(), i32> {
        let path = || {
            (!action.path.is_null())
                .then(|| self.path(unsafe { CStr::from_ptr(action.path) }.to_bytes()))
                .ok_or(EINVAL)
        };
        match action.kind {
            1 => self.changed.push((action.fd, None)),
            2 => self.changed.push((action.fd, Some(self.get(action.from)?))),
            3 => {
                let own = fs::openat(AT_FDCWD, &path()?, action.flags | O_CLOEXEC)?;
                self.opened.push(Opened(own));
                self.changed.push((action.fd, Some(own)));
            }
            4 => self.cwd = Some(path()?),
            _ => return Err(EINVAL),
        }
        Ok(())
    }

    fn streams(&self) -> Result<[i32; 3], i32> {
        let more =
            |(fd, own): &(i32, Option<i32>)| *fd > 2 && own.is_some() && self.get(*fd).is_ok();
        if self.changed.iter().any(more) {
            return Err(ENOTSUP);
        }
        let mut fds = [0; 3];
        for (fd, own) in (0..).zip(&mut fds) {
            *own = self.get(fd).map_err(|_| ENOTSUP)?;
        }
        Ok(fds)
    }
}

enum State {
    Running(u64),
    Ended(i32, Option<Relays>),
}

struct Kid {
    pid: i32,
    state: State,
}

struct Kids {
    served: Option<(OwnedObject, OwnedObject)>,
    kids: Vec<Kid>,
    last: i32,
}

static KIDS: Lock<Kids> = Lock::new(Kids {
    served: None,
    kids: Vec::new(),
    last: 1,
});
static ENDS: AtomicU32 = AtomicU32::new(0);

fn exited(code: i32) -> i32 {
    code & 0xff
}

fn signalled(signal: i32) -> i32 {
    signal << 8
}

impl Kids {
    fn end(&mut self, at: usize, status: i32) {
        if let State::Running(handle) = self.kids[at].state {
            self.kids[at].state =
                State::Ended(status, native::end(handle).and_then(|ended| ended.relays));
            ENDS.fetch_add(1, Ordering::Release);
            threads::futex_wake(ENDS.as_ptr() as usize, true);
        }
    }

    fn served(&mut self) -> Result<(Cap, Cap), i32> {
        if self.served.is_none() {
            let new = |ty| OwnedObject::new(ty, 0).map_err(|_| ENOMEM);
            let served = (new(ObjectType::Endpoint)?, new(ObjectType::Notification)?);
            self.served = Some(served);
            if let Err(e) = process_pipe::helper(listen, core::ptr::null_mut()) {
                self.served = None;
                return Err(e);
            }
        }
        self.served
            .as_ref()
            .map(|(ep, event)| (ep.cap(), event.cap()))
            .ok_or(EIO)
    }
}

unsafe extern "C" fn listen(_: *mut c_void) -> *mut c_void {
    let caps = KIDS
        .lock()
        .served
        .as_ref()
        .map(|(ep, event)| (ep.cap(), event.cap()));
    let Some((ep, event)) = caps else {
        return core::ptr::null_mut();
    };
    threads::serve_the_others();
    loop {
        let Ok(message) = sys::recv_listening(ep, event, Wait::Forever) else {
            continue;
        };
        if let Some(signals) = message.signals() {
            if signals & process_pipe::READY != 0 {
                net::wake_pollers();
            }
            continue;
        }
        let mut kids = KIDS.lock();
        let pid = message.badge & !silica_proc::FAULT_BADGE;
        let Some(at) = kids.kids.iter().position(|kid| kid.pid as u64 == pid) else {
            continue;
        };
        let State::Running(handle) = kids.kids[at].state else {
            continue;
        };
        let status = if message.badge == pid {
            if message.info.label() != EXIT {
                continue;
            }
            exited(message.words[0] as i32)
        } else if native::answer_peer_fault(handle, &message) {
            continue;
        } else {
            let kind = message.info.label().wrapping_sub(sys::FAULT_LABEL);
            signalled(match kind {
                n if n == Fault::Page as u64 => SIGSEGV,
                n if n == Fault::Instruction as u64 => SIGILL,
                _ => SIGFPE,
            })
        };
        kids.end(at, status);
    }
}

unsafe fn strings<'a>(list: *const *const c_char) -> Vec<&'a [u8]> {
    let at = |i| {
        (!list.is_null())
            .then(|| unsafe { *list.add(i) })
            .filter(|s| !s.is_null())
    };
    (0..)
        .map_while(at)
        .map(|s| unsafe { CStr::from_ptr(s) }.to_bytes())
        .collect()
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __silica_sys_spawn(
    name: *const c_char,
    search: *const c_char,
    args: *const *const c_char,
    env: *const *const c_char,
    actions: *const Action,
    count: usize,
    pid: *mut i32,
) -> i32 {
    if name.is_null() || actions.is_null() && count != 0 {
        return EINVAL;
    }
    let (name, search, args, env, actions) = unsafe {
        (
            CStr::from_ptr(name).to_bytes(),
            (!search.is_null()).then(|| CStr::from_ptr(search).to_bytes()),
            strings(args),
            strings(env),
            if count == 0 {
                &[]
            } else {
                core::slice::from_raw_parts(actions, count)
            },
        )
    };
    let start = move || {
        let mut table = Table {
            changed: Vec::new(),
            opened: Vec::new(),
            cwd: None,
        };
        for action in actions {
            unsafe { table.apply(action)? };
        }
        let fds = table.streams()?;
        let name = if name.contains(&b'/') {
            table.path(name)
        } else {
            name.to_vec()
        };
        let program = native::find_program(&name, search)?;
        let mut kids = KIDS.lock();
        let (ep, event) = kids.served()?;
        let mut next = kids.last.checked_add(1).ok_or(EAGAIN)?;
        if next == crate::__silica_sys_getpid() {
            next = next.checked_add(1).ok_or(EAGAIN)?;
        }
        kids.last = next;
        let cwd = table.cwd.as_deref();
        let Spawned { handle, .. } =
            native::spawn_program(program, next as u64, ep, event, args, env, cwd, fds)?;
        kids.kids.push(Kid {
            pid: next,
            state: State::Running(handle),
        });
        Ok(next)
    };
    match start() {
        Ok(new) => {
            if !pid.is_null() {
                unsafe { pid.write(new) };
            }
            0
        }
        Err(e) => e,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __silica_sys_waitpid(
    pid: i32,
    flags: i32,
    status: *mut i32,
    ended: *mut i32,
) -> i32 {
    if status.is_null() || ended.is_null() || flags & !(WNOHANG | WUNTRACED | WCONTINUED) != 0 {
        return EINVAL;
    }
    loop {
        let ends = ENDS.load(Ordering::Acquire);
        let mut kids = KIDS.lock();
        let ours = |kid: &Kid| pid == kid.pid || pid == -1 || pid == 0;
        let done = |kid: &Kid| ours(kid) && matches!(kid.state, State::Ended(..));
        if let Some(at) = kids.kids.iter().position(done) {
            let kid = kids.kids.remove(at);
            drop(kids);
            if let State::Ended(how, relays) = kid.state {
                drop(relays);
                unsafe { (status.write(how), ended.write(kid.pid)) };
            }
            return 0;
        }
        if !kids.kids.iter().any(ours) {
            return ECHILD;
        }
        drop(kids);
        if flags & WNOHANG != 0 {
            unsafe { (status.write(0), ended.write(0)) };
            return 0;
        }
        let _ = threads::futex_wait(ENDS.as_ptr() as usize, ends, None);
    }
}
