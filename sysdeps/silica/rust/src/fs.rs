#![allow(dead_code)]

use crate::command_record::Access;
use crate::dir_grants::{names_in, nearest};
use crate::pipe::{self, ReadEnd, WriteEnd};
use crate::sync::Lock;
use alloc::collections::{BTreeSet, VecDeque};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use libc::*;
use silica_idl_rt::{CallError, TransportError};
use silica_protocols::fs::directory::{self as dir, EntryKind, Error as DirError};
use silica_protocols::fs::file::{self as file, Error as FileError};
use silica_rt::ipc::{Channel, Handle, free_slot, release_slot};
use silica_rt::mem::Memory;
use silica_rt::slots;
use silica_rt::sys::{self, Cap, ObjectType, Rights};

pub type Dir = dir::Client<Channel, Handle>;
pub type File = file::Client<Channel, Handle>;

const READ: u32 = 1;
const WRITE: u32 = 2;
const RW_RIGHTS: u32 = 0x0f;
const ALL: u32 = 0x0f;
const CHUNK: usize = 4096;
const BULK_BITS: u8 = 16;
const COPY_BITS: u8 = 20;

pub struct Entry {
    pub name: String,
    pub id: u64,
    pub dir: bool,
}

pub struct StatInfo {
    pub volume: u64,
    pub id: u64,
    pub size: u64,
    pub modified_ns: u64,
    pub kind: mode_t,
    pub readonly: bool,
}

#[allow(clippy::large_enum_variant)]
pub enum Obj {
    Empty,
    Log,
    Sink,
    ProcessPipe {
        end: Arc<crate::process_pipe::End>,
        nonblocking: bool,
    },
    File {
        f: File,
        cap: Cap,
        pos: u64,
        flags: i32,
        bulk: Option<Memory>,
        lock: Arc<crate::flock::FileLock>,
    },
    Dir {
        d: Dir,
        cap: Cap,
        path: String,
        readonly: bool,
        cursor: u64,
        done: bool,
        pending: VecDeque<Entry>,
    },
    Names {
        path: String,
        next: usize,
        pending: VecDeque<Entry>,
    },
    Socket(crate::net::Socket),
    PipeRead {
        end: ReadEnd,
        nonblocking: bool,
    },
    PipeWrite {
        end: WriteEnd,
        nonblocking: bool,
    },
    LoaderFrame {
        frame: Handle,
        mapped: Option<(silica_rt::mem::Lent, usize)>,
        len: u64,
        pos: u64,
    },
}

pub struct FdEntry {
    pub obj: Arc<Lock<Obj>>,
    pub cloexec: bool,
}

pub type Fd = Arc<Lock<Obj>>;

struct FdTable {
    slots: Vec<Option<FdEntry>>,
    free: BTreeSet<usize>,
}

impl FdTable {
    const fn new() -> Self {
        Self {
            slots: Vec::new(),
            free: BTreeSet::new(),
        }
    }

    fn alloc_from(&mut self, min_idx: usize, entry: FdEntry) -> Result<i32, i32> {
        if let Some(&i) = self.free.range(min_idx..).next() {
            self.free.remove(&i);
            self.slots[i] = Some(entry);
            return Ok(i as i32);
        }
        if self.slots.len().max(min_idx) >= OPEN_MAX as usize {
            return Err(EMFILE);
        }
        while self.slots.len() < min_idx {
            let idx = self.slots.len();
            self.slots.push(None);
            self.free.insert(idx);
        }
        let i = self.slots.len();
        self.slots.push(Some(entry));
        Ok(i as i32)
    }

    fn set(&mut self, idx: usize, entry: FdEntry) -> Option<FdEntry> {
        while self.slots.len() <= idx {
            let n = self.slots.len();
            self.slots.push(None);
            self.free.insert(n);
        }
        self.free.remove(&idx);
        self.slots[idx].replace(entry)
    }

    fn take(&mut self, idx: usize) -> Option<FdEntry> {
        let entry = self.slots.get_mut(idx)?.take()?;
        self.free.insert(idx);
        Some(entry)
    }
}

static FDS: Lock<FdTable> = Lock::new(FdTable::new());
static ROOTS: Lock<Vec<(String, Root)>> = Lock::new(Vec::new());

#[derive(Clone)]
enum Root {
    Dir {
        cap: Cap,
        readonly: bool,
        runs: bool,
    },
    Holder {
        name: String,
        cap: Cap,
        is_dir: bool,
        readonly: bool,
    },
}
static CWD_PATH: Lock<String> = Lock::new(String::new());

pub fn start(command: Option<&crate::command::Started>) {
    {
        let stdio = crate::process_pipe::startup(command.map_or(0, |c| c.modes))
            .unwrap_or_else(|_| silica_rt::exit(1));
        let mut fds = FDS.lock();
        for (fd, obj) in stdio.into_iter().enumerate() {
            fds.set(
                fd,
                FdEntry {
                    obj,
                    cloexec: false,
                },
            );
        }
    }
    let mut dirs = ROOTS.lock();
    if let Some(command) = command {
        for (name, cap, runs) in command.dirs() {
            let root = Root::Dir {
                cap,
                readonly: runs || probe_dir_readonly(cap),
                runs,
            };
            dirs.push((String::from(name), root));
        }
        *CWD_PATH.lock() = String::from(command.record.cwd);
        return;
    }
    let list = silica_rt::option("dirs").unwrap_or_default();
    let app_manifest = silica_rt::option("app_id").is_some();
    let endpoint = |n| {
        sys::inspect_slot(slots::SPACE, slots::FIRST_GRANT + n)
            .ok()
            .flatten()
            .is_some_and(|i| i.ty == ObjectType::Endpoint)
    };
    for (name, n) in crate::dir_grants::directories(list, app_manifest, endpoint) {
        let cap = Cap(slots::FIRST_GRANT + n);
        let readonly = name == "bundle" || probe_dir_readonly(cap);
        dirs.push((
            String::from(name),
            Root::Dir {
                cap,
                readonly,
                runs: false,
            },
        ));
    }
    let cwd = if let Some(c) = silica_rt::option("cwd") {
        if dirs.iter().any(|(n, _)| n == c) {
            let mut s = String::from("/");
            s.push_str(c);
            s
        } else {
            String::from("/")
        }
    } else if let Some((first, _)) = dirs.first() {
        let mut s = String::from("/");
        s.push_str(first);
        s
    } else {
        String::from("/")
    };
    *CWD_PATH.lock() = cwd;
}

pub fn name_cap(cap: Cap, name: &str, is_dir: bool) -> Result<String, i32> {
    if name.is_empty() || name == "." || name == ".." || name.contains(['/', '\0']) {
        return Err(EINVAL);
    }
    let readonly = if is_dir {
        probe_dir_readonly(cap)
    } else {
        probe_file_readonly(cap)
    };
    let mut roots = ROOTS.lock();
    let holder = (1u32..)
        .map(|n| alloc::format!("picked-{n}"))
        .find(|h| roots.iter().all(|(r, _)| r != h))
        .ok_or(EMFILE)?;
    let path = alloc::format!("/{holder}/{name}");
    roots.push((
        holder,
        Root::Holder {
            name: String::from(name),
            cap,
            is_dir,
            readonly,
        },
    ));
    Ok(path)
}

fn probe_file_readonly(cap: Cap) -> bool {
    matches!(
        File::from(Channel::new(cap)).sync(),
        Err(CallError::Transport(
            TransportError::PermissionDenied | TransportError::Revoked
        ))
    )
}

fn probe_dir_readonly(cap: Cap) -> bool {
    let mut d = Dir::from(Channel::new(cap));
    matches!(
        d.unlink(""),
        Err(CallError::Error(DirError::ReadOnly))
            | Err(CallError::Transport(
                TransportError::PermissionDenied | TransportError::Revoked
            ))
    )
}

pub fn get(fd: i32) -> Result<Fd, i32> {
    let fds = FDS.lock();
    usize::try_from(fd)
        .ok()
        .and_then(|i| fds.slots.get(i))
        .and_then(|e| e.as_ref())
        .map(|e| Arc::clone(&e.obj))
        .ok_or(EBADF)
}

pub fn add(obj: Obj, cloexec: bool) -> Result<i32, i32> {
    let entry = FdEntry {
        obj: Arc::new(Lock::new(obj)),
        cloexec,
    };
    FDS.lock().alloc_from(0, entry)
}

pub fn dup(fd: i32, flags: i32, min_fd: i32) -> Result<i32, i32> {
    let min_idx = usize::try_from(min_fd).map_err(|_| EINVAL)?;
    let obj = get(fd)?;
    let cloexec = (flags & O_CLOEXEC) != 0;
    if min_idx >= OPEN_MAX as usize {
        return Err(EINVAL);
    }
    FDS.lock().alloc_from(min_idx, FdEntry { obj, cloexec })
}

pub fn dup_unblocking(fd: i32) -> Result<i32, i32> {
    let copy = match &*get(fd)?.lock() {
        Obj::ProcessPipe { end, .. } => Obj::ProcessPipe {
            end: end.clone(),
            nonblocking: true,
        },
        _ => return dup(fd, O_CLOEXEC, 0),
    };
    add(copy, true)
}

pub fn dup2(fd: i32, flags: i32, newfd: i32) -> Result<(), i32> {
    let idx = usize::try_from(newfd).map_err(|_| EBADF)?;
    if idx >= OPEN_MAX as usize {
        return Err(EBADF);
    }
    let obj = get(fd)?;
    if fd == newfd {
        return Ok(());
    }
    let cloexec = (flags & O_CLOEXEC) != 0;
    let old = FDS.lock().set(idx, FdEntry { obj, cloexec });
    drop(old);
    Ok(())
}

pub fn close(fd: i32) -> Result<(), i32> {
    let idx = usize::try_from(fd).map_err(|_| EBADF)?;
    let taken = FDS.lock().take(idx).ok_or(EBADF)?;
    drop(taken);
    Ok(())
}

pub fn fcntl(fd: i32, cmd: i32, arg: i64) -> Result<i32, i32> {
    match cmd {
        F_DUPFD => dup(fd, 0, arg as i32),
        F_DUPFD_CLOEXEC => dup(fd, O_CLOEXEC, arg as i32),
        F_GETFD => {
            let fds = FDS.lock();
            let e = usize::try_from(fd)
                .ok()
                .and_then(|i| fds.slots.get(i))
                .and_then(|e| e.as_ref())
                .ok_or(EBADF)?;
            Ok(if e.cloexec { FD_CLOEXEC } else { 0 })
        }
        F_SETFD => {
            let mut fds = FDS.lock();
            let e = usize::try_from(fd)
                .ok()
                .and_then(|i| fds.slots.get_mut(i))
                .and_then(|e| e.as_mut())
                .ok_or(EBADF)?;
            e.cloexec = (arg as i32 & FD_CLOEXEC) != 0;
            Ok(0)
        }
        F_GETFL => {
            let f = get(fd)?;
            let o = f.lock();
            let fl = match &*o {
                Obj::File { flags, .. } => *flags,
                Obj::Socket(s) => {
                    if s.nonblocking {
                        O_RDWR | O_NONBLOCK
                    } else {
                        O_RDWR
                    }
                }
                Obj::PipeRead { nonblocking, .. } => {
                    if *nonblocking {
                        O_RDONLY | O_NONBLOCK
                    } else {
                        O_RDONLY
                    }
                }
                Obj::PipeWrite { nonblocking, .. } => {
                    if *nonblocking {
                        O_WRONLY | O_NONBLOCK
                    } else {
                        O_WRONLY
                    }
                }
                Obj::Dir { .. } | Obj::Names { .. } => O_RDONLY | O_DIRECTORY,
                Obj::LoaderFrame { .. } => O_RDONLY,
                Obj::Empty => O_RDONLY,
                Obj::Log | Obj::Sink => O_WRONLY,
                Obj::ProcessPipe { end, nonblocking } => {
                    end.flags() | if *nonblocking { O_NONBLOCK } else { 0 }
                }
            };
            Ok(fl)
        }
        F_SETFL => {
            let f = get(fd)?;
            let mut o = f.lock();
            let nb = (arg as i32 & O_NONBLOCK) != 0;
            match &mut *o {
                Obj::File { flags, .. } => {
                    *flags = (*flags & !(O_APPEND | O_NONBLOCK))
                        | (arg as i32 & (O_APPEND | O_NONBLOCK));
                    Ok(0)
                }
                Obj::Socket(s) => {
                    s.nonblocking = nb;
                    Ok(0)
                }
                Obj::PipeRead { nonblocking, .. }
                | Obj::PipeWrite { nonblocking, .. }
                | Obj::ProcessPipe { nonblocking, .. } => {
                    *nonblocking = nb;
                    Ok(0)
                }
                _ => Ok(0),
            }
        }
        F_GETLK | F_SETLK | F_SETLKW => {
            crate::flock::fcntl_lock(fd, cmd, arg as usize as *mut flock)
        }
        _ => Err(EINVAL),
    }
}

pub fn pipe(flags: i32) -> Result<(i32, i32), i32> {
    let nb = (flags & O_NONBLOCK) != 0;
    let ce = (flags & O_CLOEXEC) != 0;
    let (r, w) = pipe::pair();
    let rfd = add(
        Obj::PipeRead {
            end: r,
            nonblocking: nb,
        },
        ce,
    )?;
    let wfd = add(
        Obj::PipeWrite {
            end: w,
            nonblocking: nb,
        },
        ce,
    )
    .inspect_err(|_| {
        let _ = close(rfd);
    })?;
    Ok((rfd, wfd))
}

fn lend_cap(cap: Cap, rights: Rights) -> Option<Handle> {
    let slot = free_slot()?;
    if sys::cap_derive(slots::SPACE, slot, cap, rights, 0).is_err() {
        release_slot(slot);
        return None;
    }
    Some(Handle::new(Cap(slot)))
}

fn dir_error(e: CallError<DirError>) -> i32 {
    match e {
        CallError::Error(e) => match e {
            DirError::NotFound => ENOENT,
            DirError::AlreadyExists => EEXIST,
            DirError::NotADirectory => ENOTDIR,
            DirError::NotAFile => EISDIR,
            DirError::NotEmpty => ENOTEMPTY,
            DirError::InvalidName => EINVAL,
            DirError::Invalid => EXDEV,
            DirError::Corrupt => EBADMSG,
            DirError::NoVolume => ENODEV,
            DirError::NoSpace => ENOSPC,
            DirError::ReadOnly => EROFS,
            DirError::NoRoom => ENFILE,
            DirError::WrongKey => EACCES,
            _ => EIO,
        },
        CallError::Transport(t) => transport_error(t),
    }
}

pub fn file_error(e: CallError<FileError>) -> i32 {
    match e {
        CallError::Error(e) => match e {
            FileError::Invalid => EINVAL,
            FileError::NoSpace => ENOSPC,
            FileError::ReadOnly => EROFS,
            FileError::NoRoom => ENFILE,
            FileError::Corrupt => EBADMSG,
            FileError::NoVolume => ENODEV,
            FileError::Gone => ESTALE,
            _ => EIO,
        },
        CallError::Transport(t) => transport_error(t),
    }
}

fn transport_error(t: TransportError) -> i32 {
    match t {
        TransportError::Revoked | TransportError::PermissionDenied => EACCES,
        _ => EIO,
    }
}

enum Resolved {
    Names {
        path: String,
    },
    Holder {
        path: String,
        entry: String,
        is_dir: bool,
    },
    File {
        cap: Cap,
        readonly: bool,
    },
    DirCap {
        base_fd: Fd,
        base_path: String,
        readonly: bool,
        parts: Vec<String>,
    },
    Path {
        grant: String,
        root: Cap,
        readonly: bool,
        parts: Vec<String>,
    },
}

fn resolve_abs_str(raw: &str) -> Result<Resolved, i32> {
    let mut parts: Vec<String> = Vec::new();
    for seg in raw.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if parts.len() <= 1 {
                    return Err(EACCES);
                }
                parts.pop();
            }
            s => parts.push(String::from(s)),
        }
    }
    resolve_parts(parts)
}

fn resolve_parts(mut parts: Vec<String>) -> Result<Resolved, i32> {
    let (mut grant, root, depth) = {
        let roots = ROOTS.lock();
        let names = || roots.iter().map(|(n, _)| n.as_str());
        let Some((i, depth)) = nearest(&parts, names()) else {
            let on_the_way = parts.is_empty() || !names_in(&parts, names()).is_empty();
            return if on_the_way {
                Ok(Resolved::Names {
                    path: names_path(&parts),
                })
            } else {
                Err(ENOENT)
            };
        };
        (roots[i].0.clone(), roots[i].1.clone(), depth)
    };
    parts.drain(..depth);
    match root {
        Root::Dir { cap, readonly, .. } => Ok(Resolved::Path {
            grant,
            root: cap,
            readonly,
            parts,
        }),
        Root::Holder { name, is_dir, .. } if parts.is_empty() => Ok(Resolved::Holder {
            path: format_path(&grant, &[]),
            entry: name,
            is_dir,
        }),
        Root::Holder {
            name,
            cap,
            is_dir,
            readonly,
        } => {
            if parts.remove(0) != name {
                return Err(ENOENT);
            }
            if is_dir {
                grant.push('/');
                grant.push_str(&name);
                return Ok(Resolved::Path {
                    grant,
                    root: cap,
                    readonly,
                    parts,
                });
            }
            if parts.is_empty() {
                Ok(Resolved::File { cap, readonly })
            } else {
                Err(ENOTDIR)
            }
        }
    }
}

fn names_at(path: &str) -> Vec<String> {
    let roots = ROOTS.lock();
    let parts: Vec<&str> = path.split('/').filter(|part| !part.is_empty()).collect();
    names_in(&parts, roots.iter().map(|(name, _)| name.as_str()))
        .into_iter()
        .map(String::from)
        .collect()
}

fn names_path(parts: &[String]) -> String {
    let mut path = String::from("/");
    path.push_str(&parts.join("/"));
    path
}

fn in_nested_root(base: &str, parts: &[String]) -> Option<Vec<String>> {
    let roots = ROOTS.lock();
    if roots.iter().all(|(name, _)| !name.contains('/')) {
        return None;
    }
    let mut whole: Vec<String> = base
        .split('/')
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect();
    let above = whole.len();
    whole.extend_from_slice(parts);
    let (_, depth) = nearest(&whole, roots.iter().map(|(name, _)| name.as_str()))?;
    (depth > above).then_some(whole)
}

fn resolve_at(dirfd: i32, raw_bytes: &[u8]) -> Result<Resolved, i32> {
    let raw = core::str::from_utf8(raw_bytes).map_err(|_| EINVAL)?;
    if raw.starts_with('/') {
        return resolve_abs_str(raw);
    }
    if dirfd != AT_FDCWD {
        let f = get(dirfd)?;
        let (names_at, base_path, readonly) = {
            let o = f.lock();
            match &*o {
                Obj::Dir { path, readonly, .. } => (false, path.clone(), *readonly),
                Obj::Names { path, .. } => (true, path.clone(), true),
                _ => return Err(ENOTDIR),
            }
        };
        if names_at {
            let mut combined = base_path;
            combined.push('/');
            combined.push_str(raw);
            return resolve_abs_str(&combined);
        }
        let mut parts: Vec<String> = Vec::new();
        let mut escaped_dirfd = false;
        for seg in raw.split('/') {
            match seg {
                "" | "." => {}
                ".." => {
                    if parts.is_empty() {
                        escaped_dirfd = true;
                        break;
                    }
                    parts.pop();
                }
                s => parts.push(String::from(s)),
            }
        }
        if !escaped_dirfd {
            if let Some(inside) = in_nested_root(&base_path, &parts) {
                return resolve_parts(inside);
            }
            return Ok(Resolved::DirCap {
                base_fd: f,
                base_path,
                readonly,
                parts,
            });
        }
        let base_trimmed = base_path.trim_start_matches('/');
        let mut abs_parts: Vec<String> = base_trimmed
            .split('/')
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect();
        if abs_parts.is_empty() {
            return Err(EACCES);
        }
        for seg in raw.split('/') {
            match seg {
                "" | "." => {}
                ".." => {
                    if abs_parts.len() <= 1 {
                        return Err(EACCES);
                    }
                    abs_parts.pop();
                }
                s => abs_parts.push(String::from(s)),
            }
        }
        return resolve_parts(abs_parts);
    }
    let base_path = CWD_PATH.lock().clone();
    if base_path == "/" {
        let mut combined = String::from("/");
        combined.push_str(raw);
        return resolve_abs_str(&combined);
    }
    let base_trimmed = base_path.trim_start_matches('/');
    let mut parts: Vec<String> = base_trimmed
        .split('/')
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect();
    if parts.is_empty() {
        return Err(EACCES);
    }
    let grant_depth = 1usize;
    for seg in raw.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if parts.len() <= grant_depth {
                    return Err(EACCES);
                }
                parts.pop();
            }
            s => parts.push(String::from(s)),
        }
    }
    resolve_parts(parts)
}

enum Base {
    Granted(Cap),
    Opened(Handle),
}

impl Base {
    fn cap(&self) -> Cap {
        match self {
            Base::Granted(c) => *c,
            Base::Opened(h) => h.cap(),
        }
    }

    fn client(&self) -> Option<Dir> {
        match self {
            Base::Granted(c) => Some(Dir::from(Channel::new(*c))),
            Base::Opened(h) => Some(Dir::from(Channel::new(h.cap()))),
        }
    }

    fn into_obj(self, path: String, readonly: bool) -> Obj {
        match self {
            Base::Granted(c) => Obj::Dir {
                d: Dir::from(Channel::new(c)),
                cap: c,
                path,
                readonly,
                cursor: 0,
                done: false,
                pending: VecDeque::new(),
            },
            Base::Opened(h) => {
                let c = h.cap();
                Obj::Dir {
                    d: Dir::from(Channel::owned(h)),
                    cap: c,
                    path,
                    readonly,
                    cursor: 0,
                    done: false,
                    pending: VecDeque::new(),
                }
            }
        }
    }
}

fn open_dir_best(d: &mut Dir, name: &str) -> Result<Handle, i32> {
    match d.open_dir(name, RW_RIGHTS) {
        Ok(rep) => Ok(rep.dir),
        Err(CallError::Error(DirError::ReadOnly))
        | Err(CallError::Transport(TransportError::PermissionDenied)) => {
            d.open_dir(name, READ).map(|r| r.dir).map_err(dir_error)
        }
        Err(e) => Err(dir_error(e)),
    }
}

fn walk_from(root: Cap, parents: &[String]) -> Result<Base, i32> {
    let mut base = Base::Granted(root);
    for p in parents {
        let Some(mut d) = base.client() else {
            return Err(ENOENT);
        };
        let next = open_dir_best(&mut d, p)?;
        base = Base::Opened(next);
    }
    Ok(base)
}

fn walk_from_dirfd(fd: &Fd, parents: &[String]) -> Result<Base, i32> {
    let cap = {
        let o = fd.lock();
        match &*o {
            Obj::Dir { cap, .. } => *cap,
            _ => return Err(ENOTDIR),
        }
    };
    let dup = lend_cap(
        cap,
        Rights(Rights::READ.0 | Rights::WRITE.0 | Rights::GRANT.0),
    )
    .or_else(|| lend_cap(cap, Rights(Rights::READ.0 | Rights::WRITE.0)))
    .ok_or(EMFILE)?;
    let mut base = Base::Opened(dup);
    for p in parents {
        let Some(mut d) = base.client() else {
            return Err(ENOENT);
        };
        let next = open_dir_best(&mut d, p)?;
        base = Base::Opened(next);
    }
    Ok(base)
}

pub const DIR_CAP: Rights = Rights(Rights::READ.0 | Rights::WRITE.0 | Rights::GRANT.0);

pub struct LentDir {
    pub cap: Handle,
    pub path: String,
}

pub fn lend_dir(path: &[u8], writes: bool) -> Result<LentDir, i32> {
    let (root, parts, readonly, path) = dir_at(path)?;
    if writes && readonly {
        return Err(EACCES);
    }
    let base = walk_from(root, &parts)?;
    let mut d = base.client().ok_or(ENOENT)?;
    let cap = d
        .restrict(if writes { ALL } else { READ })
        .map_err(dir_error)?
        .dir;
    Ok(LentDir { cap, path })
}

pub fn given_dirs() -> Vec<(String, Access)> {
    let access = |root: &Root| match root {
        Root::Dir { runs: true, .. } => Some(Access::Run),
        Root::Dir { readonly: true, .. } => Some(Access::Read),
        Root::Dir { .. } => Some(Access::Write),
        Root::Holder { .. } => None,
    };
    ROOTS
        .lock()
        .iter()
        .filter_map(|(name, root)| Some((name.clone(), access(root)?)))
        .collect()
}

pub fn may_run(path: &[u8]) -> Result<(), i32> {
    let runs = |root: &Root| matches!(root, Root::Dir { runs: true, .. });
    if !ROOTS.lock().iter().any(|(_, root)| runs(root)) {
        return Err(ENOTSUP);
    }
    let Resolved::Path { grant, .. } = resolve_at(AT_FDCWD, path)? else {
        return Err(EACCES);
    };
    let found = ROOTS
        .lock()
        .iter()
        .any(|(name, root)| *name == grant && runs(root));
    if found { Ok(()) } else { Err(EACCES) }
}

pub fn absolute(path: &[u8]) -> Result<String, i32> {
    match resolve_at(AT_FDCWD, path)? {
        Resolved::Path { grant, parts, .. } => Ok(format_path(&grant, &parts)),
        Resolved::Names { path } | Resolved::Holder { path, .. } => Ok(path),
        Resolved::File { .. } | Resolved::DirCap { .. } => {
            Ok(String::from_utf8_lossy(path).into_owned())
        }
    }
}

pub fn existing_dir(path: &[u8]) -> Result<String, i32> {
    let (root, parts, _, path) = dir_at(path)?;
    walk_from(root, &parts)?;
    Ok(path)
}

pub fn current_dir() -> String {
    CWD_PATH.lock().clone()
}

fn dir_at(path: &[u8]) -> Result<(Cap, Vec<String>, bool, String), i32> {
    if path.is_empty() {
        return Err(ENOENT);
    }
    match resolve_at(AT_FDCWD, path)? {
        Resolved::Path {
            grant,
            root,
            readonly,
            parts,
        } => {
            let path = format_path(&grant, &parts);
            Ok((root, parts, readonly, path))
        }
        Resolved::File { .. } => Err(ENOTDIR),
        Resolved::Names { .. } | Resolved::Holder { .. } | Resolved::DirCap { .. } => Err(EACCES),
    }
}

fn format_path(grant: &str, parts: &[String]) -> String {
    let mut s = String::from("/");
    s.push_str(grant);
    for p in parts {
        s.push('/');
        s.push_str(p);
    }
    s
}

fn format_rel_path(base: &str, parts: &[String]) -> String {
    let mut s = String::from(base.trim_end_matches('/'));
    if s.is_empty() {
        s.push('/');
    }
    for p in parts {
        if !s.ends_with('/') {
            s.push('/');
        }
        s.push_str(p);
    }
    s
}

fn open_in_parent(
    mut d: Dir,
    last: &str,
    full: String,
    readonly: bool,
    flags: i32,
    cloexec: bool,
) -> Result<i32, i32> {
    let acc = flags & O_ACCMODE;
    if flags & O_DIRECTORY != 0 {
        let h = d.open_dir(last, ALL).map_err(dir_error)?.dir;
        return add(Base::Opened(h).into_obj(full, readonly), cloexec);
    }
    if readonly && acc != O_RDONLY {
        return Err(match d.open_file(last, READ) {
            Err(CallError::Error(DirError::NotFound)) if flags & O_CREAT != 0 => EACCES,
            Err(e) => dir_error(e),
            Ok(_) if flags & O_CREAT != 0 && flags & O_EXCL != 0 => EEXIST,
            Ok(_) => EACCES,
        });
    }
    let rights = acc as u32 | if flags & O_APPEND != 0 { READ } else { 0 };
    let opened = if flags & O_CREAT != 0 && flags & O_EXCL != 0 {
        d.create_file(last).map(|r| r.file)
    } else {
        match d.open_file(last, rights) {
            Err(CallError::Transport(TransportError::PermissionDenied))
                if acc == O_WRONLY && (flags & O_APPEND) != 0 =>
            {
                d.open_file(last, WRITE).map(|r| r.file)
            }
            Err(CallError::Error(DirError::NotFound)) if flags & O_CREAT != 0 => {
                d.create_file(last).map(|r| r.file)
            }
            Err(CallError::Error(DirError::NotAFile)) if acc == O_RDONLY => {
                let h = d.open_dir(last, ALL).map_err(dir_error)?.dir;
                return add(Base::Opened(h).into_obj(full, readonly), cloexec);
            }
            r => r.map(|r| r.file),
        }
    };
    add_file(opened.map_err(dir_error)?, flags, cloexec)
}

fn add_file(file: Handle, flags: i32, cloexec: bool) -> Result<i32, i32> {
    let cap = file.cap();
    let mut f = File::from(Channel::owned(file));
    if flags & O_TRUNC != 0 && flags & O_ACCMODE != O_RDONLY {
        f.truncate(0).map_err(file_error)?;
    }
    add(
        Obj::File {
            f,
            cap,
            pos: 0,
            flags,
            bulk: None,
            lock: Arc::default(),
        },
        cloexec,
    )
}

fn open_names(path: String, cloexec: bool) -> Result<i32, i32> {
    add(
        Obj::Names {
            path,
            next: 0,
            pending: VecDeque::new(),
        },
        cloexec,
    )
}

fn open_received(cap: Cap, rights: u32, flags: i32, cloexec: bool) -> Result<i32, i32> {
    add_file(
        File::from(Channel::new(cap))
            .restrict(rights)
            .map_err(file_error)?
            .file,
        flags,
        cloexec,
    )
}

pub fn openat(dirfd: i32, path: &[u8], flags: i32) -> Result<i32, i32> {
    let cloexec = (flags & O_CLOEXEC) != 0;
    let acc = flags & O_ACCMODE;
    if acc == 0 {
        return Err(EINVAL);
    }
    match resolve_at(dirfd, path)? {
        Resolved::Names { path } | Resolved::Holder { path, .. } => {
            if acc != O_RDONLY {
                return Err(EISDIR);
            }
            open_names(path, cloexec)
        }
        Resolved::File { cap, readonly } => {
            if flags & O_DIRECTORY != 0 {
                return Err(ENOTDIR);
            }
            if flags & O_CREAT != 0 && flags & O_EXCL != 0 {
                return Err(EEXIST);
            }
            if readonly && acc != O_RDONLY {
                return Err(EACCES);
            }
            open_received(cap, acc as u32, flags, cloexec)
        }
        Resolved::DirCap {
            base_fd,
            base_path,
            readonly,
            mut parts,
        } => {
            let full = format_rel_path(&base_path, &parts);
            let Some(last) = parts.pop() else {
                if acc != O_RDONLY {
                    return Err(EISDIR);
                }
                let base = walk_from_dirfd(&base_fd, &[])?;
                return add(base.into_obj(full, readonly), cloexec);
            };
            let base = walk_from_dirfd(&base_fd, &parts)?;
            let Some(d) = base.client() else {
                return Err(ENOENT);
            };
            open_in_parent(d, &last, full, readonly, flags, cloexec)
        }
        Resolved::Path {
            grant,
            root,
            readonly,
            mut parts,
        } => {
            let full = format_path(&grant, &parts);
            let Some(last) = parts.pop() else {
                if acc != O_RDONLY {
                    return Err(EISDIR);
                }
                return add(Base::Granted(root).into_obj(full, readonly), cloexec);
            };
            let base = walk_from(root, &parts)?;
            let Some(d) = base.client() else {
                return Err(ENOENT);
            };
            open_in_parent(d, &last, full, readonly, flags, cloexec)
        }
    }
}

fn read_file_at(
    f: &mut File,
    pos: &mut u64,
    bulk: &mut Option<Memory>,
    out: &mut [u8],
) -> Result<usize, i32> {
    if out.is_empty() {
        return Ok(0);
    }
    let mut done = 0usize;
    while done < out.len() {
        let rem = out.len() - done;
        if rem > CHUNK {
            if bulk.is_none() {
                *bulk = Memory::new(BULK_BITS).ok();
            }
            if let Some(mem) = bulk.as_ref() {
                let frame = Handle::mint(mem.frame(), Rights(Rights::READ.0 | Rights::WRITE.0), 0);
                let n = rem.min(mem.len());
                let got = (f
                    .read_frame(*pos, frame, 0, n as u32)
                    .map_err(file_error)?
                    .read as usize)
                    .min(n);
                if got == 0 {
                    break;
                }
                mem.shared().read_bytes(0, &mut out[done..done + got]);
                *pos += got as u64;
                done += got;
                if got < n {
                    break;
                }
                continue;
            }
        }
        let want = rem.min(CHUNK) as u32;
        let r = f.read(*pos, want).map_err(file_error)?;
        let got = r.data.len().min(rem);
        if got == 0 {
            break;
        }
        out[done..done + got].copy_from_slice(&r.data[..got]);
        *pos += got as u64;
        done += got;
        if got < want as usize {
            break;
        }
    }
    Ok(done)
}

fn write_file_at(
    f: &mut File,
    pos: &mut u64,
    flags: i32,
    bulk: &mut Option<Memory>,
    bytes: &[u8],
) -> Result<usize, i32> {
    if flags & O_APPEND != 0 {
        *pos = file_size(f)?;
    }
    if bytes.is_empty() {
        return Ok(0);
    }
    let mut done = 0usize;
    while done < bytes.len() {
        let rem = bytes.len() - done;
        if rem > CHUNK {
            if bulk.is_none() {
                *bulk = Memory::new(BULK_BITS).ok();
            }
            if let Some(mem) = bulk.as_ref() {
                let frame = Handle::mint(mem.frame(), Rights::READ, 0);
                let n = rem.min(mem.len());
                mem.shared().write_bytes(0, &bytes[done..done + n]);
                let w = (f
                    .write_frame(*pos, frame, 0, n as u32)
                    .map_err(file_error)?
                    .written as usize)
                    .min(n);
                *pos += w as u64;
                done += w;
                if w == 0 {
                    break;
                }
                continue;
            }
        }
        let end = (done + CHUNK).min(bytes.len());
        let w = f
            .write(*pos, &bytes[done..end])
            .map_err(file_error)?
            .written as usize;
        *pos += w as u64;
        done += w;
        if w == 0 {
            break;
        }
    }
    if flags & O_SYNC != 0 {
        f.sync().map_err(file_error)?;
    }
    Ok(done)
}

pub fn write_log(bytes: &[u8]) {
    if !silica_rt::log::write(bytes) {
        let text = alloc::string::String::from_utf8_lossy(bytes);
        let _ = core::fmt::Write::write_str(&mut silica_rt::Debug, &text);
    }
}

pub fn read(fd: i32, out: &mut [u8]) -> Result<usize, i32> {
    let f = get(fd)?;
    let mut o = f.lock();
    match &mut *o {
        Obj::Socket(_) => {
            drop(o);
            crate::net::recv(fd, out, 0)
        }
        Obj::PipeRead { end, nonblocking } => {
            let p = end.pipe();
            let nb = *nonblocking;
            drop(o);
            p.read(out, nb)
        }
        Obj::ProcessPipe { end, nonblocking } => {
            let (pipe, nb) = (end.clone(), *nonblocking);
            drop(o);
            pipe.read(out, nb)
        }
        Obj::PipeWrite { .. } | Obj::Sink => Err(EBADF),
        Obj::Empty | Obj::Log => Ok(0),
        Obj::File {
            f,
            pos,
            flags,
            bulk,
            lock,
            ..
        } => {
            if (*flags & O_ACCMODE) == O_WRONLY {
                return Err(EBADF);
            }
            let n = read_file_at(f, pos, bulk, out)?;
            lock.kept().map(|()| n)
        }
        Obj::LoaderFrame {
            frame,
            mapped,
            len,
            pos,
        } => read_loader_frame(frame.cap(), mapped, *len, pos, out),
        Obj::Dir { .. } | Obj::Names { .. } => Err(EISDIR),
    }
}

pub fn pread(fd: i32, out: &mut [u8], offset: u64) -> Result<usize, i32> {
    let f = get(fd)?;
    let mut o = f.lock();
    match &mut *o {
        Obj::File { f, bulk, lock, .. } => {
            let mut tmp = offset;
            let n = read_file_at(f, &mut tmp, bulk, out)?;
            lock.kept().map(|()| n)
        }
        Obj::LoaderFrame {
            frame, mapped, len, ..
        } => {
            let mut tmp = offset;
            read_loader_frame(frame.cap(), mapped, *len, &mut tmp, out)
        }
        Obj::Dir { .. } | Obj::Names { .. } => Err(EISDIR),
        _ => Err(ESPIPE),
    }
}

pub struct Mapped(Lock<File>);

pub fn mapped(fd: i32) -> Option<Mapped> {
    let f = get(fd).ok()?;
    let o = f.lock();
    let Obj::File {
        cap, flags, lock, ..
    } = &*o
    else {
        return None;
    };
    if (*flags & O_ACCMODE) == O_WRONLY || lock.kept().is_err() {
        return None;
    }
    let slot = free_slot()?;
    if sys::cap_duplicate(slots::SPACE, slot, *cap, Rights::ALL, 0).is_err() {
        silica_rt::ipc::release_slot(slot);
        return None;
    }
    Some(Mapped(Lock::new(File::from(Channel::owned(Handle::new(
        Cap(slot),
    ))))))
}

impl Mapped {
    pub fn window(&self, offset: u64, at: usize, len: usize) -> Result<Option<(Handle, u8)>, i32> {
        let r = self
            .0
            .lock()
            .map_ro(offset, len as u64)
            .map_err(file_error)?;
        let bits = |frame: &Handle| {
            sys::inspect_slot(slots::SPACE, frame.cap().0)
                .ok()
                .flatten()
                .map(|s| s.bits)
        };
        let Some(bits) = bits(&r.frame) else {
            return Ok(None);
        };
        if r.frame_offset != 0 || 1 << bits > len || !at.is_multiple_of(1 << bits) {
            return Err(EINVAL);
        }
        match silica_rt::mem::map_growing(r.frame.cap(), at, Rights::READ) {
            Ok(()) => Ok(Some((r.frame, bits))),
            Err(_)
                if sys::inspect_slot(slots::SPACE, r.frame.cap().0).is_ok_and(|s| s.is_none()) =>
            {
                Ok(None)
            }
            Err(_) => Err(ENOMEM),
        }
    }

    pub fn fill(&self, frame: Cap, offset: u64, len: usize) -> Result<(), i32> {
        let rw = Rights(Rights::READ.0 | Rights::WRITE.0);
        let mut file = self.0.lock();
        let mut done = 0;
        while done < len {
            let lent = Handle::mint(frame, rw, 0);
            let got = file
                .read_frame(offset + done as u64, lent, done as u32, (len - done) as u32)
                .map_err(file_error)?
                .read;
            if got == 0 {
                break;
            }
            done += got as usize;
        }
        Ok(())
    }
}

pub fn write(fd: i32, bytes: &[u8]) -> Result<usize, i32> {
    let f = get(fd)?;
    let mut o = f.lock();
    match &mut *o {
        Obj::Socket(_) => {
            drop(o);
            crate::net::send(fd, bytes)
        }
        Obj::PipeWrite { end, nonblocking } => {
            let p = end.pipe();
            let nb = *nonblocking;
            drop(o);
            p.write(bytes, nb)
        }
        Obj::ProcessPipe { end, nonblocking } => {
            let (pipe, nb) = (end.clone(), *nonblocking);
            drop(o);
            pipe.write(bytes, nb)
        }
        Obj::PipeRead { .. } | Obj::Empty => Err(EBADF),
        Obj::Sink => Ok(bytes.len()),
        Obj::Log => {
            write_log(bytes);
            Ok(bytes.len())
        }
        Obj::File {
            f,
            pos,
            flags,
            bulk,
            lock,
            ..
        } => lock.during(|| write_file_at(f, pos, *flags, bulk, bytes)),
        Obj::LoaderFrame { .. } => Err(EBADF),
        Obj::Dir { .. } | Obj::Names { .. } => Err(EISDIR),
    }
}

pub fn pwrite(fd: i32, bytes: &[u8], offset: u64) -> Result<usize, i32> {
    let f = get(fd)?;
    let mut o = f.lock();
    match &mut *o {
        Obj::File {
            f,
            flags,
            bulk,
            lock,
            ..
        } => {
            let mut tmp = offset;
            lock.during(|| write_file_at(f, &mut tmp, *flags & !O_APPEND, bulk, bytes))
        }
        Obj::Dir { .. } | Obj::Names { .. } => Err(EISDIR),
        _ => Err(ESPIPE),
    }
}

pub fn copy(from: i32, to: i32) -> Result<u64, i32> {
    let (from, to) = (get(from)?, get(to)?);
    let left = match &mut *from.lock() {
        Obj::File { f, pos, flags, .. } if *flags & O_ACCMODE != O_WRONLY => {
            file_size(f)?.saturating_sub(*pos)
        }
        Obj::File { .. } => return Err(EBADF),
        _ => return Err(ENOTSUP),
    };
    match &*to.lock() {
        Obj::File { flags, .. } if *flags & O_ACCMODE != O_RDONLY => {}
        Obj::File { .. } => return Err(EBADF),
        _ => return Err(ENOTSUP),
    }
    let bits = left
        .clamp(1 << 12, 1 << COPY_BITS)
        .next_power_of_two()
        .trailing_zeros() as u8;
    let mem = Memory::new(bits).map_err(|_| ENOMEM)?;
    let mut copied = 0u64;
    while copied < left {
        let want = (left - copied).min(mem.len() as u64) as u32;
        let got = match &mut *from.lock() {
            Obj::File { f, pos, lock, .. } => {
                let frame = Handle::mint(mem.frame(), Rights(Rights::READ.0 | Rights::WRITE.0), 0);
                let got = f
                    .read_frame(*pos, frame, 0, want)
                    .map_err(file_error)?
                    .read
                    .min(want);
                lock.kept()?;
                *pos += u64::from(got);
                got
            }
            _ => return Err(EBADF),
        };
        if got == 0 {
            break;
        }
        match &mut *to.lock() {
            Obj::File {
                f,
                pos,
                flags,
                lock,
                ..
            } => lock.during(|| {
                if *flags & O_APPEND != 0 {
                    *pos = file_size(f)?;
                }
                let mut put = 0;
                while put < got {
                    let frame = Handle::mint(mem.frame(), Rights::READ, 0);
                    let n = f
                        .write_frame(*pos, frame, put, got - put)
                        .map_err(file_error)?
                        .written;
                    if n == 0 {
                        return Err(ENOSPC);
                    }
                    put += n;
                    *pos += u64::from(n);
                }
                if *flags & O_SYNC != 0 {
                    f.sync().map_err(file_error)?;
                }
                Ok(())
            })?,
            _ => return Err(EBADF),
        }
        copied += u64::from(got);
    }
    Ok(copied)
}

pub fn seek(fd: i32, offset: i64, whence: i32) -> Result<i64, i32> {
    let f = get(fd)?;
    let mut o = f.lock();
    let (pos, end_size) = match &mut *o {
        Obj::File { f, pos, .. } => {
            let end = if whence == SEEK_END { file_size(f)? } else { 0 };
            (pos, end)
        }
        Obj::LoaderFrame { len, pos, .. } => (pos, *len),
        _ => return Err(ESPIPE),
    };
    let from = match whence {
        SEEK_SET => 0i64,
        SEEK_CUR => *pos as i64,
        SEEK_END => end_size as i64,
        _ => return Err(EINVAL),
    };
    let at = from.checked_add(offset).filter(|a| *a >= 0).ok_or(EINVAL)?;
    *pos = at as u64;
    Ok(at)
}

fn read_loader_frame(
    frame: Cap,
    mapped: &mut Option<(silica_rt::mem::Lent, usize)>,
    len: u64,
    pos: &mut u64,
    out: &mut [u8],
) -> Result<usize, i32> {
    if out.is_empty() || *pos >= len {
        return Ok(0);
    }
    if mapped.is_none() {
        let info = sys::inspect_slot(slots::SPACE, frame.0)
            .ok()
            .flatten()
            .ok_or(EIO)?;
        if info.bits >= 48 {
            return Err(EIO);
        }
        let frame_size = 1usize << info.bits;
        let lent = silica_rt::mem::Lent::map(frame, info.bits, Rights::READ).map_err(|_| EIO)?;
        *mapped = Some((lent, frame_size));
    }
    let (lent, frame_size) = mapped.as_ref().ok_or(EIO)?;
    let avail = (len - *pos) as usize;
    let n = out.len().min(avail);
    let off = *pos as usize;
    let copy_n = n.min(frame_size.saturating_sub(off));
    lent.region().read_bytes(off, &mut out[..copy_n]);
    *pos += copy_n as u64;
    Ok(copy_n)
}

pub fn fsync(fd: i32) -> Result<(), i32> {
    let f = get(fd)?;
    let mut o = f.lock();
    match &mut *o {
        Obj::File { f, lock, .. } => lock.during(|| f.sync().map(drop).map_err(file_error)),
        Obj::Dir { d, .. } => d.sync().map(drop).map_err(dir_error),
        _ => Err(EINVAL),
    }
}

pub fn ftruncate(fd: i32, size: u64) -> Result<(), i32> {
    let f = get(fd)?;
    let mut o = f.lock();
    match &mut *o {
        Obj::File { f, lock, .. } => lock.during(|| f.truncate(size).map(drop).map_err(file_error)),
        Obj::Dir { .. } | Obj::Names { .. } => Err(EISDIR),
        _ => Err(EINVAL),
    }
}

pub fn truncate(path: &[u8], size: u64) -> Result<(), i32> {
    let fd = openat(AT_FDCWD, path, O_WRONLY)?;
    let r = ftruncate(fd, size);
    let _ = close(fd);
    r
}

pub fn set_modified_fd(fd: i32, modified_ns: u64) -> Result<(), i32> {
    let f = get(fd)?;
    let mut o = f.lock();
    match &mut *o {
        Obj::File { f, .. } => f.set_modified(modified_ns).map(drop).map_err(file_error),
        Obj::Dir { d, .. } => d.set_modified(modified_ns).map(drop).map_err(dir_error),
        Obj::Names { .. } => Err(EROFS),
        _ => Err(EINVAL),
    }
}

pub fn set_modified(dirfd: i32, path: &[u8], modified_ns: u64) -> Result<(), i32> {
    let fd = match openat(dirfd, path, O_WRONLY) {
        Err(EISDIR) => openat(dirfd, path, O_RDONLY | O_DIRECTORY),
        opened => opened,
    }?;
    let r = set_modified_fd(fd, modified_ns);
    let _ = close(fd);
    r
}

fn file_size(f: &mut File) -> Result<u64, i32> {
    Ok(f.stat().map_err(file_error)?.stat.size)
}

fn object(cap: Cap) -> Result<u64, i32> {
    sys::inspect_slot(slots::SPACE, cap.0)
        .ok()
        .flatten()
        .map(|s| s.object)
        .ok_or(EBADF)
}

fn stat_file(f: &mut File, cap: Cap, readonly: bool) -> Result<StatInfo, i32> {
    let s = f.stat().map_err(file_error)?.stat;
    Ok(StatInfo {
        volume: object(cap)?,
        id: s.id,
        size: s.size,
        modified_ns: s.modified_ns,
        kind: S_IFREG,
        readonly,
    })
}

fn stat_names(path: &str) -> StatInfo {
    let (id, size) = if path == "/" {
        (0, names_at(path).len() as u64)
    } else {
        let hash = path.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| {
            (h ^ u64::from(b)).wrapping_mul(0x100_0000_01b3)
        });
        (hash | 1 << 63, 1)
    };
    StatInfo {
        volume: 0,
        id,
        size,
        modified_ns: 0,
        kind: S_IFDIR,
        readonly: true,
    }
}

fn stat_dir(d: &mut Dir, cap: Cap, readonly: bool) -> Result<StatInfo, i32> {
    let s = d.stat().map_err(dir_error)?.stat;
    Ok(StatInfo {
        volume: object(cap)?,
        id: s.id,
        size: s.size,
        modified_ns: s.modified_ns,
        kind: S_IFDIR,
        readonly,
    })
}

pub fn stat_fd(fd: i32) -> Result<StatInfo, i32> {
    let f = get(fd)?;
    let own = |kind| StatInfo {
        volume: 0,
        id: Arc::as_ptr(&f) as u64,
        size: 0,
        modified_ns: 0,
        kind,
        readonly: false,
    };
    let mut o = f.lock();
    match &mut *o {
        Obj::File { f, cap, flags, .. } => stat_file(f, *cap, (*flags & O_ACCMODE) == O_RDONLY),
        Obj::Dir {
            d, cap, readonly, ..
        } => stat_dir(d, *cap, *readonly),
        Obj::Names { path, .. } => Ok(stat_names(path)),
        Obj::PipeRead { .. } | Obj::PipeWrite { .. } | Obj::ProcessPipe { .. } => Ok(own(S_IFIFO)),
        Obj::Socket(_) => Ok(own(S_IFSOCK)),
        Obj::LoaderFrame { frame, len, .. } => Ok(StatInfo {
            volume: 0,
            id: object(frame.cap())?,
            size: *len,
            modified_ns: 0,
            kind: S_IFREG,
            readonly: true,
        }),
        Obj::Empty | Obj::Log | Obj::Sink => Ok(own(S_IFCHR)),
    }
}

fn stat_in_parent(mut d: Dir, last: &str, readonly: bool) -> Result<StatInfo, i32> {
    match d.open_file(last, READ) {
        Ok(r) => {
            let cap = r.file.cap();
            stat_file(&mut File::from(Channel::owned(r.file)), cap, readonly)
        }
        Err(CallError::Error(DirError::NotAFile)) => {
            let h = d.open_dir(last, READ).map_err(dir_error)?.dir;
            let cap = h.cap();
            stat_dir(&mut Dir::from(Channel::owned(h)), cap, readonly)
        }
        Err(e) => Err(dir_error(e)),
    }
}

pub fn stat_path(dirfd: i32, path: &[u8]) -> Result<StatInfo, i32> {
    match resolve_at(dirfd, path)? {
        Resolved::Names { path } | Resolved::Holder { path, .. } => Ok(stat_names(&path)),
        Resolved::File { cap, readonly } => {
            stat_file(&mut File::from(Channel::new(cap)), cap, readonly)
        }
        Resolved::DirCap {
            base_fd,
            readonly,
            mut parts,
            ..
        } => {
            let Some(last) = parts.pop() else {
                let base = walk_from_dirfd(&base_fd, &[])?;
                let Some(mut d) = base.client() else {
                    return Err(ENOENT);
                };
                return stat_dir(&mut d, base.cap(), readonly);
            };
            let base = walk_from_dirfd(&base_fd, &parts)?;
            let Some(d) = base.client() else {
                return Err(ENOENT);
            };
            stat_in_parent(d, &last, readonly)
        }
        Resolved::Path {
            root,
            readonly,
            mut parts,
            ..
        } => {
            let Some(last) = parts.pop() else {
                let mut d = Dir::from(Channel::new(root));
                return stat_dir(&mut d, root, readonly);
            };
            let base = walk_from(root, &parts)?;
            let Some(d) = base.client() else {
                return Err(ENOENT);
            };
            stat_in_parent(d, &last, readonly)
        }
    }
}

pub fn read_entries(fd: i32, buf: &mut [u8]) -> Result<usize, i32> {
    const NAME_AT: usize = 19;
    let f = get(fd)?;
    let mut o = f.lock();
    let mut used = 0usize;
    loop {
        let pending = match &mut *o {
            Obj::Dir {
                d,
                cursor,
                done,
                pending,
                ..
            } => {
                if pending.is_empty() && !*done {
                    let page = d.entries(*cursor).map_err(dir_error)?;
                    for e in page.entries.iter() {
                        pending.push_back(Entry {
                            name: String::from(e.name),
                            id: e.id,
                            dir: matches!(e.kind, EntryKind::Directory),
                        });
                    }
                    *done = page.next == 0 || pending.is_empty();
                    *cursor = page.next;
                }
                pending
            }
            Obj::Names {
                path,
                next,
                pending,
            } => {
                match resolve_abs_str(path)? {
                    Resolved::Holder { entry, is_dir, .. } if *next == 0 => {
                        pending.push_back(Entry {
                            name: entry,
                            id: 0,
                            dir: is_dir,
                        });
                        *next = 1;
                    }
                    Resolved::Names { path } => {
                        let names = names_at(&path);
                        let count = names.len();
                        pending.extend(names.into_iter().skip(*next).map(|name| Entry {
                            name,
                            id: 0,
                            dir: true,
                        }));
                        *next = count;
                    }
                    _ => {}
                }
                pending
            }
            _ => return Err(ENOTDIR),
        };
        let Some(e) = pending.front() else { break };
        let len = (NAME_AT + e.name.len() + 1).next_multiple_of(8);
        if used + len > buf.len() {
            if used == 0 {
                return Err(EINVAL);
            }
            break;
        }
        buf[used..used + len].fill(0);
        buf[used..used + 8].copy_from_slice(&e.id.to_ne_bytes());
        buf[used + 8..used + 16].copy_from_slice(&((used + len) as i64).to_ne_bytes());
        buf[used + 16..used + 18].copy_from_slice(&(len as u16).to_ne_bytes());
        buf[used + 18] = if e.dir { DT_DIR } else { DT_REG };
        buf[used + NAME_AT..used + NAME_AT + e.name.len()].copy_from_slice(e.name.as_bytes());
        used += len;
        pending.pop_front();
    }
    Ok(used)
}

pub fn mkdirat(dirfd: i32, path: &[u8]) -> Result<(), i32> {
    match resolve_at(dirfd, path)? {
        Resolved::Names { .. } | Resolved::Holder { .. } | Resolved::File { .. } => Err(EEXIST),
        Resolved::DirCap {
            base_fd, mut parts, ..
        } => {
            let Some(last) = parts.pop() else {
                return Err(EEXIST);
            };
            let base = walk_from_dirfd(&base_fd, &parts)?;
            let Some(mut d) = base.client() else {
                return Err(EACCES);
            };
            d.create_dir(&last).map(drop).map_err(dir_error)
        }
        Resolved::Path {
            root, mut parts, ..
        } => {
            let Some(last) = parts.pop() else {
                return Err(EEXIST);
            };
            let base = walk_from(root, &parts)?;
            let Some(mut d) = base.client() else {
                return Err(EACCES);
            };
            d.create_dir(&last).map(drop).map_err(dir_error)
        }
    }
}

fn unlink_in_parent(mut d: Dir, last: &str, flags: i32) -> Result<(), i32> {
    let want_dir = (flags & AT_REMOVEDIR) != 0;
    match d.open_dir(last, READ) {
        Ok(_) => {
            if !want_dir {
                return Err(EISDIR);
            }
        }
        Err(CallError::Error(DirError::NotADirectory)) => {
            if want_dir {
                return Err(ENOTDIR);
            }
        }
        Err(CallError::Error(DirError::NotFound)) => return Err(ENOENT),
        Err(e) => return Err(dir_error(e)),
    }
    d.unlink(last).map(drop).map_err(dir_error)
}

pub fn unlinkat(dirfd: i32, path: &[u8], flags: i32) -> Result<(), i32> {
    match resolve_at(dirfd, path)? {
        Resolved::Names { .. } | Resolved::Holder { .. } | Resolved::File { .. } => Err(EACCES),
        Resolved::DirCap {
            base_fd, mut parts, ..
        } => {
            let Some(last) = parts.pop() else {
                return Err(EACCES);
            };
            let base = walk_from_dirfd(&base_fd, &parts)?;
            let Some(d) = base.client() else {
                return Err(EACCES);
            };
            unlink_in_parent(d, &last, flags)
        }
        Resolved::Path {
            root, mut parts, ..
        } => {
            let Some(last) = parts.pop() else {
                return Err(EACCES);
            };
            let base = walk_from(root, &parts)?;
            let Some(d) = base.client() else {
                return Err(EACCES);
            };
            unlink_in_parent(d, &last, flags)
        }
    }
}

fn resolve_parent_and_name(dirfd: i32, path: &[u8]) -> Result<(Base, Option<Cap>, String), i32> {
    match resolve_at(dirfd, path)? {
        Resolved::Names { .. } | Resolved::Holder { .. } | Resolved::File { .. } => Err(EACCES),
        Resolved::DirCap {
            base_fd, mut parts, ..
        } => {
            let Some(name) = parts.pop() else {
                return Err(EACCES);
            };
            let parent = walk_from_dirfd(&base_fd, &parts)?;
            Ok((parent, None, name))
        }
        Resolved::Path {
            root, mut parts, ..
        } => {
            let Some(name) = parts.pop() else {
                return Err(EACCES);
            };
            let parent = walk_from(root, &parts)?;
            Ok((parent, Some(root), name))
        }
    }
}

pub fn renameat(
    olddirfd: i32,
    old_path: &[u8],
    newdirfd: i32,
    new_path: &[u8],
    replace: bool,
) -> Result<(), i32> {
    let (old_parent, old_root, old_name) = resolve_parent_and_name(olddirfd, old_path)?;
    let (new_parent, new_root, new_name) = resolve_parent_and_name(newdirfd, new_path)?;
    if let (Some(a), Some(b)) = (old_root, new_root)
        && a != b
    {
        return Err(EXDEV);
    }
    let to_handle = match new_parent {
        Base::Opened(h) => h,
        Base::Granted(cap) => {
            lend_cap(cap, Rights(Rights::WRITE.0 | Rights::GRANT.0)).ok_or(EMFILE)?
        }
    };
    let Some(mut old_dir) = old_parent.client() else {
        return Err(EACCES);
    };
    if replace {
        old_dir
            .rename_to(&old_name, to_handle, &new_name)
            .map(drop)
            .map_err(dir_error)
    } else {
        old_dir
            .move_new(&old_name, to_handle, &new_name)
            .map(drop)
            .map_err(dir_error)
    }
}

pub fn getcwd(out: &mut [u8]) -> Result<(), i32> {
    let cwd = CWD_PATH.lock();
    if cwd.len() + 1 > out.len() {
        return Err(ERANGE);
    }
    out[..cwd.len()].copy_from_slice(cwd.as_bytes());
    out[cwd.len()] = 0;
    Ok(())
}

pub fn chdir(path: &[u8]) -> Result<(), i32> {
    match resolve_at(AT_FDCWD, path)? {
        Resolved::Names { path } | Resolved::Holder { path, .. } => {
            *CWD_PATH.lock() = path;
            Ok(())
        }
        Resolved::File { .. } => Err(ENOTDIR),
        Resolved::DirCap {
            base_fd,
            base_path,
            parts,
            ..
        } => {
            let _ = walk_from_dirfd(&base_fd, &parts)?;
            *CWD_PATH.lock() = format_rel_path(&base_path, &parts);
            Ok(())
        }
        Resolved::Path {
            grant, root, parts, ..
        } => {
            let _ = walk_from(root, &parts)?;
            *CWD_PATH.lock() = format_path(&grant, &parts);
            Ok(())
        }
    }
}
