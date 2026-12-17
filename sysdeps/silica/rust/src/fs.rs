//! Capability-confined files, directories, and descriptors over `silica.fs.Directory` and `silica.fs.File`.
//!
//! Zero ambient filesystem namespace: a process reaches only the directories
//! granted by its parent (`dirs=<name>:<slot>,...` or `AppManifest` grants:
//! `bundle:ro` and `dir:<name>` use the grant offsets from `silica_pkg::app`).
//! Any `..` escape or revoked capability fails closed with `EACCES`.
#![allow(dead_code)]

use crate::errno::*;
use crate::pipe::{self, ReadEnd, WriteEnd};
use crate::sync::Lock;
use alloc::collections::{BTreeSet, VecDeque};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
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

pub const O_ACCMODE: i32 = 0o3;
pub const O_RDONLY: i32 = 0;
pub const O_WRONLY: i32 = 1;
pub const O_RDWR: i32 = 2;
pub const O_CREAT: i32 = 0o100;
pub const O_EXCL: i32 = 0o200;
pub const O_TRUNC: i32 = 0o1000;
pub const O_APPEND: i32 = 0o2000;
pub const O_NONBLOCK: i32 = 0o4000;
pub const O_DIRECTORY: i32 = 0o200000;
pub const O_CLOEXEC: i32 = 0o2000000;

pub const AT_FDCWD: i32 = -100;
pub const AT_REMOVEDIR: i32 = 0x200;

pub const SEEK_SET: i32 = 0;
pub const SEEK_CUR: i32 = 1;
pub const SEEK_END: i32 = 2;

pub const F_DUPFD: i32 = 0;
pub const F_GETFD: i32 = 1;
pub const F_SETFD: i32 = 2;
pub const F_GETFL: i32 = 3;
pub const F_SETFL: i32 = 4;
pub const F_DUPFD_CLOEXEC: i32 = 1030;
pub const FD_CLOEXEC: i32 = 1;

pub struct Entry {
    pub name: String,
    pub id: u64,
    pub dir: bool,
}

pub const KIND_CHR: i32 = 0;
pub const KIND_REG: i32 = 1;
pub const KIND_DIR: i32 = 2;
pub const KIND_FIFO: i32 = 3;
pub const KIND_SOCK: i32 = 4;

pub struct StatInfo {
    pub id: u64,
    pub size: u64,
    pub modified_ns: u64,
    pub kind: i32,
    pub readonly: bool,
}

pub enum Obj {
    Empty,
    Log,
    File {
        f: File,
        pos: u64,
        flags: i32,
        bulk: Option<Memory>,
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
    /// A directory of names only: the root, or the holder of a received object.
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
    /// Read-only executable shared-library ELF image returned by `silica.pkg.Loader`.
    LoaderFrame {
        frame: Handle,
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
        Self { slots: Vec::new(), free: BTreeSet::new() }
    }

    fn alloc(&mut self, entry: FdEntry) -> i32 {
        if let Some(i) = self.free.pop_first() {
            self.slots[i] = Some(entry);
            return i as i32;
        }
        let i = self.slots.len();
        self.slots.push(Some(entry));
        i as i32
    }

    fn alloc_from(&mut self, min_idx: usize, entry: FdEntry) -> i32 {
        if let Some(&i) = self.free.range(min_idx..).next() {
            self.free.remove(&i);
            self.slots[i] = Some(entry);
            return i as i32;
        }
        while self.slots.len() < min_idx {
            let idx = self.slots.len();
            self.slots.push(None);
            self.free.insert(idx);
        }
        let i = self.slots.len();
        self.slots.push(Some(entry));
        i as i32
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

/// What a top-level name of this program's file tree stands for.
#[derive(Clone)]
enum Root {
    /// A directory granted at launch.
    Dir { cap: Cap, readonly: bool },
    /// A directory holding the one file or directory received while running.
    Holder { name: String, cap: Cap, is_dir: bool, readonly: bool },
}
static CWD_PATH: Lock<String> = Lock::new(String::new());

/// Initialize fds 0/1/2 and discover granted directory capabilities from
/// `dirs=<name>:<slot>,...` and/or `AppManifest` (`bundle:ro` at slot 5).
pub fn start() {
    {
        let mut fds = FDS.lock();
        fds.alloc(FdEntry { obj: Arc::new(Lock::new(Obj::Empty)), cloexec: false });
        fds.alloc(FdEntry { obj: Arc::new(Lock::new(Obj::Log)), cloexec: false });
        fds.alloc(FdEntry { obj: Arc::new(Lock::new(Obj::Log)), cloexec: false });
    }
    let mut dirs = ROOTS.lock();
    let list = silica_rt::option("dirs").unwrap_or_default();
    let endpoint = |n| sys::inspect_slot(slots::SPACE, slots::FIRST_GRANT + n).ok().flatten().is_some_and(|i| i.ty == ObjectType::Endpoint);
    for (name, n) in crate::dir_grants::directories(list, endpoint) {
        let cap = Cap(slots::FIRST_GRANT + n);
        // Probe read-only status once at startup: `bundle:ro` and `:r` grants have no write scope.
        let readonly = name == "bundle" || probe_dir_readonly(cap);
        dirs.push((String::from(name), Root::Dir { cap, readonly }));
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

/// Give the file or directory capability `cap`, received while running, a path
/// in this program's file tree for as long as the program runs.
///
/// The object sits alone in a directory of its own (`/picked-1/photo.png`), so
/// its name is kept and two objects with the same name do not collide.
pub fn name_cap(cap: Cap, name: &str, is_dir: bool) -> Result<String, i32> {
    if name.is_empty() || name == "." || name == ".." || name.contains(['/', '\0']) {
        return Err(EINVAL);
    }
    let readonly = if is_dir { probe_dir_readonly(cap) } else { probe_file_readonly(cap) };
    let mut roots = ROOTS.lock();
    let holder = (1u32..)
        .map(|n| alloc::format!("picked-{n}"))
        .find(|h| roots.iter().all(|(r, _)| r != h))
        .ok_or(EMFILE)?;
    let path = alloc::format!("/{holder}/{name}");
    roots.push((holder, Root::Holder { name: String::from(name), cap, is_dir, readonly }));
    Ok(path)
}

/// `sync` needs the write right and changes nothing in the file.
fn probe_file_readonly(cap: Cap) -> bool {
    matches!(
        File::from(Channel::new(cap)).sync(),
        Err(CallError::Transport(TransportError::PermissionDenied | TransportError::Revoked))
    )
}

fn probe_dir_readonly(cap: Cap) -> bool {
    // Check if the directory's protocol scope permits write/modify by attempting
    // to open an empty-name file (always InvalidName on writable, ReadOnly/PermissionDenied on RO).
    let mut d = Dir::from(Channel::new(cap));
    matches!(
        d.unlink(""),
        Err(CallError::Error(DirError::ReadOnly))
            | Err(CallError::Transport(TransportError::PermissionDenied | TransportError::Revoked))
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

pub fn add_with_flags(obj: Obj, cloexec: bool) -> i32 {
    let entry = FdEntry { obj: Arc::new(Lock::new(obj)), cloexec };
    FDS.lock().alloc(entry)
}

pub fn add(obj: Obj) -> i32 {
    add_with_flags(obj, false)
}

pub fn dup(fd: i32, flags: i32, min_fd: i32) -> Result<i32, i32> {
    let min_idx = usize::try_from(min_fd).map_err(|_| EINVAL)?;
    let obj = get(fd)?;
    let cloexec = (flags & O_CLOEXEC) != 0;
    Ok(FDS.lock().alloc_from(min_idx, FdEntry { obj, cloexec }))
}

pub fn dup2(fd: i32, flags: i32, newfd: i32) -> Result<(), i32> {
    let idx = usize::try_from(newfd).map_err(|_| EBADF)?;
    if idx > 4096 {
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
            let e = usize::try_from(fd).ok().and_then(|i| fds.slots.get(i)).and_then(|e| e.as_ref()).ok_or(EBADF)?;
            Ok(if e.cloexec { FD_CLOEXEC } else { 0 })
        }
        F_SETFD => {
            let mut fds = FDS.lock();
            let e = usize::try_from(fd).ok().and_then(|i| fds.slots.get_mut(i)).and_then(|e| e.as_mut()).ok_or(EBADF)?;
            e.cloexec = (arg as i32 & FD_CLOEXEC) != 0;
            Ok(0)
        }
        F_GETFL => {
            let f = get(fd)?;
            let o = f.lock();
            let fl = match &*o {
                Obj::File { flags, .. } => *flags,
                Obj::Socket(s) => if s.nonblocking { O_RDWR | O_NONBLOCK } else { O_RDWR },
                Obj::PipeRead { nonblocking, .. } => if *nonblocking { O_RDONLY | O_NONBLOCK } else { O_RDONLY },
                Obj::PipeWrite { nonblocking, .. } => if *nonblocking { O_WRONLY | O_NONBLOCK } else { O_WRONLY },
                Obj::Dir { .. } | Obj::Names { .. } => O_RDONLY | O_DIRECTORY,
                Obj::LoaderFrame { .. } => O_RDONLY,
                Obj::Empty => O_RDONLY,
                Obj::Log => O_WRONLY,
            };
            Ok(fl)
        }
        F_SETFL => {
            let f = get(fd)?;
            let mut o = f.lock();
            let nb = (arg as i32 & O_NONBLOCK) != 0;
            match &mut *o {
                Obj::File { flags, .. } => {
                    *flags = (*flags & !(O_APPEND | O_NONBLOCK)) | (arg as i32 & (O_APPEND | O_NONBLOCK));
                    Ok(0)
                }
                Obj::Socket(s) => {
                    s.nonblocking = nb;
                    Ok(0)
                }
                Obj::PipeRead { nonblocking, .. } | Obj::PipeWrite { nonblocking, .. } => {
                    *nonblocking = nb;
                    Ok(0)
                }
                _ => Ok(0),
            }
        }
        _ => Err(ENOSYS),
    }
}

pub fn pipe(flags: i32) -> Result<(i32, i32), i32> {
    let nb = (flags & O_NONBLOCK) != 0;
    let ce = (flags & O_CLOEXEC) != 0;
    let (r, w) = pipe::pair();
    let rfd = add_with_flags(Obj::PipeRead { end: r, nonblocking: nb }, ce);
    let wfd = add_with_flags(Obj::PipeWrite { end: w, nonblocking: nb }, ce);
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
            DirError::InvalidName | DirError::Invalid => EINVAL,
            DirError::NoSpace => ENOSPC,
            DirError::ReadOnly => EROFS,
            DirError::NoRoom => EMFILE,
            DirError::WrongKey => EACCES,
            _ => EIO,
        },
        CallError::Transport(t) => transport_error(t),
    }
}

fn file_error(e: CallError<FileError>) -> i32 {
    match e {
        CallError::Error(e) => match e {
            FileError::Invalid => EINVAL,
            FileError::NoSpace => ENOSPC,
            FileError::ReadOnly => EROFS,
            FileError::NoRoom => EMFILE,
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
    RootList,
    /// The directory a received object sits in, holding that one entry.
    Holder { path: String, entry: String, is_dir: bool },
    /// A received file.
    File { cap: Cap, readonly: bool },
    /// Relative walk anchored directly at an open `dirfd` capability (immune to parent rename).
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
                // Never escape above a granted directory (`/work/..` or `/..`).
                if parts.len() <= 1 {
                    return Err(EACCES);
                }
                parts.pop();
            }
            s => parts.push(String::from(s)),
        }
    }
    if parts.is_empty() {
        return Ok(Resolved::RootList);
    }
    resolve_parts(parts)
}

/// Resolve a normalized, non-empty absolute path.
fn resolve_parts(mut parts: Vec<String>) -> Result<Resolved, i32> {
    let mut grant = parts.remove(0);
    let root = ROOTS.lock().iter().find(|(n, _)| n == &grant).map(|(_, r)| r.clone()).ok_or(ENOENT)?;
    match root {
        Root::Dir { cap, readonly } => Ok(Resolved::Path { grant, root: cap, readonly, parts }),
        Root::Holder { name, is_dir, .. } if parts.is_empty() => {
            Ok(Resolved::Holder { path: format_path(&grant, &[]), entry: name, is_dir })
        }
        Root::Holder { name, cap, is_dir, readonly } => {
            if parts.remove(0) != name {
                return Err(ENOENT);
            }
            if is_dir {
                grant.push('/');
                grant.push_str(&name);
                return Ok(Resolved::Path { grant, root: cap, readonly, parts });
            }
            if parts.is_empty() { Ok(Resolved::File { cap, readonly }) } else { Err(ENOTDIR) }
        }
    }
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
        // Walk directly from the open `dirfd` capability when the relative path stays below it.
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
            return Ok(Resolved::DirCap { base_fd: f, base_path, readonly, parts });
        }
        // Relative `..` above `dirfd`: resolve within the same grant root, refusing escape above the grant.
        let base_trimmed = base_path.trim_start_matches('/');
        let mut abs_parts: Vec<String> = base_trimmed.split('/').filter(|s| !s.is_empty()).map(String::from).collect();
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
    // Check relative `..` escape before combining with `/<grant>/...`.
    let base_trimmed = base_path.trim_start_matches('/');
    let mut parts: Vec<String> = base_trimmed.split('/').filter(|s| !s.is_empty()).map(String::from).collect();
    if parts.is_empty() {
        return Err(EACCES);
    }
    let grant_depth = 1usize; // parts[0] is grant name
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
    fn client(&self) -> Option<Dir> {
        match self {
            Base::Granted(c) => Some(Dir::from(Channel::new(*c))),
            Base::Opened(h) => Some(Dir::from(Channel::new(h.cap()))),
        }
    }

    fn into_obj(self, path: String, readonly: bool) -> Obj {
        match self {
            Base::Granted(c) => {
                Obj::Dir { d: Dir::from(Channel::new(c)), cap: c, path, readonly, cursor: 0, done: false, pending: VecDeque::new() }
            }
            Base::Opened(h) => {
                let c = h.cap();
                Obj::Dir { d: Dir::from(Channel::owned(h)), cap: c, path, readonly, cursor: 0, done: false, pending: VecDeque::new() }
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
        let Some(mut d) = base.client() else { return Err(ENOENT) };
        let next = open_dir_best(&mut d, p)?;
        base = Base::Opened(next);
    }
    Ok(base)
}

fn walk_from_dirfd(fd: &Fd, parents: &[String]) -> Result<Base, i32> {
    // Derive a duplicate capability from the open dirfd so we do not hold its lock across IPC walks.
    let cap = {
        let o = fd.lock();
        match &*o {
            Obj::Dir { cap, .. } => *cap,
            _ => return Err(ENOTDIR),
        }
    };
    let dup = lend_cap(cap, Rights(Rights::READ.0 | Rights::WRITE.0 | Rights::GRANT.0))
        .or_else(|| lend_cap(cap, Rights(Rights::READ.0 | Rights::WRITE.0)))
        .ok_or(EMFILE)?;
    let mut base = Base::Opened(dup);
    for p in parents {
        let Some(mut d) = base.client() else { return Err(ENOENT) };
        let next = open_dir_best(&mut d, p)?;
        base = Base::Opened(next);
    }
    Ok(base)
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

fn open_in_parent(mut d: Dir, last: &str, full: String, readonly: bool, flags: i32, cloexec: bool) -> Result<i32, i32> {
    let acc = flags & O_ACCMODE;
    if flags & O_DIRECTORY != 0 {
        let h = d.open_dir(last, ALL).map_err(dir_error)?.dir;
        return Ok(add_with_flags(Base::Opened(h).into_obj(full, readonly), cloexec));
    }
    let rights = match acc {
        O_RDONLY => READ,
        O_WRONLY if (flags & O_APPEND) == 0 => WRITE,
        _ => READ | WRITE,
    };
    let opened = if flags & O_CREAT != 0 && flags & O_EXCL != 0 {
        d.create_file(last).map(|r| r.file)
    } else {
        match d.open_file(last, rights) {
            Err(CallError::Transport(TransportError::PermissionDenied)) if acc == O_WRONLY && (flags & O_APPEND) != 0 => {
                d.open_file(last, WRITE).map(|r| r.file)
            }
            Err(CallError::Error(DirError::NotFound)) if flags & O_CREAT != 0 => d.create_file(last).map(|r| r.file),
            Err(CallError::Error(DirError::NotAFile)) if acc == O_RDONLY => {
                let h = d.open_dir(last, ALL).map_err(dir_error)?.dir;
                return Ok(add_with_flags(Base::Opened(h).into_obj(full, readonly), cloexec));
            }
            r => r.map(|r| r.file),
        }
    };
    let mut f = File::from(Channel::owned(opened.map_err(dir_error)?));
    if flags & O_TRUNC != 0 && acc != O_RDONLY {
        f.truncate(0).map_err(file_error)?;
    }
    Ok(add_with_flags(Obj::File { f, pos: 0, flags, bulk: None }, cloexec))
}

fn open_names(path: String, cloexec: bool) -> i32 {
    add_with_flags(Obj::Names { path, next: 0, pending: VecDeque::new() }, cloexec)
}

/// Open a file that is reached by its own capability, not through a directory.
fn open_received(cap: Cap, rights: u32, flags: i32, cloexec: bool) -> Result<i32, i32> {
    let opened = File::from(Channel::new(cap)).restrict(rights).map_err(file_error)?.file;
    let mut f = File::from(Channel::owned(opened));
    if flags & O_TRUNC != 0 && rights & WRITE != 0 {
        f.truncate(0).map_err(file_error)?;
    }
    Ok(add_with_flags(Obj::File { f, pos: 0, flags, bulk: None }, cloexec))
}

pub fn openat(dirfd: i32, path: &[u8], flags: i32) -> Result<i32, i32> {
    let cloexec = (flags & O_CLOEXEC) != 0;
    let acc = flags & O_ACCMODE;
    match resolve_at(dirfd, path)? {
        Resolved::RootList => {
            if acc != O_RDONLY {
                return Err(EISDIR);
            }
            Ok(open_names(String::from("/"), cloexec))
        }
        Resolved::Holder { path, .. } => {
            if acc != O_RDONLY {
                return Err(EISDIR);
            }
            Ok(open_names(path, cloexec))
        }
        Resolved::File { cap, .. } => {
            if flags & O_DIRECTORY != 0 {
                return Err(ENOTDIR);
            }
            if flags & O_CREAT != 0 && flags & O_EXCL != 0 {
                return Err(EEXIST);
            }
            let rights = match acc {
                O_RDONLY => READ,
                O_WRONLY => WRITE,
                _ => READ | WRITE,
            };
            open_received(cap, rights, flags, cloexec)
        }
        Resolved::DirCap { base_fd, base_path, readonly, mut parts } => {
            let full = format_rel_path(&base_path, &parts);
            let Some(last) = parts.pop() else {
                if acc != O_RDONLY {
                    return Err(EISDIR);
                }
                let base = walk_from_dirfd(&base_fd, &[])?;
                return Ok(add_with_flags(base.into_obj(full, readonly), cloexec));
            };
            let base = walk_from_dirfd(&base_fd, &parts)?;
            let Some(d) = base.client() else { return Err(ENOENT) };
            open_in_parent(d, &last, full, readonly, flags, cloexec)
        }
        Resolved::Path { grant, root, readonly, mut parts } => {
            let full = format_path(&grant, &parts);
            let Some(last) = parts.pop() else {
                if acc != O_RDONLY {
                    return Err(EISDIR);
                }
                return Ok(add_with_flags(Base::Granted(root).into_obj(full, readonly), cloexec));
            };
            let base = walk_from(root, &parts)?;
            let Some(d) = base.client() else { return Err(ENOENT) };
            open_in_parent(d, &last, full, readonly, flags, cloexec)
        }
    }
}

fn read_file_at(f: &mut File, pos: &mut u64, bulk: &mut Option<Memory>, out: &mut [u8]) -> Result<usize, i32> {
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
            if let Some(mem) = bulk.as_ref()
                && let Some(frame) = lend_cap(mem.frame(), Rights(Rights::READ.0 | Rights::WRITE.0))
            {
                let n = rem.min(mem.len());
                let got = (f.read_frame(*pos, frame, 0, n as u32).map_err(file_error)?.read as usize).min(n);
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

fn write_file_at(f: &mut File, pos: &mut u64, append: bool, bulk: &mut Option<Memory>, bytes: &[u8]) -> Result<usize, i32> {
    if append {
        *pos = stat_file(f, false)?.size;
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
            if let Some(mem) = bulk.as_ref()
                && let Some(frame) = lend_cap(mem.frame(), Rights::READ)
            {
                let n = rem.min(mem.len());
                mem.shared().write_bytes(0, &bytes[done..done + n]);
                let w = (f.write_frame(*pos, frame, 0, n as u32).map_err(file_error)?.written as usize).min(n);
                *pos += w as u64;
                done += w;
                if w == 0 {
                    break;
                }
                continue;
            }
        }
        let end = (done + CHUNK).min(bytes.len());
        let w = f.write(*pos, &bytes[done..end]).map_err(file_error)?.written as usize;
        *pos += w as u64;
        done += w;
        if w == 0 {
            break;
        }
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
        Obj::PipeWrite { .. } => Err(EBADF),
        Obj::Empty | Obj::Log => Ok(0),
        Obj::File { f, pos, flags, bulk } => {
            if (*flags & O_ACCMODE) == O_WRONLY {
                return Err(EBADF);
            }
            read_file_at(f, pos, bulk, out)
        }
        Obj::LoaderFrame { frame, len, pos } => read_loader_frame(frame.cap(), *len, pos, out),
        Obj::Dir { .. } | Obj::Names { .. } => Err(EISDIR),
    }
}

pub fn pread(fd: i32, out: &mut [u8], offset: u64) -> Result<usize, i32> {
    let f = get(fd)?;
    let mut o = f.lock();
    match &mut *o {
        Obj::File { f, bulk, .. } => {
            let mut tmp = offset;
            read_file_at(f, &mut tmp, bulk, out)
        }
        Obj::LoaderFrame { frame, len, .. } => {
            let mut tmp = offset;
            read_loader_frame(frame.cap(), *len, &mut tmp, out)
        }
        Obj::Dir { .. } | Obj::Names { .. } => Err(EISDIR),
        _ => Err(ESPIPE),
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
        Obj::PipeRead { .. } | Obj::Empty => Err(EBADF),
        Obj::Log => {
            write_log(bytes);
            Ok(bytes.len())
        }
        Obj::File { f, pos, flags, bulk } => write_file_at(f, pos, (*flags & O_APPEND) != 0, bulk, bytes),
        Obj::LoaderFrame { .. } => Err(EBADF),
        Obj::Dir { .. } | Obj::Names { .. } => Err(EISDIR),
    }
}

pub fn pwrite(fd: i32, bytes: &[u8], offset: u64) -> Result<usize, i32> {
    let f = get(fd)?;
    let mut o = f.lock();
    match &mut *o {
        Obj::File { f, bulk, .. } => {
            let mut tmp = offset;
            write_file_at(f, &mut tmp, false, bulk, bytes)
        }
        Obj::Dir { .. } | Obj::Names { .. } => Err(EISDIR),
        _ => Err(ESPIPE),
    }
}

pub fn seek(fd: i32, offset: i64, whence: i32) -> Result<i64, i32> {
    let f = get(fd)?;
    let mut o = f.lock();
    let (pos, end_size) = match &mut *o {
        Obj::File { f, pos, .. } => {
            let end = if whence == SEEK_END { stat_file(f, false)?.size } else { 0 };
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

fn read_loader_frame(frame: Cap, len: u64, pos: &mut u64, out: &mut [u8]) -> Result<usize, i32> {
    if out.is_empty() || *pos >= len {
        return Ok(0);
    }
    let avail = (len - *pos) as usize;
    let n = out.len().min(avail);
    let info = sys::inspect_slot(slots::SPACE, frame.0).ok().flatten().ok_or(EIO)?;
    let frame_size = 1usize << info.bits;
    let off = *pos as usize;
    let copy_n = n.min(frame_size.saturating_sub(off));
    let mapped = silica_rt::mem::Lent::map(frame, info.bits, Rights::READ).map_err(|_| EIO)?;
    mapped.region().read_bytes(off, &mut out[..copy_n]);
    *pos += copy_n as u64;
    Ok(copy_n)
}

pub fn fsync(fd: i32) -> Result<(), i32> {
    let f = get(fd)?;
    let mut o = f.lock();
    match &mut *o {
        Obj::File { f, .. } => f.sync().map(drop).map_err(file_error),
        Obj::Dir { d, .. } => d.sync().map(drop).map_err(dir_error),
        _ => Err(EINVAL),
    }
}

pub fn ftruncate(fd: i32, size: u64) -> Result<(), i32> {
    let f = get(fd)?;
    let mut o = f.lock();
    match &mut *o {
        Obj::File { f, .. } => f.truncate(size).map(drop).map_err(file_error),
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

fn stat_file(f: &mut File, readonly: bool) -> Result<StatInfo, i32> {
    let s = f.stat().map_err(file_error)?.stat;
    Ok(StatInfo { id: s.id, size: s.size, modified_ns: s.modified_ns, kind: KIND_REG, readonly })
}

/// Names directories have no object of their own: their id is made from the
/// path, so that two of them are not taken for the same directory.
fn stat_names(path: &str) -> StatInfo {
    let (id, size) = if path == "/" {
        (0, ROOTS.lock().len() as u64)
    } else {
        // FNV-1a, with the top bit set: the ids file services give start at 1.
        let hash = path.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| (h ^ u64::from(b)).wrapping_mul(0x100_0000_01b3));
        (hash | 1 << 63, 1)
    };
    StatInfo { id, size, modified_ns: 0, kind: KIND_DIR, readonly: true }
}

fn stat_dir(d: &mut Dir, readonly: bool) -> Result<StatInfo, i32> {
    let s = d.stat().map_err(dir_error)?.stat;
    Ok(StatInfo { id: s.id, size: s.size, modified_ns: s.modified_ns, kind: KIND_DIR, readonly })
}

pub fn stat_fd(fd: i32) -> Result<StatInfo, i32> {
    let f = get(fd)?;
    let mut o = f.lock();
    match &mut *o {
        Obj::File { f, flags, .. } => {
            let ro = (*flags & O_ACCMODE) == O_RDONLY;
            stat_file(f, ro)
        }
        Obj::Dir { d, readonly, .. } => stat_dir(d, *readonly),
        Obj::Names { path, .. } => Ok(stat_names(path)),
        Obj::PipeRead { .. } | Obj::PipeWrite { .. } => {
            Ok(StatInfo { id: 0, size: 0, modified_ns: 0, kind: KIND_FIFO, readonly: false })
        }
        Obj::Socket(_) => Ok(StatInfo { id: 0, size: 0, modified_ns: 0, kind: KIND_SOCK, readonly: false }),
        Obj::LoaderFrame { frame, len, .. } => {
            Ok(StatInfo { id: frame.cap().0, size: *len, modified_ns: 0, kind: KIND_REG, readonly: true })
        }
        Obj::Empty | Obj::Log => Ok(StatInfo { id: 0, size: 0, modified_ns: 0, kind: KIND_CHR, readonly: false }),
    }
}

fn stat_in_parent(mut d: Dir, last: &str, readonly: bool) -> Result<StatInfo, i32> {
    match d.open_file(last, READ) {
        Ok(r) => stat_file(&mut File::from(Channel::owned(r.file)), readonly),
        Err(CallError::Error(DirError::NotAFile)) => {
            let h = d.open_dir(last, READ).map_err(dir_error)?.dir;
            stat_dir(&mut Dir::from(Channel::owned(h)), readonly)
        }
        Err(e) => Err(dir_error(e)),
    }
}

pub fn stat_path(dirfd: i32, path: &[u8]) -> Result<StatInfo, i32> {
    match resolve_at(dirfd, path)? {
        Resolved::RootList => Ok(stat_names("/")),
        Resolved::Holder { path, .. } => Ok(stat_names(&path)),
        Resolved::File { cap, readonly } => stat_file(&mut File::from(Channel::new(cap)), readonly),
        Resolved::DirCap { base_fd, readonly, mut parts, .. } => {
            let Some(last) = parts.pop() else {
                let base = walk_from_dirfd(&base_fd, &[])?;
                let Some(mut d) = base.client() else { return Err(ENOENT) };
                return stat_dir(&mut d, readonly);
            };
            let base = walk_from_dirfd(&base_fd, &parts)?;
            let Some(d) = base.client() else { return Err(ENOENT) };
            stat_in_parent(d, &last, readonly)
        }
        Resolved::Path { root, readonly, mut parts, .. } => {
            let Some(last) = parts.pop() else {
                let mut d = Dir::from(Channel::new(root));
                return stat_dir(&mut d, readonly);
            };
            let base = walk_from(root, &parts)?;
            let Some(d) = base.client() else { return Err(ENOENT) };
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
            Obj::Dir { d, cursor, done, pending, .. } => {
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
            Obj::Names { path, next, pending } => {
                if path == "/" {
                    let roots = ROOTS.lock();
                    pending.extend(roots.iter().skip(*next).map(|(name, _)| Entry { name: name.clone(), id: 0, dir: true }));
                    *next = roots.len();
                } else if *next == 0
                    && let Resolved::Holder { entry, is_dir, .. } = resolve_abs_str(path)?
                {
                    pending.push_back(Entry { name: entry, id: 0, dir: is_dir });
                    *next = 1;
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
        buf[used + 18] = if e.dir { 4 } else { 8 }; // DT_DIR=4, DT_REG=8
        buf[used + NAME_AT..used + NAME_AT + e.name.len()].copy_from_slice(e.name.as_bytes());
        used += len;
        pending.pop_front();
    }
    Ok(used)
}

pub fn mkdirat(dirfd: i32, path: &[u8]) -> Result<(), i32> {
    match resolve_at(dirfd, path)? {
        Resolved::RootList | Resolved::Holder { .. } | Resolved::File { .. } => Err(EEXIST),
        Resolved::DirCap { base_fd, mut parts, .. } => {
            let Some(last) = parts.pop() else { return Err(EEXIST) };
            let base = walk_from_dirfd(&base_fd, &parts)?;
            let Some(mut d) = base.client() else { return Err(EACCES) };
            d.create_dir(&last).map(drop).map_err(dir_error)
        }
        Resolved::Path { root, mut parts, .. } => {
            let Some(last) = parts.pop() else { return Err(EEXIST) };
            let base = walk_from(root, &parts)?;
            let Some(mut d) = base.client() else { return Err(EACCES) };
            d.create_dir(&last).map(drop).map_err(dir_error)
        }
    }
}

fn unlink_in_parent(mut d: Dir, last: &str, flags: i32) -> Result<(), i32> {
    let want_dir = (flags & AT_REMOVEDIR) != 0;
    // Enforce POSIX AT_REMOVEDIR distinction: unlink() on dir -> EISDIR, rmdir() on file -> ENOTDIR.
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
        Resolved::RootList | Resolved::Holder { .. } | Resolved::File { .. } => Err(EACCES),
        Resolved::DirCap { base_fd, mut parts, .. } => {
            let Some(last) = parts.pop() else { return Err(EACCES) };
            let base = walk_from_dirfd(&base_fd, &parts)?;
            let Some(d) = base.client() else { return Err(EACCES) };
            unlink_in_parent(d, &last, flags)
        }
        Resolved::Path { root, mut parts, .. } => {
            let Some(last) = parts.pop() else { return Err(EACCES) };
            let base = walk_from(root, &parts)?;
            let Some(d) = base.client() else { return Err(EACCES) };
            unlink_in_parent(d, &last, flags)
        }
    }
}

fn resolve_parent_and_name(dirfd: i32, path: &[u8]) -> Result<(Base, Option<Cap>, String), i32> {
    match resolve_at(dirfd, path)? {
        Resolved::RootList | Resolved::Holder { .. } | Resolved::File { .. } => Err(EACCES),
        Resolved::DirCap { base_fd, mut parts, .. } => {
            let Some(name) = parts.pop() else { return Err(EACCES) };
            let parent = walk_from_dirfd(&base_fd, &parts)?;
            Ok((parent, None, name))
        }
        Resolved::Path { root, mut parts, .. } => {
            let Some(name) = parts.pop() else { return Err(EACCES) };
            let parent = walk_from(root, &parts)?;
            Ok((parent, Some(root), name))
        }
    }
}

pub fn renameat(olddirfd: i32, old_path: &[u8], newdirfd: i32, new_path: &[u8]) -> Result<(), i32> {
    let (old_parent, old_root, old_name) = resolve_parent_and_name(olddirfd, old_path)?;
    let (new_parent, new_root, new_name) = resolve_parent_and_name(newdirfd, new_path)?;
    if let (Some(a), Some(b)) = (old_root, new_root)
        && a != b
    {
        return Err(EXDEV);
    }
    let to_handle = match new_parent {
        Base::Opened(h) => h,
        Base::Granted(cap) => lend_cap(cap, Rights(Rights::WRITE.0 | Rights::GRANT.0)).ok_or(EMFILE)?,
    };
    let Some(mut old_dir) = old_parent.client() else { return Err(EACCES) };
    old_dir.rename_to(&old_name, to_handle, &new_name).map(drop).map_err(dir_error)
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
        Resolved::RootList => {
            *CWD_PATH.lock() = String::from("/");
            Ok(())
        }
        Resolved::Holder { path, .. } => {
            *CWD_PATH.lock() = path;
            Ok(())
        }
        Resolved::File { .. } => Err(ENOTDIR),
        Resolved::DirCap { base_fd, base_path, parts, .. } => {
            let _ = walk_from_dirfd(&base_fd, &parts)?;
            *CWD_PATH.lock() = format_rel_path(&base_path, &parts);
            Ok(())
        }
        Resolved::Path { grant, root, parts, .. } => {
            // Verify directory exists and is accessible.
            let _ = walk_from(root, &parts)?;
            *CWD_PATH.lock() = format_path(&grant, &parts);
            Ok(())
        }
    }
}
