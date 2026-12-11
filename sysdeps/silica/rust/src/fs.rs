//! Capability-confined files, directories, and descriptors over `silica.fs.Directory` and `silica.fs.File`.
//!
//! Zero ambient filesystem namespace: a process reaches only the directories
//! granted by its parent (`dirs=<name>:<slot>,...` or `AppManifest` grants:
//! `bundle:ro` at grant slot 5 and `dir:<name>` from grant slot 6 onward).
//! Any `..` escape or revoked capability fails closed with `EACCES`.
#![allow(dead_code)]

use crate::errno::*;
use crate::pipe::{self, ReadEnd, WriteEnd};
use crate::sync::Lock;
use alloc::collections::VecDeque;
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
const ALL: u32 = 0x1f;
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

pub struct StatInfo {
    pub id: u64,
    pub size: u64,
    pub modified_ns: u64,
    pub is_dir: bool,
    pub is_file: bool,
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
        path: String,
        cursor: u64,
        done: bool,
        pending: VecDeque<Entry>,
    },
    Names {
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
}

pub struct FdEntry {
    pub obj: Arc<Lock<Obj>>,
    pub cloexec: bool,
}

pub type Fd = Arc<Lock<Obj>>;

static FDS: Lock<Vec<Option<FdEntry>>> = Lock::new(Vec::new());
static DIRS: Lock<Vec<(String, Cap)>> = Lock::new(Vec::new());
static CWD_PATH: Lock<String> = Lock::new(String::new());

/// Initialize fds 0/1/2 and discover granted directory capabilities from
/// `dirs=<name>:<slot>,...` and/or `AppManifest` (`bundle:ro` at slot 5).
pub fn start() {
    {
        let mut fds = FDS.lock();
        fds.push(Some(FdEntry { obj: Arc::new(Lock::new(Obj::Empty)), cloexec: false }));
        fds.push(Some(FdEntry { obj: Arc::new(Lock::new(Obj::Log)), cloexec: false }));
        fds.push(Some(FdEntry { obj: Arc::new(Lock::new(Obj::Log)), cloexec: false }));
    }
    let mut dirs = DIRS.lock();
    if let Some(list) = silica_rt::option("dirs") {
        let mut manifest_idx = 0u64;
        for item in list.split(',') {
            if let Some((name, n)) = item.split_once(':') {
                let Ok(n) = n.parse::<u64>() else { continue };
                if !name.is_empty() && !name.contains('/') && n < 64 {
                    dirs.push((String::from(name), Cap(slots::FIRST_GRANT + n)));
                }
            } else if !item.is_empty() && !item.contains('/') && manifest_idx < 64 {
                // AppManifest (`sessiond`) passes `dirs=name1,name2` mapped to `SLOT_FIRST_DIR (6) + idx`.
                let slot = slots::FIRST_GRANT + 6 + manifest_idx;
                manifest_idx += 1;
                if sys::inspect_slot(slots::SPACE, slot).ok().flatten().is_some_and(|i| i.ty == ObjectType::Endpoint) {
                    dirs.push((String::from(item), Cap(slot)));
                }
            }
        }
    }
    // AppManifest (`silica-pkg` / `sessiond`) passes `bundle:ro` at grant slot 5
    // when declared in `silica-app.toml`. Expose it as `/bundle` if not already named.
    if !dirs.iter().any(|(n, _)| n == "bundle") {
        let bundle_slot = slots::FIRST_GRANT + 5;
        if sys::inspect_slot(slots::SPACE, bundle_slot).ok().flatten().is_some_and(|i| i.ty == ObjectType::Endpoint) {
            dirs.push((String::from("bundle"), Cap(bundle_slot)));
        }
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

pub fn get(fd: i32) -> Result<Fd, i32> {
    let fds = FDS.lock();
    usize::try_from(fd)
        .ok()
        .and_then(|i| fds.get(i))
        .and_then(|e| e.as_ref())
        .map(|e| Arc::clone(&e.obj))
        .ok_or(EBADF)
}

pub fn add_with_flags(obj: Obj, cloexec: bool) -> i32 {
    let entry = FdEntry { obj: Arc::new(Lock::new(obj)), cloexec };
    let mut fds = FDS.lock();
    if let Some(i) = fds.iter().position(Option::is_none) {
        fds[i] = Some(entry);
        return i as i32;
    }
    fds.push(Some(entry));
    fds.len() as i32 - 1
}

pub fn add(obj: Obj) -> i32 {
    add_with_flags(obj, false)
}

pub fn dup(fd: i32, flags: i32, min_fd: i32) -> Result<i32, i32> {
    let min_idx = usize::try_from(min_fd).map_err(|_| EINVAL)?;
    let obj = get(fd)?;
    let cloexec = (flags & O_CLOEXEC) != 0;
    let mut fds = FDS.lock();
    if fds.len() < min_idx {
        fds.resize_with(min_idx, || None);
    }
    for i in min_idx..fds.len() {
        if fds[i].is_none() {
            fds[i] = Some(FdEntry { obj, cloexec });
            return Ok(i as i32);
        }
    }
    fds.push(Some(FdEntry { obj, cloexec }));
    Ok(fds.len() as i32 - 1)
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
    let old = {
        let mut fds = FDS.lock();
        if fds.len() <= idx {
            fds.resize_with(idx + 1, || None);
        }
        fds[idx].replace(FdEntry { obj, cloexec })
    };
    drop(old);
    Ok(())
}

pub fn close(fd: i32) -> Result<(), i32> {
    let taken = {
        let mut fds = FDS.lock();
        let slot = usize::try_from(fd).ok().and_then(|i| fds.get_mut(i)).ok_or(EBADF)?;
        slot.take().ok_or(EBADF)?
    };
    drop(taken);
    Ok(())
}

pub fn fcntl(fd: i32, cmd: i32, arg: i64) -> Result<i32, i32> {
    match cmd {
        F_DUPFD => dup(fd, 0, arg as i32),
        F_DUPFD_CLOEXEC => dup(fd, O_CLOEXEC, arg as i32),
        F_GETFD => {
            let fds = FDS.lock();
            let e = usize::try_from(fd).ok().and_then(|i| fds.get(i)).and_then(|e| e.as_ref()).ok_or(EBADF)?;
            Ok(if e.cloexec { FD_CLOEXEC } else { 0 })
        }
        F_SETFD => {
            let mut fds = FDS.lock();
            let e = usize::try_from(fd).ok().and_then(|i| fds.get_mut(i)).and_then(|e| e.as_mut()).ok_or(EBADF)?;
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
    Path { grant: String, root: Cap, parts: Vec<String> },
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
    let grant = parts.remove(0);
    let dirs = DIRS.lock();
    let cap = dirs.iter().find(|(n, _)| n == &grant).map(|(_, c)| *c).ok_or(ENOENT)?;
    Ok(Resolved::Path { grant, root: cap, parts })
}

fn resolve_at(dirfd: i32, raw_bytes: &[u8]) -> Result<Resolved, i32> {
    let raw = core::str::from_utf8(raw_bytes).map_err(|_| EINVAL)?;
    if raw.starts_with('/') {
        return resolve_abs_str(raw);
    }
    let base_path = if dirfd == AT_FDCWD {
        CWD_PATH.lock().clone()
    } else {
        let f = get(dirfd)?;
        let o = f.lock();
        match &*o {
            Obj::Dir { path, .. } => path.clone(),
            Obj::Names { .. } => String::from("/"),
            _ => return Err(ENOTDIR),
        }
    };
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
    let grant = parts.remove(0);
    let dirs = DIRS.lock();
    let cap = dirs.iter().find(|(n, _)| n == &grant).map(|(_, c)| *c).ok_or(ENOENT)?;
    Ok(Resolved::Path { grant, root: cap, parts })
}

enum Base {
    Names,
    Granted(Cap),
    Opened(Handle),
}

impl Base {
    fn client(&self) -> Option<Dir> {
        match self {
            Base::Names => None,
            Base::Granted(c) => Some(Dir::from(Channel::new(*c))),
            Base::Opened(h) => Some(Dir::from(Channel::new(h.cap()))),
        }
    }

    fn into_obj(self, path: String) -> Obj {
        match self {
            Base::Names => Obj::Names { next: 0, pending: VecDeque::new() },
            Base::Granted(c) => Obj::Dir { d: Dir::from(Channel::new(c)), path, cursor: 0, done: false, pending: VecDeque::new() },
            Base::Opened(h) => Obj::Dir { d: Dir::from(Channel::owned(h)), path, cursor: 0, done: false, pending: VecDeque::new() },
        }
    }
}

fn walk_from(root: Cap, parents: &[String]) -> Result<Base, i32> {
    let mut base = Base::Granted(root);
    for p in parents {
        let Some(mut d) = base.client() else { return Err(ENOENT) };
        let next = d.open_dir(p, ALL).map_err(dir_error)?.dir;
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

pub fn openat(dirfd: i32, path: &[u8], flags: i32) -> Result<i32, i32> {
    let cloexec = (flags & O_CLOEXEC) != 0;
    let acc = flags & O_ACCMODE;
    match resolve_at(dirfd, path)? {
        Resolved::RootList => {
            if acc != O_RDONLY {
                return Err(EISDIR);
            }
            Ok(add_with_flags(Base::Names.into_obj(String::from("/")), cloexec))
        }
        Resolved::Path { grant, root, mut parts } => {
            let full = format_path(&grant, &parts);
            let Some(last) = parts.pop() else {
                if acc != O_RDONLY {
                    return Err(EISDIR);
                }
                return Ok(add_with_flags(Base::Granted(root).into_obj(full), cloexec));
            };
            let base = walk_from(root, &parts)?;
            let Some(mut d) = base.client() else { return Err(ENOENT) };
            if flags & O_DIRECTORY != 0 {
                let h = d.open_dir(&last, ALL).map_err(dir_error)?.dir;
                return Ok(add_with_flags(Base::Opened(h).into_obj(full), cloexec));
            }
            let rights = if acc == O_RDONLY { READ } else { READ | WRITE };
            let opened = if flags & O_CREAT != 0 && flags & O_EXCL != 0 {
                d.create_file(&last).map(|r| r.file)
            } else {
                match d.open_file(&last, rights) {
                    Err(CallError::Error(DirError::NotFound)) if flags & O_CREAT != 0 => d.create_file(&last).map(|r| r.file),
                    Err(CallError::Error(DirError::NotAFile)) if acc == O_RDONLY => {
                        let h = d.open_dir(&last, ALL).map_err(dir_error)?.dir;
                        return Ok(add_with_flags(Base::Opened(h).into_obj(full), cloexec));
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
        *pos = stat_file(f)?.size;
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
        Obj::File { f, pos, bulk, .. } => read_file_at(f, pos, bulk, out),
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
    let Obj::File { f, pos, .. } = &mut *o else { return Err(ESPIPE) };
    let from = match whence {
        SEEK_SET => 0i64,
        SEEK_CUR => *pos as i64,
        SEEK_END => stat_file(f)?.size as i64,
        _ => return Err(EINVAL),
    };
    let at = from.checked_add(offset).filter(|a| *a >= 0).ok_or(EINVAL)?;
    *pos = at as u64;
    Ok(at)
}

pub fn fsync(fd: i32) -> Result<(), i32> {
    let f = get(fd)?;
    let mut o = f.lock();
    match &mut *o {
        Obj::File { f, .. } => f.sync().map(drop).map_err(file_error),
        _ => Ok(()),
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

fn stat_file(f: &mut File) -> Result<StatInfo, i32> {
    let s = f.stat().map_err(file_error)?.stat;
    Ok(StatInfo { id: s.id, size: s.size, modified_ns: s.modified_ns, is_dir: false, is_file: true })
}

fn stat_dir(d: &mut Dir) -> Result<StatInfo, i32> {
    let s = d.stat().map_err(dir_error)?.stat;
    Ok(StatInfo { id: s.id, size: s.size, modified_ns: s.modified_ns, is_dir: true, is_file: false })
}

pub fn stat_fd(fd: i32) -> Result<StatInfo, i32> {
    let f = get(fd)?;
    let mut o = f.lock();
    match &mut *o {
        Obj::File { f, .. } => stat_file(f),
        Obj::Dir { d, .. } => stat_dir(d),
        Obj::Names { .. } => Ok(StatInfo { id: 0, size: DIRS.lock().len() as u64, modified_ns: 0, is_dir: true, is_file: false }),
        _ => Ok(StatInfo { id: 0, size: 0, modified_ns: 0, is_dir: false, is_file: false }),
    }
}

pub fn stat_path(dirfd: i32, path: &[u8]) -> Result<StatInfo, i32> {
    match resolve_at(dirfd, path)? {
        Resolved::RootList => Ok(StatInfo { id: 0, size: DIRS.lock().len() as u64, modified_ns: 0, is_dir: true, is_file: false }),
        Resolved::Path { root, mut parts, .. } => {
            let Some(last) = parts.pop() else {
                let mut d = Dir::from(Channel::new(root));
                return stat_dir(&mut d);
            };
            let base = walk_from(root, &parts)?;
            let Some(mut d) = base.client() else { return Err(ENOENT) };
            match d.open_file(&last, READ) {
                Ok(r) => stat_file(&mut File::from(Channel::owned(r.file))),
                Err(CallError::Error(DirError::NotAFile)) => {
                    let h = d.open_dir(&last, READ).map_err(dir_error)?.dir;
                    stat_dir(&mut Dir::from(Channel::owned(h)))
                }
                Err(e) => Err(dir_error(e)),
            }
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
            Obj::Names { next, pending } => {
                let dirs = DIRS.lock();
                pending.extend(dirs.iter().skip(*next).map(|d| Entry { name: d.0.clone(), id: 0, dir: true }));
                *next = dirs.len();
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
        Resolved::RootList => Err(EEXIST),
        Resolved::Path { root, mut parts, .. } => {
            let Some(last) = parts.pop() else { return Err(EEXIST) };
            let base = walk_from(root, &parts)?;
            let Some(mut d) = base.client() else { return Err(EACCES) };
            d.create_dir(&last).map(drop).map_err(dir_error)
        }
    }
}

pub fn unlinkat(dirfd: i32, path: &[u8], _flags: i32) -> Result<(), i32> {
    match resolve_at(dirfd, path)? {
        Resolved::RootList => Err(EACCES),
        Resolved::Path { root, mut parts, .. } => {
            let Some(last) = parts.pop() else { return Err(EACCES) };
            let base = walk_from(root, &parts)?;
            let Some(mut d) = base.client() else { return Err(EACCES) };
            d.unlink(&last).map(drop).map_err(dir_error)
        }
    }
}

pub fn renameat(olddirfd: i32, old_path: &[u8], newdirfd: i32, new_path: &[u8]) -> Result<(), i32> {
    let Resolved::Path { root: old_root, parts: mut old_parts, .. } = resolve_at(olddirfd, old_path)? else {
        return Err(EACCES);
    };
    let Resolved::Path { root: new_root, parts: mut new_parts, .. } = resolve_at(newdirfd, new_path)? else {
        return Err(EACCES);
    };
    let Some(old_name) = old_parts.pop() else { return Err(EACCES) };
    let Some(new_name) = new_parts.pop() else { return Err(EACCES) };
    if old_root != new_root {
        return Err(EXDEV);
    }
    if old_parts == new_parts {
        let parent = walk_from(old_root, &old_parts)?;
        let Some(mut d) = parent.client() else { return Err(EACCES) };
        return d.rename(&old_name, &new_name).map(drop).map_err(dir_error);
    }
    let old_parent = walk_from(old_root, &old_parts)?;
    let new_parent = walk_from(new_root, &new_parts)?;
    let to_handle = match new_parent {
        Base::Opened(h) => h,
        Base::Granted(cap) => lend_cap(cap, Rights(Rights::WRITE.0 | Rights::GRANT.0)).ok_or(EMFILE)?,
        Base::Names => return Err(EACCES),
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
        Resolved::Path { grant, root, parts } => {
            // Verify directory exists and is accessible.
            let _ = walk_from(root, &parts)?;
            *CWD_PATH.lock() = format_path(&grant, &parts);
            Ok(())
        }
    }
}
