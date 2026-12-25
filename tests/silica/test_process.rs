//! Exercise std::process::Command against the live capability runtime.

use std::io::{self, ErrorKind, Read, Write};
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::silica::process::{ChildExt, CommandExt, DirAccess, Image};
use std::process::{Command, Stdio};

const PROGRAM: &str = "/work/probe";

#[repr(C)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

unsafe extern "C" {
    fn __silica_sys_copy(from: i32, to: i32, copied: *mut u64) -> i32;
    fn __silica_sys_poll(fds: *mut PollFd, count: usize, ns: i64, ready: *mut i32) -> i32;
    safe fn __silica_sys_native_first_grant() -> u64;
    safe fn __silica_sys_native_cap_free_slot() -> u64;
    safe fn __silica_sys_native_cap_derive(dst: u64, src: u64, rights: u32, badge: u64) -> i32;
    safe fn __silica_sys_native_cap_delete(slot: u64) -> i32;
    safe fn __silica_sys_native_cap_release_slot(slot: u64);
    fn __silica_sys_native_peer_map(
        frame: u64,
        bits: u8,
        writable: i32,
        address: *mut usize,
    ) -> u64;
    safe fn __silica_sys_native_peer_unmap(handle: u64) -> i32;
    safe fn __silica_sys_native_notify_signal(cap: u64) -> i32;
    fn __silica_sys_native_notify_wait(
        cap: u64,
        wait_mode: u32,
        wait_ns: u64,
        badge_out: *mut u64,
    ) -> i32;
}

// The parent can cancel using bit 0. The child gets only a fixed data
// badge with write-only authority and must never be able to create
// cancellation or read authority from it.
fn check_signal() {
    const EIO: i32 = 40;
    let first = __silica_sys_native_first_grant();
    let scratch = __silica_sys_native_cap_free_slot();
    assert_ne!(scratch, 0);
    // Re-badging an already-badged notification cap must fail.
    assert_ne!(__silica_sys_native_cap_derive(scratch, first, 2, 1), 0);
    // Grant 0 has no READ right, so polling/waiting on it must fail with EIO.
    let mut badge = 0u64;
    // SAFETY: `badge` is a valid aligned output slot for the poll syscall.
    assert_eq!(
        unsafe { __silica_sys_native_notify_wait(first, 0, 0, &mut badge) },
        EIO
    );
    // Narrowing a write-only cap to READ yields empty rights (neither wait nor signal).
    if __silica_sys_native_cap_derive(scratch, first, 1, 0) == 0 {
        // SAFETY: `badge` is a valid aligned output slot for the poll syscall.
        assert_eq!(
            unsafe { __silica_sys_native_notify_wait(scratch, 0, 0, &mut badge) },
            EIO
        );
        assert_ne!(__silica_sys_native_notify_signal(scratch), 0);
        assert_eq!(__silica_sys_native_cap_delete(scratch), 0);
    }
    __silica_sys_native_cap_release_slot(scratch);
}

fn corrupt_output() {
    use std::sync::atomic::{AtomicU32, Ordering};
    let first = __silica_sys_native_first_grant();
    let scratch = __silica_sys_native_cap_free_slot();
    assert_ne!(scratch, 0);
    // Grant 3 is already mapped by startup; derive a second cap to the same
    // stdout frame so we can map it and corrupt the shared producer position.
    assert_eq!(__silica_sys_native_cap_derive(scratch, first + 3, 3, 0), 0);
    let mut address = 0;
    // SAFETY: `scratch` is a fresh RW cap to our own stdout frame (grant 3).
    let handle = unsafe { __silica_sys_native_peer_map(scratch, 14, 1, &mut address) };
    assert_ne!(handle, 0);
    // SAFETY: the first word of the page-aligned header is the atomic
    // producer position. Store a value outside both laps of the ring.
    unsafe { &*(address as *const AtomicU32) }.store(u32::MAX, Ordering::Release);
    assert_eq!(__silica_sys_native_notify_signal(first), 0);
    assert_eq!(__silica_sys_native_peer_unmap(handle), 0);
    assert_eq!(__silica_sys_native_cap_delete(scratch), 0);
    __silica_sys_native_cap_release_slot(scratch);
}

fn kind<T>(result: io::Result<T>) -> Option<ErrorKind> {
    result.err().map(|e| e.kind())
}

fn names(path: &str) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(path)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

/// A child with /src to read, /out to change, and its place in /src/deep. It
/// tries what a hostile one would.
fn in_directories() {
    use std::fs;
    assert_eq!(std::env::current_dir().unwrap().to_str(), Some("/src/deep"));
    assert_eq!(fs::read("here").unwrap(), b"here");
    assert_eq!(fs::read("../top").unwrap(), b"top");
    assert_eq!(names("/"), ["out", "src"]);

    assert_eq!(kind(fs::write("/src/top", b"changed")), Some(ErrorKind::PermissionDenied));
    assert_eq!(kind(fs::write("/src/new", b"")), Some(ErrorKind::PermissionDenied));
    // Refused when it is opened, not at the first write.
    for path in ["/src/top", "/src/deep/here"] {
        for append in [false, true] {
            let mut how = fs::File::options();
            how.write(true).append(append);
            assert_eq!(kind(how.open(path)), Some(ErrorKind::PermissionDenied), "{path}");
            assert_eq!(kind(how.create_new(true).open(path)), Some(ErrorKind::AlreadyExists));
        }
    }
    assert_eq!(kind(fs::File::options().write(true).open("/src/none")), Some(ErrorKind::NotFound));
    assert!(fs::create_dir("/src/new").is_err());
    assert!(fs::remove_file("/src/top").is_err());
    assert!(fs::remove_dir_all("/src/deep").is_err());
    assert!(fs::rename("/src/top", "/src/new").is_err());
    assert!(fs::rename("/src/top", "/out/top").is_err());
    fs::write("/out/made", b"made").unwrap();
    assert!(fs::rename("/out/made", "/src/made").is_err());
    fs::create_dir("/out/dir").unwrap();
    fs::rename("/out/made", "/out/dir/made").unwrap();

    // Beside and above what it was given, by the parent's names and its own.
    for path in [
        "/work", "/work/secret", "/secret", "/src/../secret", "/src/../../work/secret",
        "../../secret", "../../../work/secret", "/out/../secret", "/..", "..//../out/dir",
    ] {
        assert!(fs::metadata(path).is_err(), "{path}");
        assert!(fs::read(path).is_err(), "{path}");
    }

    // A program of its own gets no more than it has.
    let image = Image::new(&fs::read("/src/probe").unwrap()).unwrap();
    let own = || {
        let mut cmd = Command::new("own");
        cmd.image(&image, 22);
        cmd
    };
    let more = own().arg("ok").grant_dir("a", "/src", DirAccess::ReadWrite).spawn();
    assert_eq!(kind(more), Some(ErrorKind::PermissionDenied));
    let same = own().args(["reads", "/a/here"]).grant_dir("a", "/src/deep", DirAccess::Read).status();
    assert!(same.unwrap().success());
}

/// A child with /work to read and, inside it, /work/deep to change.
fn in_nested_directories() {
    use std::fs;
    assert_eq!(names("/"), ["work"]);
    assert_eq!(names("/work"), ["deep", "probe", "top"]);
    assert_eq!(names("/work/deep"), ["here"]);
    assert_eq!(std::env::current_dir().unwrap().to_str(), Some("/work/deep"));
    fs::write("made", b"made").unwrap();
    fs::create_dir("/work/deep/dir").unwrap();
    fs::rename("/work/deep/made", "/work/deep/dir/made").unwrap();
    fs::rename("dir/made", "../deep/made").unwrap();
    for path in ["/work/new", "../new", "/work/deep/../new", "/work/top", "../top"] {
        assert_eq!(kind(fs::write(path, b"x")), Some(ErrorKind::PermissionDenied), "{path}");
    }
    assert!(fs::rename("/work/deep/made", "/work/made").is_err());
    assert!(fs::rename("/work/top", "/work/deep/top").is_err());
    assert!(fs::remove_dir("/work/deep").is_err());
    assert!(fs::rename("/work/deep", "/work/other").is_err());
}

/// A child with /work/tree/deep to read and /work/out to change, and nothing
/// of /work or /work/tree but the way there.
fn at_their_paths() {
    use std::fs;
    assert_eq!(std::env::current_dir().unwrap().to_str(), Some("/work/tree/deep"));
    assert_eq!(names("/"), ["work"]);
    assert_eq!(names("/work"), ["out", "tree"]);
    assert_eq!(names("/work/tree"), ["deep"]);
    assert_eq!(names("../.."), ["out", "tree"]);
    assert_eq!(fs::read("here").unwrap(), b"here");
    assert_eq!(kind(fs::read("../top")), Some(ErrorKind::NotFound));
    assert_eq!(kind(fs::read("/work/secret")), Some(ErrorKind::NotFound));
    let way = fs::metadata("/work/tree").unwrap();
    assert!(way.is_dir() && way.permissions().readonly());
    assert!(fs::write("/work/made", b"made").is_err());
    assert!(fs::create_dir("/work/tree/made").is_err());
    assert!(fs::rename("/work/out", "/work/in").is_err());
    assert!(fs::remove_dir_all("/work/tree").is_err());
    assert_eq!(fs::read("here").unwrap(), b"here");
    assert_eq!(kind(fs::write("made", b"made")), Some(ErrorKind::PermissionDenied));
    fs::create_dir_all("/work/out/dir").unwrap();
    std::env::set_current_dir("/work").unwrap();
    fs::write("out/dir/deeper", b"deeper").unwrap();
    assert_eq!(fs::canonicalize("tree/deep/here").unwrap().to_str(), Some("/work/tree/deep/here"));
}

/// A child with /tree to run, /tree/deep and /out to change, and both /tree
/// and /out in its PATH.
fn runs_by_name() {
    use std::fs;
    let same = Command::new("probe").arg("started").status().unwrap();
    assert!(same.success(), "{same}");
    assert_eq!(fs::read("/out/started").unwrap(), b"yes");
    for name in ["/tree/probe", "tree/probe", "/tree/deep/../probe"] {
        let output = Command::new(name).arg("where").current_dir("/out").output();
        assert_eq!(output.map(|o| o.stdout).ok().as_deref(), Some(&b"/out"[..]), "{name}");
    }
    let fewer = Command::new("probe")
        .args(["count", "1"])
        .grant_dir("only", "/out", DirAccess::Read)
        .status();
    assert!(fewer.unwrap().success());

    // Not from where a program could have been put, whatever PATH says.
    for path in ["/out/own", "/tree/deep/own"] {
        fs::copy("/tree/probe", path).unwrap();
        assert_eq!(kind(Command::new(path).spawn()), Some(ErrorKind::PermissionDenied));
    }
    assert_eq!(kind(Command::new("own").spawn()), Some(ErrorKind::NotFound));
    assert_eq!(kind(Command::new("own").env("PATH", "/tree/deep:/").spawn()), Some(ErrorKind::NotFound));
    assert_eq!(kind(Command::new("probe").env_clear().spawn()), Some(ErrorKind::NotFound));
    assert_eq!(kind(Command::new("probe").env("PATH", "/out").spawn()), Some(ErrorKind::NotFound));
    assert_eq!(kind(Command::new("/none/probe").spawn()), Some(ErrorKind::NotFound));
    let text = Command::new("/tree/top").spawn().unwrap_err();
    assert_eq!(text.raw_os_error(), Some(110)); // Silica ENOEXEC
    for path in ["/tree/new", "/tree/probe"] {
        assert_eq!(kind(fs::write(path, b"changed")), Some(ErrorKind::PermissionDenied));
    }
    // But by its file it can start what it likes, with what it has.
    let own = Image::open("/out/own").unwrap();
    let mut cmd = Command::new("own");
    cmd.image(&own, 23).arg("started").grant_dir("x", "/out", DirAccess::Read).grant_all_dirs();
    assert!(cmd.status().unwrap().success());
    // And lend all it has to a program that is to change none of it.
    let mut cmd = Command::new("own");
    let reads = cmd.image(&own, 23).arg("only reads").grant_all_dirs_to_read().status().unwrap();
    assert!(reads.success(), "{reads}");
    fs::write("/out/own", b"text").unwrap();
    assert_eq!(Image::open("/out/own").unwrap_err().raw_os_error(), Some(110));
    assert_eq!(kind(Image::open("/out/none")), Some(ErrorKind::NotFound));

    // A child it only lets read has the program and starts nothing by name.
    let reader = Command::new("probe")
        .arg("runs nothing")
        .grant_dir("tree", "/tree", DirAccess::Read)
        .status();
    assert!(reader.unwrap().success());
}

/// A child with the directories of [`runs_by_name`], all of them to read.
fn only_reads() {
    use std::fs;
    assert_eq!(fs::read("/tree/top").unwrap(), b"top");
    assert!(fs::exists("/tree/deep/own").unwrap() && fs::exists("/out/own").unwrap());
    for path in ["/tree/new", "/tree/deep/new", "/tree/deep/own", "/out/new", "/out/own"] {
        assert_eq!(kind(fs::write(path, b"changed")), Some(ErrorKind::PermissionDenied), "{path}");
    }
    assert!(fs::remove_file("/out/own").is_err());
    assert!(Command::new("/tree/probe").arg("ok").spawn().is_err());
}

/// Its input, output and errors are pipes of its parent's, and those of the
/// programs it starts are its own.
fn passes_on() {
    use std::fs::{self, File};
    let probe = |mode: &str| {
        let mut cmd = Command::new("probe");
        cmd.arg(mode);
        cmd
    };
    // One that takes no input leaves it all, however long it runs.
    assert!(probe("ok").status().unwrap().success());
    assert!(probe("says").status().unwrap().success());
    // Unbuffered: what this takes is all it takes.
    let mut input = File::from(io::stdin().as_fd().try_clone_to_owned().unwrap());
    let mut first = [0; 6];
    input.read_exact(&mut first).unwrap();
    assert_eq!(&first, b"first\n");
    // The rest goes through it and comes out before it is said to have ended.
    let mut left = vec![0; BYTES / 2];
    input.read_exact(&mut left).unwrap();
    io::stdout().write_all(&left).unwrap();
    io::stdout().flush().unwrap();
    assert!(probe("echo").status().unwrap().success());
    println!("end");

    // Files, and one command's output as the input of another.
    let data = pattern();
    fs::write("/out/data", &data).unwrap();
    let mut from = probe("echo");
    from.stdin(File::open("/out/data").unwrap()).stdout(Stdio::piped());
    let mut from = from.spawn().unwrap();
    let mut to = probe("echo");
    to.stdin(from.stdout.take().unwrap()).stdout(File::create("/out/copy").unwrap());
    assert!(to.status().unwrap().success());
    assert!(from.wait().unwrap().success());
    assert!(fs::read("/out/copy").unwrap() == data);
    // Errors where the output goes.
    let mut says = probe("says");
    says.stdout(Stdio::null()).stderr(io::stdout());
    assert!(says.status().unwrap().success());
    // It gets no end of the parent's: this one is closed to it.
    let closed = File::open("/out/data").unwrap();
    let broken = probe("broken").stdout(closed).status().unwrap();
    assert!(broken.success(), "{broken}");
    for file in ["/out/data", "/out/copy"] {
        fs::remove_file(file).unwrap();
    }
}

const BYTES: usize = 100_000;

/// What C has to start programs with, and to wait for them.
mod c {
    use std::ffi::{CStr, CString, c_char, c_int, c_void};
    use std::io;

    /// `posix_spawn_file_actions_t` and `posix_spawnattr_t`.
    #[repr(C)]
    pub struct Opaque(*mut c_void);

    unsafe extern "C" {
        static environ: *const *const c_char;
        fn posix_spawn(
            pid: *mut c_int,
            path: *const c_char,
            actions: *const Opaque,
            attributes: *const Opaque,
            args: *const *const c_char,
            env: *const *const c_char,
        ) -> c_int;
        fn posix_spawnp(
            pid: *mut c_int,
            path: *const c_char,
            actions: *const Opaque,
            attributes: *const Opaque,
            args: *const *const c_char,
            env: *const *const c_char,
        ) -> c_int;
        fn posix_spawn_file_actions_init(actions: *mut Opaque) -> c_int;
        fn posix_spawn_file_actions_destroy(actions: *mut Opaque) -> c_int;
        fn posix_spawn_file_actions_addclose(actions: *mut Opaque, fd: c_int) -> c_int;
        fn posix_spawn_file_actions_adddup2(actions: *mut Opaque, from: c_int, fd: c_int) -> c_int;
        fn posix_spawn_file_actions_addchdir(actions: *mut Opaque, path: *const c_char) -> c_int;
        fn posix_spawn_file_actions_addopen(
            actions: *mut Opaque,
            fd: c_int,
            path: *const c_char,
            flags: c_int,
            mode: u32,
        ) -> c_int;
        fn posix_spawnattr_init(attributes: *mut Opaque) -> c_int;
        fn posix_spawnattr_setflags(attributes: *mut Opaque, flags: i16) -> c_int;
        fn posix_spawnattr_destroy(attributes: *mut Opaque) -> c_int;
        fn waitpid(pid: c_int, status: *mut c_int, flags: c_int) -> c_int;
        fn access(path: *const c_char, mode: c_int) -> c_int;
    }

    pub const READ: c_int = 1;
    pub const SEGV: c_int = 5;
    pub const NOHANG: c_int = 1;
    const RUN: c_int = 4;

    pub enum Action {
        Close(c_int),
        Dup(c_int, c_int),
        Open(c_int, &'static CStr, c_int),
        Go(&'static CStr),
    }

    fn result(error: c_int) -> io::Result<()> {
        if error == 0 { Ok(()) } else { Err(io::Error::from_raw_os_error(error)) }
    }

    /// Start `args[0]`, through `PATH` if it is a name alone.
    pub fn start(args: &[&str], actions: &[Action], flags: i16) -> io::Result<c_int> {
        let strings: Vec<CString> = args.iter().map(|a| CString::new(*a).unwrap()).collect();
        let mut list: Vec<_> = strings.iter().map(|a| a.as_ptr()).collect();
        list.push(std::ptr::null());
        let (mut made, mut attributes) = (Opaque(std::ptr::null_mut()), Opaque(std::ptr::null_mut()));
        let mut pid = -1;
        let run = if args[0].contains('/') { posix_spawn } else { posix_spawnp };
        // SAFETY: every string and record is there until the program runs.
        unsafe {
            result(posix_spawn_file_actions_init(&mut made))?;
            result(posix_spawnattr_init(&mut attributes))?;
            result(posix_spawnattr_setflags(&mut attributes, flags))?;
            for action in actions {
                result(match action {
                    Action::Close(fd) => posix_spawn_file_actions_addclose(&mut made, *fd),
                    Action::Dup(from, fd) => posix_spawn_file_actions_adddup2(&mut made, *from, *fd),
                    Action::Go(path) => posix_spawn_file_actions_addchdir(&mut made, path.as_ptr()),
                    Action::Open(fd, path, flags) => {
                        posix_spawn_file_actions_addopen(&mut made, *fd, path.as_ptr(), *flags, 0o666)
                    }
                })?;
            }
            let started = result(run(&mut pid, list[0], &made, &attributes, list.as_ptr(), environ));
            result(posix_spawn_file_actions_destroy(&mut made))?;
            result(posix_spawnattr_destroy(&mut attributes))?;
            started.map(|()| pid)
        }
    }

    /// Whose end this is, what it left with and the signal it ended by.
    pub fn wait(pid: c_int, flags: c_int) -> io::Result<(c_int, c_int, c_int)> {
        let mut status = -1;
        // SAFETY: a place for the status.
        match unsafe { waitpid(pid, &mut status, flags) } {
            -1 => Err(io::Error::last_os_error()),
            pid => Ok((pid, status & 0xff, status >> 8)),
        }
    }

    pub fn can_run(path: &CStr) -> bool {
        // SAFETY: a string.
        unsafe { access(path.as_ptr(), RUN) == 0 }
    }
}

/// As a program in C does it, with the grants of `runs_by_name`.
fn starts_as_c() {
    use c::Action::{Close, Dup, Go, Open};
    use std::fs::{self, File};
    use std::os::fd::IntoRawFd;
    let ran = |args: &[&str], actions: &[c::Action]| {
        let pid = c::start(args, actions, 0).unwrap();
        let (ended, code, signal) = c::wait(pid, 0).unwrap();
        assert_eq!(ended, pid);
        (code, signal)
    };
    assert_eq!(ran(&["probe", "ok"], &[]), (0, 0));
    assert_eq!(ran(&["/tree/probe", "leave", "7"], &[]), (7, 0));
    assert_eq!(ran(&["probe", "reads nothing"], &[]), (0, c::SEGV));

    // Its output and its errors to one pipe, from where it is told to be.
    let said = |args: &[&str], more: &[c::Action]| {
        let (mut from, to) = io::pipe().unwrap();
        let (own, to) = (from.as_raw_fd(), to.into_raw_fd());
        let mut actions = vec![Dup(to, 1), Dup(1, 2), Close(own), Close(to)];
        actions.extend(more.iter().map(|a| if let Go(path) = a { Go(path) } else { unreachable!() }));
        let pid = c::start(args, &actions, 0).unwrap();
        // SAFETY: the end this program keeps no longer.
        drop(unsafe { <OwnedFd as std::os::fd::FromRawFd>::from_raw_fd(to) });
        let mut text = String::new();
        from.read_to_string(&mut text).unwrap();
        assert_eq!(c::wait(pid, 0).unwrap(), (pid, 0, 0));
        text
    };
    assert_eq!(said(&["probe", "says"], &[]), "said\nsaid too\n");
    // In the order they were written, from a child of its child's as well.
    assert_eq!(said(&["probe", "has said"], &[]), "said\nsaid too\n");
    assert_eq!(said(&["probe", "where"], &[Go(c"/tree"), Go(c"deep")]), "/tree/deep");
    assert_eq!(said(&["deep/../probe", "where"], &[Go(c"/tree")]), "/tree");

    // From a file through two of them into another, more than all the pipes
    // hold, and neither waited for until both have run.
    let data = pattern();
    fs::write("/out/data", &data).unwrap();
    let (from, to) = io::pipe().unwrap();
    let create = File::options().write(true).create(true).open("/out/copy").unwrap();
    let echo = &["probe", "echo"];
    let first = c::start(echo, &[Open(0, c"/out/data", c::READ), Dup(to.as_raw_fd(), 1)], 0).unwrap();
    drop(to);
    let second = c::start(echo, &[Dup(from.as_raw_fd(), 0), Dup(create.as_raw_fd(), 1)], 0).unwrap();
    drop(from);
    let mut ended = [c::wait(-1, 0).unwrap(), c::wait(-1, 0).unwrap()];
    ended.sort();
    assert_eq!(ended, [(first, 0, 0), (second, 0, 0)]);
    assert!(fs::read("/out/copy").unwrap() == data);

    assert!(c::wait(-1, c::NOHANG).is_err() && c::wait(first, 0).is_err());

    // What it may not run, and what no child can be given.
    let refused = |args: &[&str], actions: &[c::Action]| kind(c::start(args, actions, 0));
    assert_eq!(refused(&["none"], &[]), Some(ErrorKind::NotFound));
    assert_eq!(refused(&["/tree/none"], &[]), Some(ErrorKind::NotFound));
    assert_eq!(refused(&["/tree/deep"], &[]), Some(ErrorKind::PermissionDenied));
    fs::copy("/tree/probe", "/out/own").unwrap();
    assert_eq!(refused(&["/out/own"], &[]), Some(ErrorKind::PermissionDenied));
    assert!(c::can_run(c"/tree/probe") && c::can_run(c"/out") && !c::can_run(c"/out/own"));
    let at = create.as_raw_fd();
    for actions in [vec![Close(0)], vec![Dup(at, 7)], vec![Open(9, c"/out/data", c::READ)]] {
        assert_eq!(refused(&["probe", "ok"], &actions), Some(ErrorKind::Unsupported));
    }
    assert_eq!(ran(&["probe", "ok"], &[Dup(at, 7), Close(7)]), (0, 0));
    assert!(refused(&["probe", "ok"], &[Dup(99, 1)]).is_some());
    let created = refused(&["probe", "ok"], &[Open(0, c"/out/none", c::READ)]);
    assert_eq!(created, Some(ErrorKind::NotFound));
    const NEW_GROUP: i16 = 2;
    assert_eq!(kind(c::start(&["probe", "ok"], &[], NEW_GROUP)), Some(ErrorKind::Unsupported));
    for file in ["/out/data", "/out/copy", "/out/own"] {
        fs::remove_file(file).unwrap();
    }

    // One that goes on until this program ends, and others beside it.
    c::start(&["probe", "park"], &[], 0).unwrap();
    assert_eq!(c::wait(-1, c::NOHANG).unwrap().0, 0);
    assert_eq!(ran(&["probe", "leave", "7"], &[]), (7, 0));
    assert_eq!(c::wait(-1, c::NOHANG).unwrap().0, 0);
}

fn pattern() -> Vec<u8> {
    (0..BYTES as u32).map(|i| (i.wrapping_mul(0x9e37_79b9) >> 24) as u8).collect()
}

/// Started by name by [`runs_by_name`], with all it has.
fn started() {
    use std::fs;
    assert_eq!(names("/"), ["out", "tree"]);
    assert_eq!(kind(fs::write("/tree/probe", b"changed")), Some(ErrorKind::PermissionDenied));
    fs::write("/tree/deep/started", b"yes").unwrap();
    assert!(Command::new("probe").arg("ok").status().unwrap().success());
    fs::write("/out/started", b"yes").unwrap();
}

fn directories(image: &Image, program: &[u8]) {
    use std::fs;
    let command = |mode: &str| {
        let mut cmd = Command::new(PROGRAM);
        cmd.image(image, 23).arg(mode);
        cmd
    };
    fs::create_dir_all("/work/tree/deep").unwrap();
    fs::create_dir("/work/out").unwrap();
    fs::write("/work/tree/top", b"top").unwrap();
    fs::write("/work/tree/deep/here", b"here").unwrap();
    fs::write("/work/tree/probe", program).unwrap();
    fs::write("/work/secret", b"secret").unwrap();
    let status = command("directories")
        .image(image, 24)
        .grant_dir("src", "/work/tree", DirAccess::Read)
        .grant_dir("out", "/work/out", DirAccess::ReadWrite)
        .current_dir("/work/tree/deep")
        .status()
        .unwrap();
    assert!(status.success(), "{status}");
    assert_eq!(names("/work/tree"), ["deep", "probe", "top"]);
    assert_eq!(fs::read("/work/tree/top").unwrap(), b"top");
    assert_eq!(fs::read("/work/out/dir/made").unwrap(), b"made");

    // Without a directory of its own a child is where its parent is, if it
    // was given that, and among the names of its directories if not.
    assert_eq!(std::env::current_dir().unwrap().to_str(), Some("/work"));
    let place = |cmd: &mut Command| {
        let output = cmd.output().unwrap();
        assert!(output.status.success());
        String::from_utf8(output.stdout).unwrap()
    };
    assert_eq!(place(&mut command("where")), "/");
    assert_eq!(place(command("where").grant_dir("t", "tree", DirAccess::Read)), "/");
    assert_eq!(place(command("where").grant_dir("w", ".", DirAccess::Read)), "/w");
    let nested = |cmd: &mut Command| {
        let cmd = cmd.grant_dir("w", "/work", DirAccess::Read);
        place(cmd.grant_dir("d", "/work/tree/deep", DirAccess::Read))
    };
    assert_eq!(nested(command("where").current_dir("tree")), "/w/tree");
    assert_eq!(nested(command("where").current_dir("tree/deep")), "/d");

    // A directory inside another: the same one, and it alone can be changed.
    let status = command("nested")
        .grant_dir("work", "/work/tree", DirAccess::Read)
        .grant_dir("work/deep", "/work/tree/deep", DirAccess::ReadWrite)
        .current_dir("/work/tree/deep")
        .status()
        .unwrap();
    assert!(status.success(), "{status}");
    assert_eq!(fs::read("/work/tree/deep/made").unwrap(), b"made");
    fs::remove_dir_all("/work/tree/deep/dir").unwrap();
    fs::remove_file("/work/tree/deep/made").unwrap();
    for (path, outer, inner) in [
        ("/work/out", DirAccess::Read, DirAccess::ReadWrite),
        ("/work/tree/deep", DirAccess::ReadWrite, DirAccess::Read),
        ("/work/tree/deep", DirAccess::Read, DirAccess::Read),
    ] {
        let mut cmd = command("ok");
        cmd.grant_dir("work", "/work/tree", outer).grant_dir("work/deep", path, inner);
        assert_eq!(kind(cmd.spawn()), Some(ErrorKind::InvalidInput));
    }

    let from = |dir: &str| {
        let mut cmd = command("ok");
        kind(cmd.grant_dir("t", "/work/tree", DirAccess::Read).current_dir(dir).spawn())
    };
    assert_eq!(from("/work"), Some(ErrorKind::PermissionDenied));
    assert_eq!(from("/work/out"), Some(ErrorKind::PermissionDenied));
    assert_eq!(from("/"), Some(ErrorKind::PermissionDenied));
    assert_eq!(from(""), Some(ErrorKind::NotFound));
    assert_eq!(from("/work/tree/none"), Some(ErrorKind::NotFound));
    assert_eq!(from("/work/tree/top"), Some(ErrorKind::NotADirectory));
    let give = |name: &str, path: &str| {
        kind(command("ok").grant_dir(name, path, DirAccess::ReadWrite).spawn())
    };
    assert_eq!(give("a", "/work/none"), Some(ErrorKind::NotFound));
    assert_eq!(give("a", "/work/secret"), Some(ErrorKind::NotADirectory));
    assert_eq!(give("a", "/"), Some(ErrorKind::PermissionDenied));
    assert_eq!(give("a/../b", "/work"), Some(ErrorKind::InvalidInput));

    // At the paths they have here, and nothing of what is around them.
    let status = command("paths")
        .grant_dir("work/tree/deep", "/work/tree/deep", DirAccess::Read)
        .grant_dir("work/out", "/work/out", DirAccess::ReadWrite)
        .current_dir("/work/tree/deep")
        .status()
        .unwrap();
    assert!(status.success(), "{status}");
    assert_eq!(fs::read("/work/out/dir/deeper").unwrap(), b"deeper");
    fs::remove_file("/work/out/dir/deeper").unwrap();

    let status = command("runs")
        .image(image, 25)
        .env("PATH", "/tree:/out")
        .grant_dir("tree", "/work/tree", DirAccess::Run)
        .grant_dir("tree/deep", "/work/tree/deep", DirAccess::ReadWrite)
        .grant_dir("out", "/work/out", DirAccess::ReadWrite)
        .status()
        .unwrap();
    assert!(status.success(), "{status}");
    assert_eq!(fs::read("/work/tree/probe").unwrap(), program);

    let status = command("starts as C")
        .image(image, 25)
        .env("PATH", "/out:/tree")
        .grant_dir("tree", "/work/tree", DirAccess::Run)
        .grant_dir("tree/deep", "/work/tree/deep", DirAccess::ReadWrite)
        .grant_dir("out", "/work/out", DirAccess::ReadWrite)
        .status()
        .unwrap();
    assert!(status.success(), "{status}");

    let mut child = command("passes on")
        .image(image, 25)
        .env("PATH", "/tree")
        .grant_dir("tree", "/work/tree", DirAccess::Run)
        .grant_dir("out", "/work/out", DirAccess::ReadWrite)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let writer = std::thread::spawn(move || {
        stdin.write_all(b"first\n").unwrap();
        stdin.write_all(&pattern()).unwrap();
    });
    let output = child.wait_with_output().unwrap();
    writer.join().unwrap();
    let errors = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{}: {errors}", output.status);
    let expected = [b"said\n", &pattern()[..], b"end\nsaid too\n"].concat();
    assert!(output.stdout == expected, "{} bytes, not {}", output.stdout.len(), expected.len());
    assert_eq!(errors, "said too\n");

    let many = |n: usize| {
        let mut cmd = command("count");
        for i in 0..n {
            cmd.grant_dir(&format!("d{i}"), "/work/out", DirAccess::Read);
        }
        cmd.arg(n.to_string()).status()
    };
    assert!(many(32).unwrap().success());
    assert_eq!(kind(many(33)), Some(ErrorKind::ArgumentListTooLong));
}

/// A file copied by the service that has it, in pieces and from its middle.
fn copies() {
    use std::fs::{self, File, OpenOptions};
    use std::io::{Seek, SeekFrom};
    let data: Vec<u8> = (0..2_500_123u32).map(|i| (i.wrapping_mul(0x9e37_79b9) >> 24) as u8).collect();
    for len in [0, 1, 4096, 1 << 20, (1 << 20) + 1, data.len()] {
        fs::write("/work/from", &data[..len]).unwrap();
        assert_eq!(fs::copy("/work/from", "/work/to").unwrap(), len as u64);
        assert!(fs::read("/work/to").unwrap() == data[..len], "{len}");
    }
    assert_eq!(kind(fs::copy("/work/none", "/work/to")), Some(ErrorKind::NotFound));
    assert_eq!(fs::read("/work/to").unwrap().len(), data.len());

    let copy = |from: &File, to: &File| {
        let mut copied = 0;
        let error = unsafe { __silica_sys_copy(from.as_raw_fd(), to.as_raw_fd(), &mut copied) };
        (error == 0).then_some(copied)
    };
    fs::write("/work/from", b"0123456789").unwrap();
    let mut from = File::open("/work/from").unwrap();
    let mut to = File::create("/work/to").unwrap();
    from.seek(SeekFrom::Start(6)).unwrap();
    to.write_all(b"ab").unwrap();
    assert_eq!(copy(&from, &to), Some(4));
    assert_eq!(copy(&from, &to), Some(0));
    to.write_all(b"c").unwrap();
    assert_eq!(fs::read("/work/to").unwrap(), b"ab6789c");
    assert_eq!(copy(&to, &to), None);
    assert_eq!(copy(&File::open("/work/to").unwrap(), &from), None);
    // To its own end: what it had when that began.
    let end = OpenOptions::new().append(true).open("/work/from").unwrap();
    assert_eq!(copy(&File::open("/work/from").unwrap(), &end), Some(10));
    assert_eq!(fs::read("/work/from").unwrap(), b"01234567890123456789");
    for name in ["from", "to"] {
        fs::remove_file(format!("/work/{name}")).unwrap();
    }
}

/// Files are mapped from the file service's own memory, which it takes back
/// when they change. The library brings it in again whichever thread uses it,
/// and nobody ever sees anything but what is in the file.
mod mapped {
    use std::ffi::{c_int, c_void};
    use std::fs::{self, File};
    use std::io::{Seek, SeekFrom, Write};
    use std::ops::Range;
    use std::os::fd::AsRawFd;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    const NONE: c_int = 0;
    const READ: c_int = 1;
    const WRITE: c_int = 2;
    const SHARED: c_int = 2;
    const PRIVATE: c_int = 1;
    const PATH: &str = "/work/mapped";
    const PAGE: usize = 4096;
    /// Two pieces of 2 MiB and some smaller ones, the last ending in a page.
    const SIZE: usize = (5 << 20) + 300_001;

    #[repr(C)]
    struct Fault {
        ip: usize,
        sp: usize,
        fp: usize,
        address: usize,
        kind: c_int,
    }

    #[repr(C)]
    struct Action {
        ip: usize,
        sp: usize,
        arg0: usize,
        set_arg0: c_int,
    }

    unsafe extern "C" {
        fn mmap(at: *mut c_void, len: usize, prot: c_int, flags: c_int, fd: c_int, from: i64) -> *mut c_void;
        fn munmap(at: *mut c_void, len: usize) -> c_int;
        fn mprotect(at: *mut c_void, len: usize, prot: c_int) -> c_int;
        fn silica_fault_handle_ex(handler: Option<extern "C" fn(*const Fault, *mut Action) -> c_int>) -> c_int;
    }

    fn byte(seed: usize, at: usize) -> u8 {
        (seed + at / PAGE * 7 + at % 253) as u8
    }

    fn bytes(seed: usize, range: Range<usize>) -> Vec<u8> {
        range.map(|at| byte(seed, at)).collect()
    }

    struct Map(*mut u8, usize);
    // SAFETY: memory anybody may read.
    unsafe impl Sync for Map {}

    impl Map {
        fn new(file: &File, len: usize, how: c_int) -> Map {
            // SAFETY: new memory, where the library finds room.
            let at = unsafe { mmap(std::ptr::null_mut(), len, READ, how, file.as_raw_fd(), 0) };
            assert_ne!(at as isize, -1);
            Map(at.cast(), len)
        }

        /// Read a byte at a time: as another program's writes let it be read.
        fn at(&self, at: usize) -> u8 {
            assert!(at < self.1.next_multiple_of(PAGE));
            // SAFETY: mapped, and readable where the test asks.
            unsafe { self.0.add(at).read_volatile() }
        }

        fn is(&self, seed: usize, mut range: Range<usize>) -> bool {
            let wrong = range.find(|&at| self.at(at) != byte(seed, at));
            if let Some(at) = wrong {
                let is = self.at(at);
                let seeds: Vec<usize> = (0..9).filter(|&seed| byte(seed, at) == is).collect();
                println!("{is} at {at:#x}, as with {seeds:?} and not {seed}");
            }
            wrong.is_none()
        }

        fn protect(&self, range: Range<usize>, prot: c_int) {
            // SAFETY: a part of the mapping, whose use the test says.
            assert_eq!(unsafe { mprotect(self.0.add(range.start).cast(), range.len(), prot) }, 0);
        }

        fn unmap(&self, range: Range<usize>) {
            // SAFETY: a part of the mapping nobody uses any more.
            assert_eq!(unsafe { munmap(self.0.add(range.start).cast(), range.len()) }, 0);
        }
    }

    fn write(mut file: &File, seed: usize, range: Range<usize>) {
        file.seek(SeekFrom::Start(range.start as u64)).unwrap();
        file.write_all(&bytes(seed, range)).unwrap();
    }

    static ASKED: AtomicUsize = AtomicUsize::new(0);
    static LANDED: AtomicBool = AtomicBool::new(false);

    /// Where a thread goes on whose fault its handler expects.
    extern "C" fn land() -> ! {
        LANDED.store(true, Ordering::Release);
        loop {
            std::thread::park();
        }
    }

    extern "C" fn expected(fault: *const Fault, action: *mut Action) -> c_int {
        ASKED.fetch_add(1, Ordering::Relaxed);
        // SAFETY: the library's, for this call.
        let (fault, action) = unsafe { (&*fault, &mut *action) };
        action.ip = land as *const () as usize;
        // As if it had been called: where a call pushes its return address,
        // that is what the stack is off by.
        action.sp = (fault.sp - 1024 & !15) - if cfg!(target_arch = "x86_64") { 8 } else { 0 };
        1
    }

    pub fn all() {
        fs::write(PATH, bytes(1, 0..SIZE)).unwrap();
        let file = File::options().read(true).write(true).open(PATH).unwrap();
        let map = Map::new(&file, SIZE, SHARED);
        assert!(map.is(1, 0..SIZE));
        assert!((SIZE..SIZE.next_multiple_of(PAGE)).all(|at| map.at(at) == 0));

        // What others write is there to be read, and what is around it.
        write(&file, 2, 3 << 20..(3 << 20) + 100);
        assert!(map.is(2, 3 << 20..(3 << 20) + 100));
        assert!(map.is(1, (3 << 20) + 100..SIZE) && map.is(1, 0..3 << 20));

        // The same while it is written, from several threads at once.
        let done = AtomicBool::new(false);
        std::thread::scope(|s| {
            for n in 0..3 {
                let (map, done) = (&map, &done);
                s.spawn(move || {
                    let mut at = n * 777;
                    while !done.load(Ordering::Acquire) {
                        let is = map.at(at);
                        let could = [1, 2, 3, 4].map(|seed| byte(seed, at));
                        assert!(could.contains(&is), "{is} at {at}");
                        at = (at + 40_961) % SIZE;
                    }
                });
            }
            for round in 0..40 {
                let at = round * 131_072 % (SIZE - 200_000);
                write(&file, 1 + round % 4, at..at + 200_000);
            }
            done.store(true, Ordering::Release);
        });
        write(&file, 1, 0..SIZE);
        assert!(map.is(1, 0..SIZE));

        // A part of it closed, and opened; one written, which is this
        // program's own; one gone. The file and the rest stay as they are.
        let private = Map::new(&file, SIZE, PRIVATE);
        private.protect(PAGE..3 * PAGE, NONE);
        write(&file, 5, 0..4 * PAGE);
        assert!(private.is(5, 0..PAGE) && private.is(5, 3 * PAGE..4 * PAGE));
        private.protect(PAGE..3 * PAGE, READ);
        assert!(private.is(5, PAGE..3 * PAGE));
        write(&file, 1, 0..4 * PAGE);
        let own = (2 << 20) + PAGE..(2 << 20) + 3 * PAGE;
        private.protect(own.clone(), READ | WRITE);
        // SAFETY: writable since.
        unsafe { private.0.add(own.start).write_volatile(0xEE) };
        assert!(private.at(own.start) == 0xEE && private.is(1, own.start + 1..SIZE) && private.is(1, 0..own.start));
        assert!(map.is(1, own.clone()));
        let gone = (4 << 20) + 5 * PAGE..(4 << 20) + 9 * PAGE;
        private.unmap(gone.clone());
        assert!(private.is(1, own.end..gone.start) && private.is(1, gone.end..SIZE));
        private.unmap(0..gone.start);
        private.unmap(gone.end..SIZE);

        // A thread with a handler is asked about its own faults only, also
        // after others were answered.
        std::thread::scope(|s| {
            s.spawn(|| {
                // SAFETY: the handler expects what this thread does last.
                assert_eq!(unsafe { silica_fault_handle_ex(Some(expected)) }, 0);
                for seed in [2, 1] {
                    write(&file, seed, PAGE..2 * PAGE);
                    assert!(map.is(seed, PAGE..2 * PAGE));
                }
                assert_eq!(ASKED.load(Ordering::Relaxed), 0);
                // SAFETY: no handler from here on.
                assert_eq!(unsafe { silica_fault_handle_ex(None) }, 0);
                write(&file, 2, PAGE..2 * PAGE);
                assert!(map.is(2, PAGE..2 * PAGE));
            });
        });
        let hole = Map::new(&file, SIZE, PRIVATE);
        hole.protect(0..PAGE, NONE);
        let hole = hole.0 as usize;
        std::thread::spawn(move || {
            // SAFETY: the handler expects this, and has the thread go on
            // where it stays.
            unsafe {
                assert_eq!(silica_fault_handle_ex(Some(expected)), 0);
                (hole as *const u8).read_volatile();
            }
            unreachable!();
        });
        while !LANDED.load(Ordering::Acquire) {
            std::thread::yield_now();
        }
        assert_eq!(ASKED.load(Ordering::Relaxed), 1);

        // Removed, it stays for who has it mapped, as far as the smallest
        // service has room.
        drop(map);
        const SMALL: usize = (2 << 20) + 5000;
        write(&file, 1, 0..SIZE);
        file.set_len(SMALL as u64).unwrap();
        let map = Map::new(&file, SMALL, SHARED);
        drop(file);
        fs::remove_file(PATH).unwrap();
        assert!(map.is(1, 0..SMALL));
        map.unmap(0..SMALL);
    }
}

fn main() {
    if let Some(mode) = std::env::args().nth(1) {
        return match mode.as_str() {
            "child" => {
                assert_eq!(
                    std::env::args().collect::<Vec<_>>(),
                    [PROGRAM, "child", "dir s dirs=work:0", "", "arg=x"]
                );
                assert_eq!(std::env::var("dirs").as_deref(), Ok("work:0"));
                assert_eq!(std::env::var("MODE").as_deref(), Ok("a b"));
                assert!(std::fs::read(PROGRAM).is_err());
                std::process::exit(37);
            }
            "streams" => {
                check_signal();
                // Each stream exceeds the ring capacity. Sequentially
                // draining either one to EOF before the other deadlocks.
                assert!(std::fs::read(PROGRAM).is_err());
                assert_eq!(io::stdin().read(&mut [0; 1]).unwrap(), 0);
                for n in 0..48u8 {
                    io::stderr().write_all(&[n; 4096]).unwrap();
                    io::stdout().write_all(&[!n; 4096]).unwrap();
                }
                io::stdout().flush().unwrap();
                std::process::exit(23);
            }
            "echo" => {
                let mut data = Vec::new();
                io::stdin().read_to_end(&mut data).unwrap();
                io::stdout().write_all(&data).unwrap();
                io::stdout().flush().unwrap();
            }
            "buffered" => {
                io::stdout().write_all(b"before exit").unwrap();
                io::stdout().flush().unwrap();
            }
            "broken" => {
                let mut stream = io::stdout().lock();
                loop {
                    if let Err(e) = stream.write_all(&[1; 4096]) {
                        assert_eq!(e.kind(), ErrorKind::BrokenPipe);
                        break;
                    }
                }
            }
            "ok" => {}
            "directories" => in_directories(),
            "nested" => in_nested_directories(),
            "paths" => at_their_paths(),
            "runs" => runs_by_name(),
            "started" => started(),
            "only reads" => only_reads(),
            "passes on" => passes_on(),
            "starts as C" => starts_as_c(),
            "leave" => std::process::exit(std::env::args().nth(2).unwrap().parse().unwrap()),
            // SAFETY: none, which is the point.
            "reads nothing" => drop(unsafe { std::hint::black_box(8 as *const u8).read_volatile() }),
            "says" => {
                println!("said");
                eprintln!("said too");
            }
            "has said" => assert!(Command::new("probe").arg("says").status().unwrap().success()),
            "runs nothing" => {
                for program in ["probe", "/tree/probe"] {
                    let child = Command::new(program).spawn();
                    assert_eq!(kind(child), Some(ErrorKind::Unsupported));
                    assert_eq!(kind(c::start(&[program], &[], 0)), Some(ErrorKind::Unsupported));
                }
            }
            "where" => print!("{}", std::env::current_dir().unwrap().display()),
            "reads" => {
                let path = std::env::args().nth(2).unwrap();
                assert_eq!(std::fs::read(path).unwrap(), b"here");
            }
            "count" => {
                let count: usize = std::env::args().nth(2).unwrap().parse().unwrap();
                assert_eq!(names("/").len(), count);
            }
            "long" => {
                let args: Vec<String> = std::env::args().skip(2).collect();
                assert_eq!(args.len(), 1000);
                assert!(args.iter().all(|a| a.len() == 1000 && a.bytes().all(|b| b == b'x')));
                assert_eq!(std::env::var("LONG").unwrap().len(), 100_000);
            }
            "corrupt" => corrupt_output(),
            "null" => {
                let mut fd = PollFd {
                    fd: 0,
                    events: 1,
                    revents: 0,
                };
                let mut ready = -1;
                // SAFETY: the ABI receives exactly one live poll record.
                assert_eq!(unsafe { __silica_sys_poll(&mut fd, 1, 0, &mut ready) }, 0);
                assert_eq!(ready, 1);
                assert_eq!(fd.revents & 1, 1);
                assert_eq!(io::stdin().read(&mut [0; 1]).unwrap(), 0);
            }
            "fault" => std::process::abort(),
            "park" => loop {
                std::thread::park();
            },
            _ => panic!("unexpected argument"),
        };
    }
    assert_eq!(
        Command::new(PROGRAM).arg("ok").spawn().unwrap_err().kind(),
        ErrorKind::Unsupported
    );
    let program = std::fs::read(PROGRAM).unwrap();
    let image = Image::new(&program).unwrap();
    // Keep a readable sentinel for the isolation test and ensure that
    // starting the captured image never reopens the replaced program.
    std::fs::write(PROGRAM, b"replacement").unwrap();
    assert_eq!(std::fs::read(PROGRAM).unwrap(), b"replacement");
    let command = || {
        let mut cmd = Command::new(PROGRAM);
        cmd.image(&image, 23);
        cmd
    };
    let mut cmd = command();
    cmd.env_clear().env("MODE", "a b").env("dirs", "work:0");
    cmd.args(["child", "dir s dirs=work:0", "", "arg=x"]);
    for _ in 0..3 {
        let mut child = cmd
            .spawn()
            .expect("start the captured image after replacing the file");
        assert_ne!(child.id(), 0);
        let status = child.wait().unwrap();
        assert_eq!(status.code(), Some(37));
        assert!(!status.success());
        assert_eq!(child.wait().unwrap(), status);
        assert_eq!(child.try_wait().unwrap(), Some(status));
    }
    assert_eq!(
        command().arg("a\0b").spawn().unwrap_err().kind(),
        ErrorKind::InvalidInput
    );
    let mut long = command();
    long.image(&image, 24).arg("long").args(vec!["x".repeat(1000); 1000]);
    assert!(long.env("LONG", "y".repeat(100_000)).status().unwrap().success());
    assert_eq!(
        kind(command().arg("x".repeat(2 << 20)).spawn()),
        Some(ErrorKind::ArgumentListTooLong)
    );
    directories(&image, &program);
    copies();
    mapped::all();
    // A file of the caller's as a stream is bytes to the child, and not the
    // file. An ordinary path still cannot select a program.
    let from = std::fs::File::open(PROGRAM).unwrap();
    let output = command().arg("echo").stdin(from).output().unwrap();
    assert!(output.status.success() && output.stdout == b"replacement");
    assert!(Command::new(PROGRAM).arg("ok").output().is_err());
    // The failure occurs after all three descriptors have been allocated.
    // Observe slot reuse through the actual descriptor table on each path.
    let next_fd = || std::fs::File::open(PROGRAM).unwrap().as_raw_fd();
    let first_free = next_fd();
    for _ in 0..8 {
        assert!(
            Command::new("no-room")
                .image(&image, 12)
                .grant_dir("work", "/work", DirAccess::ReadWrite)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .is_err()
        );
        assert_eq!(next_fd(), first_free);
    }
    let output = command()
        .arg("streams")
        .output()
        .expect("capture child streams");
    assert_eq!(
        output.status.code(),
        Some(23),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout.len(), 48 * 4096);
    assert_eq!(output.stderr.len(), 48 * 4096);
    assert_eq!(next_fd(), first_free);
    for n in 0..48u8 {
        let start = usize::from(n) * 4096;
        assert_eq!(output.stdout[start..start + 4096], [!n; 4096]);
        assert_eq!(output.stderr[start..start + 4096], [n; 4096]);
    }

    let mut echo = command()
        .arg("echo")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let input: Vec<u8> = (0..=255).cycle().take(98309).collect();
    echo.stdin.take().unwrap().write_all(&input).unwrap();
    let output = echo.wait_with_output().unwrap();
    assert!(output.status.success());
    assert_eq!(output.stdout, input);
    assert!(output.stderr.is_empty());

    let mut buffered = command()
        .arg("buffered")
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    assert!(buffered.wait().unwrap().success());
    // The stream is a descriptor like any other, and outlives the handle.
    let stream = buffered.stdout.take().unwrap();
    assert_eq!(stream.as_fd().as_raw_fd(), stream.as_raw_fd());
    let mut stream = std::fs::File::from(OwnedFd::from(stream));
    drop(buffered);
    let mut bytes = Vec::new();
    stream.read_to_end(&mut bytes).unwrap();
    assert_eq!(bytes, b"before exit");

    let mut broken = command()
        .arg("broken")
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    drop(broken.stdout.take());
    assert!(broken.wait().unwrap().success());
    let mut killed = command()
        .arg("park")
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    assert!(killed.try_wait().unwrap().is_none());
    killed.kill().unwrap();
    assert!(!killed.wait().unwrap().success());
    assert_eq!(killed.stdout.take().unwrap().read(&mut [0; 1]).unwrap(), 0);
    // Stopped while another thread waits for it, and stopped again after.
    let mut waited = command().arg("park").stdout(Stdio::piped()).spawn().unwrap();
    let stopper = waited.stopper().unwrap();
    let mut stream = waited.stdout.take().unwrap();
    let waiter = std::thread::spawn(move || waited.wait().unwrap());
    stopper.stop().unwrap();
    assert!(!waiter.join().unwrap().success());
    assert_eq!(stream.read(&mut [0; 1]).unwrap(), 0);
    stopper.stop().unwrap();
    let mut ended = command().arg("ok").stdout(Stdio::piped()).spawn().unwrap();
    let stopper = ended.stopper().unwrap();
    assert!(ended.wait().unwrap().success());
    stopper.stop().unwrap();
    assert!(ended.wait().unwrap().success());
    assert_eq!(kind(ended.stopper()), Some(ErrorKind::Unsupported));
    let mut fault = command()
        .arg("fault")
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    assert_eq!(fault.stdout.take().unwrap().read(&mut [0; 1]).unwrap(), 0);
    assert!(!fault.wait().unwrap().success());

    let mut parked = command()
        .arg("park")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = parked.stdin.take().unwrap();
    let mut output = parked.stdout.take().unwrap();
    let second = command().arg("buffered").output().unwrap();
    assert!(second.status.success());
    assert_eq!(second.stdout, b"before exit");
    assert!(parked.try_wait().unwrap().is_none());
    drop(parked);
    assert_eq!(input.write(b"x").unwrap_err().kind(), ErrorKind::BrokenPipe);
    assert_eq!(output.read(&mut [0; 1]).unwrap(), 0);
    let silent = command()
        .arg("buffered")
        .stdout(Stdio::null())
        .output()
        .unwrap();
    assert!(silent.status.success());
    assert!(silent.stdout.is_empty());
    assert!(silent.stderr.is_empty());
    for capture_err in [false, true] {
        let mut corrupt = command();
        corrupt.arg("corrupt");
        if !capture_err {
            corrupt.stderr(Stdio::null());
        }
        let err = corrupt.output().expect_err("invalid stream position");
        assert_eq!(err.raw_os_error(), Some(40)); // Silica EIO
    }
    let empty = command().arg("null").output().unwrap();
    assert!(
        empty.status.success(),
        "{}",
        String::from_utf8_lossy(&empty.stderr)
    );
    assert!(Command::new("/ungranted/probe").spawn().is_err());
    for bad in [&b""[..], b"bad executable", &program[..100]] {
        assert_eq!(Image::new(bad).unwrap_err().raw_os_error(), Some(110)); // Silica ENOEXEC
    }
    assert!(
        Command::new("bad-budget")
            .image(&image, 0)
            .spawn()
            .is_err()
    );
    let mut first = command().arg("ok").spawn().unwrap();
    let mut child = command().arg("park").spawn().unwrap();
    assert_ne!(child.id(), first.id());
    assert!(first.wait().unwrap().success());
    assert_eq!(child.try_wait().unwrap(), None);
    child.kill().unwrap();
    let status = child.wait().unwrap();
    assert_eq!(status.code(), None);
    assert!(!status.success());
    assert_eq!(child.try_wait().unwrap(), Some(status));
    assert!(command().arg("ok").status().unwrap().success());
}
