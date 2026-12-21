//! Exercise std::process::Command against the live capability runtime.
#![feature(silica_process)]

use std::io::{self, ErrorKind, Read, Write};
use std::os::fd::AsRawFd;
use std::os::silica::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::Arc;

const PROGRAM: &str = "/work/probe";

#[repr(C)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

unsafe extern "C" {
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
    let image: Arc<[u8]> = std::fs::read(PROGRAM).unwrap().into();
    // Keep a readable sentinel for the isolation test and ensure that
    // starting the captured image never reopens the replaced program.
    std::fs::write(PROGRAM, b"replacement").unwrap();
    assert_eq!(std::fs::read(PROGRAM).unwrap(), b"replacement");
    let command = || {
        let mut cmd = Command::new(PROGRAM);
        cmd.image(image.clone(), 23);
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
    assert!(command().arg("x".repeat(5000)).spawn().is_err());
    // A directory or file held by the caller cannot silently become a
    // child's authority. An ordinary path still cannot select a program.
    assert!(
        command()
            .arg("ok")
            .stdin(std::fs::File::open(PROGRAM).unwrap())
            .spawn()
            .is_err()
    );
    assert!(Command::new(PROGRAM).arg("ok").output().is_err());
    // The failure occurs after all three descriptors have been allocated.
    // Observe slot reuse through the actual descriptor table on each path.
    let next_fd = || std::fs::File::open(PROGRAM).unwrap().as_raw_fd();
    let first_free = next_fd();
    for _ in 0..8 {
        assert!(
            Command::new("invalid")
                .image(Arc::from(&b"invalid executable"[..]), 23)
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
    let mut bytes = Vec::new();
    buffered
        .stdout
        .take()
        .unwrap()
        .read_to_end(&mut bytes)
        .unwrap();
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
    assert!(
        Command::new("bad")
            .image(Arc::from(&b"bad executable"[..]), 23)
            .spawn()
            .is_err()
    );
    assert!(
        Command::new("bad-budget")
            .image(image.clone(), 0)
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
