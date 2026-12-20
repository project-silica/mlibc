//! Exercise std::process::Command against the live capability runtime.
#![feature(silica_process)]

use std::io::ErrorKind;
use std::os::silica::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::Arc;

const PROGRAM: &str = "/work/probe";

fn main() {
    if let Some(mode) = std::env::args().nth(1) {
        match mode.as_str() {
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
            "ok" => return,
            "park" => loop {
                std::thread::park();
            },
            _ => panic!("unexpected argument"),
        }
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
    assert!(command().stdout(Stdio::piped()).spawn().is_err());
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
