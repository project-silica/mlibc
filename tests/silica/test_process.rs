//! Exercise std::process::Command against the live capability runtime.
use std::io::ErrorKind;
use std::process::{Command, Stdio};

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
    let mut cmd = Command::new(PROGRAM);
    cmd.env_clear().env("MODE", "a b").env("dirs", "work:0");
    cmd.args(["child", "dir s dirs=work:0", "", "arg=x"]);
    for _ in 0..3 {
        let mut child = cmd
            .spawn()
            .expect("start a child using only a readable program");
        assert_ne!(child.id(), 0);
        let status = child.wait().unwrap();
        assert_eq!(status.code(), Some(37));
        assert!(!status.success());
        assert_eq!(child.wait().unwrap(), status);
        assert_eq!(child.try_wait().unwrap(), Some(status));
    }
    assert_eq!(
        Command::new(PROGRAM)
            .arg("a\0b")
            .spawn()
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidInput
    );
    assert!(Command::new(PROGRAM).arg("x".repeat(5000)).spawn().is_err());
    assert!(
        Command::new(PROGRAM)
            .stdout(Stdio::piped())
            .spawn()
            .is_err()
    );
    assert!(Command::new("/ungranted/probe").spawn().is_err());
    std::fs::write("/work/bad", b"bad executable").unwrap();
    assert!(Command::new("/work/bad").spawn().is_err());
    let mut first = Command::new(PROGRAM).arg("ok").spawn().unwrap();
    let mut child = Command::new(PROGRAM).arg("park").spawn().unwrap();
    assert_ne!(child.id(), first.id());
    assert!(first.wait().unwrap().success());
    assert_eq!(child.try_wait().unwrap(), None);
    child.kill().unwrap();
    let status = child.wait().unwrap();
    assert_eq!(status.code(), None);
    assert!(!status.success());
    assert_eq!(child.try_wait().unwrap(), Some(status));
    assert!(Command::new(PROGRAM).arg("ok").status().unwrap().success());
}
