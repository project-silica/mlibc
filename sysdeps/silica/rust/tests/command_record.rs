extern crate alloc;
#[path = "../src/command_record.rs"]
mod command_record;
use command_record::{
    Access, Counts, Error, Granted, MAX_BITS, MAX_DIRS, Record, nested, outermost, translate,
};

fn record<'a>(args: &[&'a [u8]], env: &[&'a [u8]], dirs: &[&'a str], cwd: &'a str) -> Record<'a> {
    Record {
        args: args.to_vec(),
        env: env.to_vec(),
        dirs: dirs.to_vec(),
        cwd,
    }
}

#[test]
fn what_the_parent_writes_is_what_the_child_reads() {
    for r in [
        record(&[b"x"], &[], &[], "/"),
        record(&[b"", b"", b""], &[b"A="], &[], "/"),
        record(
            &[b"cc", b"-o dirs=work:0", b"", b"\xff\xfe\n"],
            &[b"dirs=work:0", b"A=b=c", b"E=\xff"],
            &["src/out dir", "src"],
            "/src/a/b",
        ),
    ] {
        let (bytes, counts) = r.encode().unwrap();
        assert_eq!(Record::decode(&bytes, counts).unwrap(), r);
    }
}

#[test]
fn nothing_a_program_cannot_be_given_is_written() {
    for bad in [
        record(&[], &[], &[], "/"),
        record(&[b"a\0b"], &[], &[], "/"),
        record(&[b"a"], &[b"A=\0"], &[], "/"),
        record(&[b"a"], &[b"=x"], &[], "/"),
        record(&[b"a"], &[b"A"], &[], "/"),
        record(&[b"a"], &[b""], &[], "/"),
        record(&[b"a"], &[], &[""], "/"),
        record(&[b"a"], &[], &["."], "/"),
        record(&[b"a"], &[], &[".."], "/"),
        record(&[b"a"], &[], &["a/"], "/"),
        record(&[b"a"], &[], &["a", "a/"], "/"),
        record(&[b"a"], &[], &["a", "/a"], "/"),
        record(&[b"a"], &[], &["a", "a//b"], "/"),
        record(&[b"a"], &[], &["a", "a/../b"], "/"),
        record(&[b"a"], &[], &["a", "a/b", "a/b"], "/"),
        record(&[b"a"], &[], &["a\0"], "/"),
        record(&[b"a"], &[], &["a", "b", "a"], "/"),
        record(&[b"a"], &[], &[], ""),
        record(&[b"a"], &[], &[], "work"),
        record(&[b"a"], &[], &[], "/\0"),
    ] {
        assert_eq!(bad.encode(), Err(Error::Invalid), "{bad:?}");
    }
}

#[test]
fn the_limits_are_exact() {
    let most = vec![b'x'; (1 << MAX_BITS) - 3];
    let (bytes, counts) = record(&[&most], &[], &[], "/").encode().unwrap();
    assert_eq!(bytes.len(), 1 << MAX_BITS);
    assert!(Record::decode(&bytes, counts).is_some());
    let more = vec![b'x'; most.len() + 1];
    assert_eq!(record(&[&more], &[], &[], "/").encode(), Err(Error::TooBig));

    let names: Vec<String> = (0..=MAX_DIRS).map(|n| format!("d{n}")).collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    assert!(
        record(&[b"a"], &[], &names[..MAX_DIRS], "/")
            .encode()
            .is_ok()
    );
    assert_eq!(
        record(&[b"a"], &[], &names, "/").encode(),
        Err(Error::TooBig)
    );
}

#[test]
fn no_other_record_is_read() {
    let good = record(&[b"p", b""], &[b"A=1"], &["d", "e"], "/d");
    let (bytes, counts) = good.encode().unwrap();
    let check = |bytes: &[u8], counts: Counts| {
        if let Some(r) = Record::decode(bytes, counts) {
            assert_eq!(r.encode().unwrap(), (bytes.to_vec(), counts));
            return true;
        }
        false
    };
    assert!(check(&bytes, counts));
    for at in 0..bytes.len() {
        for value in 0..=255 {
            let mut changed = bytes.clone();
            changed[at] = value;
            check(&changed, counts);
        }
        let short = Counts {
            bytes: at as u64,
            ..counts
        };
        assert!(!check(&bytes[..at], short));
        assert!(!check(&bytes[..at], counts));
    }
    let some = [
        0,
        1,
        2,
        3,
        4,
        5,
        6,
        7,
        u64::MAX,
        u64::MAX - 1,
        u64::MAX / 2,
        1 << 32,
    ];
    for args in some {
        for env in some {
            for dirs in some {
                check(
                    &bytes,
                    Counts {
                        args,
                        env,
                        dirs,
                        ..counts
                    },
                );
            }
        }
    }
    let mut longer = bytes.clone();
    longer.push(0);
    assert!(!check(
        &longer,
        Counts {
            bytes: longer.len() as u64,
            ..counts
        }
    ));
}

fn granted<'a>(name: &'a str, path: &'a str, writes: bool) -> Granted<'a> {
    Granted {
        name,
        path,
        access: if writes { Access::Write } else { Access::Read },
    }
}

#[test]
fn a_directory_is_found_under_the_nearest_grant() {
    let dirs = [
        granted("src", "/work/app", false),
        granted("all", "/work", false),
        granted("out", "/work/app/target", true),
        granted("photo", "/picked-1/a", false),
    ];
    let at = |path| translate(path, &dirs);
    assert_eq!(at("/work/app").as_deref(), Some("/src"));
    assert_eq!(at("/work/app/x/y").as_deref(), Some("/src/x/y"));
    assert_eq!(at("/work/app/target/debug").as_deref(), Some("/out/debug"));
    assert_eq!(at("/work/apple").as_deref(), Some("/all/apple"));
    assert_eq!(at("/picked-1/a").as_deref(), Some("/photo"));
    for outside in ["/", "/works", "/picked-1", "/picked-1/ab", "/other"] {
        assert_eq!(at(outside), None, "{outside}");
    }
}

#[test]
fn a_directory_inside_another_is_the_one_there_with_more_rights() {
    let work = granted("w", "/work", false);
    let ok = |dirs: &[Granted]| nested(dirs);
    assert!(ok(&[]));
    assert!(ok(&[work, granted("o", "/work/out", false)]));
    assert!(ok(&[work, granted("w/out", "/work/out", true)]));
    assert!(ok(&[granted("w/out", "/work/out", true), work]));
    assert!(ok(&[
        work,
        granted("w/a/b", "/work/a/b", true),
        granted("wa", "/x", true)
    ]));
    for path in [
        "/work",
        "/work/other",
        "/other/out",
        "/work/out/x",
        "/works/out",
        "/",
    ] {
        assert!(!ok(&[work, granted("w/out", path, true)]), "{path}");
    }
    let all = granted("w", "/work", true);
    assert!(!ok(&[all, granted("w/out", "/work/out", false)]));
    assert!(!ok(&[all, granted("w/out", "/work/out", true)]));
    assert!(!ok(&[work, granted("w/out", "/work/out", false)]));
    let tools = |name, path| Granted {
        name,
        path,
        access: Access::Run,
    };
    assert!(ok(&[work, tools("w/bin", "/work/bin")]));
    assert!(ok(&[
        tools("w", "/work"),
        granted("w/out", "/work/out", true)
    ]));
    assert!(!ok(&[all, tools("w/bin", "/work/bin")]));
    assert!(!ok(&[tools("w", "/work"), tools("w/bin", "/work/bin")]));
    assert!(!ok(&[
        tools("w", "/work"),
        granted("w/bin", "/work/bin", false)
    ]));
    assert_eq!(
        [0, 1, 2].map(Access::from_word),
        [Access::Read, Access::Write, Access::Run].map(Some)
    );
    assert_eq!([3, u64::MAX].map(Access::from_word), [None, None]);
    let out = granted("w/out", "/work/out", true);
    assert!(!ok(&[work, out, granted("w/out/x", "/work/out/x", true)]));
}

#[test]
fn what_is_only_read_is_given_once() {
    let names = ["/w", "/w/out", "/w/a/b", "/w/a/b/c", "/wa", "/x/y"];
    assert_eq!(outermost(&names), [true, false, false, false, true, true]);
    assert!(outermost(&[]).is_empty());
}
