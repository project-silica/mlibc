extern crate alloc;
#[path = "../src/command_record.rs"]
mod command_record;
use command_record::{Counts, Error, MAX_BITS, MAX_DIRS, Record, translate};

fn record<'a>(args: &[&'a [u8]], env: &[&'a [u8]], dirs: &[&'a str], cwd: &'a str) -> Record<'a> {
    Record { args: args.to_vec(), env: env.to_vec(), dirs: dirs.to_vec(), cwd }
}

#[test]
fn what_the_parent_writes_is_what_the_child_reads() {
    for r in [
        record(&[b"x"], &[], &[], "/"),
        record(&[b"", b"", b""], &[b"A="], &[], "/"),
        record(
            &[b"cc", b"-o dirs=work:0", b"", b"\xff\xfe\n"],
            &[b"dirs=work:0", b"A=b=c", b"E=\xff"],
            &["src", "out dir"],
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
        record(&[b"a"], &[], &["a/b"], "/"),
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
    // The argument, its NUL and "/\0" for the working directory.
    let most = vec![b'x'; (1 << MAX_BITS) - 3];
    let (bytes, counts) = record(&[&most], &[], &[], "/").encode().unwrap();
    assert_eq!(bytes.len(), 1 << MAX_BITS);
    assert!(Record::decode(&bytes, counts).is_some());
    let more = vec![b'x'; most.len() + 1];
    assert_eq!(record(&[&more], &[], &[], "/").encode(), Err(Error::TooBig));

    let names: Vec<String> = (0..=MAX_DIRS).map(|n| format!("d{n}")).collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    assert!(record(&[b"a"], &[], &names[..MAX_DIRS], "/").encode().is_ok());
    assert_eq!(record(&[b"a"], &[], &names, "/").encode(), Err(Error::TooBig));
}

/// Every record that is accepted is one `encode` would have written, for
/// every small change of its bytes and its counts.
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
        let short = Counts { bytes: at as u64, ..counts };
        assert!(!check(&bytes[..at], short));
        assert!(!check(&bytes[..at], counts));
    }
    let some = [0, 1, 2, 3, 4, 5, 6, 7, u64::MAX, u64::MAX - 1, u64::MAX / 2, 1 << 32];
    for args in some {
        for env in some {
            for dirs in some {
                check(&bytes, Counts { args, env, dirs, ..counts });
            }
        }
    }
    let mut longer = bytes.clone();
    longer.push(0);
    assert!(!check(&longer, Counts { bytes: longer.len() as u64, ..counts }));
}

#[test]
fn a_directory_is_found_under_the_nearest_grant() {
    let granted = [("src", "/work/app"), ("all", "/work"), ("out", "/work/app/target"), ("photo", "/picked-1/a")];
    let at = |path| translate(path, &granted);
    assert_eq!(at("/work/app").as_deref(), Some("/src"));
    assert_eq!(at("/work/app/x/y").as_deref(), Some("/src/x/y"));
    assert_eq!(at("/work/app/target/debug").as_deref(), Some("/out/debug"));
    assert_eq!(at("/work/apple").as_deref(), Some("/all/apple"));
    assert_eq!(at("/picked-1/a").as_deref(), Some("/photo"));
    for outside in ["/", "/works", "/picked-1", "/picked-1/ab", "/other"] {
        assert_eq!(at(outside), None, "{outside}");
    }
}
