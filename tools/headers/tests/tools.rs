use std::path::{Path, PathBuf};
use std::process::{Command, Output};

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("headers-test-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn put(&self, name: &str, text: &str) -> PathBuf {
        let path = self.0.join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, text).unwrap();
        path
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn headers(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_headers")).args(args).output().unwrap()
}

fn text(out: &[u8]) -> String {
    String::from_utf8_lossy(out).into_owned()
}

fn at(path: &Path) -> &str {
    path.to_str().unwrap()
}

const CONFIG: &str = "ignored_structs:\n  - free\nignored_macros:\n  - DIFFERS_FREELY\n\
                      ignored_enum_constants:\n  - e_free\nequivalent_structs:\n  - \"struct old\": \"struct fresh\"\n";

fn compared(dir: &Dir, ours: &str, theirs: &str) -> Output {
    dir.put("config/linux-headers.h", "#include <stdio.h>\n");
    dir.put("config/to_integral.hpp", include_str!("../../../scripts/to_integral.hpp"));
    let config = dir.put("config/config.yml", CONFIG);
    dir.put("a/x.h", theirs);
    dir.put("b/x.h", ours);
    headers(&["compare", "--config", at(&config), "-mMfst", at(&dir.0.join("a")), at(&dir.0.join("b"))])
}

const SAME: &str = "#pragma once\nstruct p { int x; long y; };\nstruct old { int x; };\ntypedef struct p pair;\n\
                    int f(struct old *, long);\n#define LIMIT 7\n#define TEXT \"a\"\nenum { e_one = 1, e_free = 2 };\n";

#[test]
fn equal_headers_have_no_differences() {
    let dir = Dir::new("equal");
    let ours = SAME.replace("struct old", "struct fresh").replace("e_free = 2", "e_free = 3");
    let out = compared(&dir, &ours, SAME);
    assert!(out.status.success(), "{}{}", text(&out.stdout), text(&out.stderr));
    assert!(text(&out.stdout).contains("No ABI differences found."));
}

#[test]
fn every_kind_of_difference_is_found_and_counted() {
    let dir = Dir::new("different");
    let ours = "#pragma once\nstruct p { int x; int y; };\nstruct free { long a; };\nstruct fresh { long x; };\n\
                typedef struct p pair;\nint f(struct fresh *);\nint g(void);\n\
                #define LIMIT 8\n#define TEXT \"b\"\n#define DIFFERS_FREELY 1\nenum { e_one = 2 };\n";
    let theirs = format!("{SAME}struct free {{ int a; }};\n#define DIFFERS_FREELY 2\n");
    let out = compared(&dir, ours, &theirs);
    let said = text(&out.stdout);
    for expected in [
        "f: argument count mismatch (2 vs. 1)",
        "1 symbols only defined in",
        "g defined in",
        "p: alignment 8 vs. 4",
        "p: size 16 vs. 8",
        "old: size 4 vs. 8",
        "pair: size 16 vs. 8",
        "< LIMIT = 7",
        "> LIMIT = 8",
        "< e_one = 1",
        "< TEXT = \"a\"",
    ] {
        assert!(said.contains(expected), "no '{expected}' in:\n{said}{}", text(&out.stderr));
    }
    assert!(!said.contains("free") && !said.contains("FREELY"), "{said}");
    assert_eq!(out.status.code(), Some(12), "{said}");
}

#[test]
fn a_header_that_does_not_compile_is_an_error() {
    let dir = Dir::new("broken");
    let out = compared(&dir, "int f(missing x);\n", SAME);
    assert_eq!(out.status.code(), Some(1));
    assert!(text(&out.stderr).contains("missing"));
}

#[test]
fn bindings_say_what_the_header_says() {
    let dir = Dir::new("bindings");
    dir.put("scripts/rust-libc-header.rs", "use crate::prelude::*;\n");
    dir.put(
        "scripts/rust-libc-config.yml",
        "ignored_files:\n  - skipped.h\nforce_macro_type:\n  \"usize\":\n    - \"COUNT\"\n\
         force_struct_member_type:\n  \"s\":\n    - name: \"when\"\n      replace:\n\
         \x20       - name: \"seconds\"\n          type: \"i64\"\n",
    );
    dir.put("include/skipped.h", "int skipped(void);\n");
    dir.put(
        "include/x.h",
        "#pragma once\n#define BAD (-1)\n#define MODE 0644\n#define COUNT 3\n#define WIDE 0x10UL\n\
         struct t { int v; };\nstruct s { char type[4]; unsigned int n; struct t when; const char *name; void (*call)(int); };\n\
         typedef struct s s_t;\nunion u { int i; double d; };\nenum e { e_a = -1, e_b = 4 };\n\
         int open_it(const char *path, int in, ...);\nvoid drop(struct s *s, char *const argv[]);\n",
    );
    let out = headers(&["bindings", at(&dir.0.join("scripts")), at(&dir.0.join("include")), "gcc"]);
    let said = text(&out.stdout);
    assert!(out.status.success(), "{said}{}", text(&out.stderr));
    for expected in [
        "use crate::prelude::*;",
        "pub const BAD: c_int = -1;",
        "pub const MODE: c_int = 0o644;",
        "pub const COUNT: usize = 3;",
        "pub const WIDE: c_ulong = 0x10;",
        "pub struct s {",
        "pub r#type: [c_char; 4],",
        "pub n: c_uint,",
        "pub seconds: i64,",
        "pub name: *const c_char,",
        "pub call: Option<unsafe extern \"C\" fn(c_int)>,",
        "pub type s_t = crate::s;",
        "pub union u {",
        "e_a = -1,",
        "impl Copy for e {}",
        "pub fn open_it(path: *const c_char, r#in: c_int, ...) -> c_int;",
        "pub fn drop(s: *mut crate::s, argv: *mut *mut c_char);",
    ] {
        assert!(said.contains(expected), "no '{expected}' in:\n{said}");
    }
    assert!(!said.contains("skipped"));
    assert_eq!(said.matches('{').count(), said.matches('}').count(), "{said}");
}

#[test]
fn the_system_call_table_is_the_kernels() {
    let dir = Dir::new("syscalls");
    dir.put(
        "linux/Makefile",
        "headers_install:\n\tmkdir -p $(O)/usr/include/asm\n\tcp arch/$(ARCH)/unistd.h $(O)/usr/include/asm/unistd.h\n",
    );
    let numbers = "#define __NR_write 1\n#define __NR_read 0\n#define __NR_stty 31\n#define __NR_reserved7 7\n";
    dir.put("linux/arch/riscv/unistd.h", numbers);
    dir.put("linux/arch/alpha/unistd.h", "#define __NR_osf_thing 5\n");
    dir.put("linux/arch/um/unistd.h", "#error not a system\n");
    dir.put("out/riscv64/syscallnos.h", "");
    dir.put("out/include/bits/syscall_aliases.h", "");
    let out = headers(&["syscalls", at(&dir.0.join("linux")), at(&dir.0.join("out"))]);
    assert!(out.status.success(), "{}{}", text(&out.stdout), text(&out.stderr));
    let table = std::fs::read_to_string(dir.0.join("out/riscv64/syscallnos.h")).unwrap();
    assert!(table.contains("#define __NR_read 0\n#define __NR_write 1\n"), "{table}");
    assert!(!table.contains("stty") && !table.contains("reserved"), "{table}");
    let aliases = std::fs::read_to_string(dir.0.join("out/include/bits/syscall_aliases.h")).unwrap();
    assert!(aliases.contains("#ifdef\t__NR_osf_thing\n#\tdefine SYS_osf_thing __NR_osf_thing\n#endif\n"), "{aliases}");
}
