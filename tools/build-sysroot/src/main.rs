use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Arch {
    Amd64,
    Aarch64,
}

impl Arch {
    fn from_str(s: &str) -> Self {
        match s {
            "amd64" => Self::Amd64,
            "aarch64" => Self::Aarch64,
            other => panic!("unsupported --arch '{other}' (expected amd64 or aarch64)"),
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Amd64 => "amd64",
            Self::Aarch64 => "aarch64",
        }
    }

    fn upstream_dir(self) -> &'static str {
        match self {
            Self::Amd64 => "x86_64",
            Self::Aarch64 => "aarch64",
        }
    }

    fn triple(self) -> &'static str {
        match self {
            Self::Amd64 => "amd64-projectsilica-silica",
            Self::Aarch64 => "aarch64-projectsilica-silica",
        }
    }

    fn march_flag(self) -> &'static str {
        match self {
            Self::Amd64 => "-march=x86-64-v3",
            Self::Aarch64 => "-march=armv8-a",
        }
    }
}

fn run(cmd: &mut Command, label: &str) {
    let status = cmd
        .status()
        .unwrap_or_else(|e| panic!("{label}: failed to spawn: {e}"));
    if !status.success() {
        panic!("{label}: failed with status {status}");
    }
}

fn run_capture(cmd: &mut Command, label: &str) -> String {
    let out = cmd
        .output()
        .unwrap_or_else(|e| panic!("{label}: failed to spawn: {e}"));
    if !out.status.success() {
        panic!(
            "{label}: failed ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
    }
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn for_each_header(dir: &Path, f: &mut dyn FnMut(&Path)) {
    for entry in fs::read_dir(dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display())) {
        let path = entry.unwrap().path();
        if path.is_dir() {
            for_each_header(&path, f);
        } else if path.extension().is_some_and(|e| e == "h") {
            f(&path);
        }
    }
}

fn write_if_changed(path: &Path, content: &str) {
    if fs::read_to_string(path).ok().as_deref() != Some(content) {
        fs::write(path, content).unwrap();
    }
}

const WORKSHOP: &str = "/silica";

fn named(ws_root: &Path) -> String {
    format!("-ffile-prefix-map={}={WORKSHOP}", ws_root.display())
}

fn depfile_is_fresh(obj: &Path, dep: &Path, src: &Path, compiler: &Path, made_by: &str) -> bool {
    let Ok(obj_mtime) = fs::metadata(obj).and_then(|m| m.modified()) else {
        return false;
    };
    if fs::read_to_string(obj.with_extension("cmd"))
        .ok()
        .as_deref()
        != Some(made_by)
        || !fs::metadata(compiler)
            .and_then(|m| m.modified())
            .is_ok_and(|m| m <= obj_mtime)
    {
        return false;
    }
    let Ok(src_mtime) = fs::metadata(src).and_then(|m| m.modified()) else {
        return false;
    };
    if src_mtime > obj_mtime {
        return false;
    }
    let Ok(dep_text) = fs::read_to_string(dep) else {
        return false;
    };
    let joined = dep_text.replace("\\\n", " ");
    let Some((_, rhs)) = joined.split_once(':') else {
        return false;
    };
    for tok in rhs.split_whitespace() {
        let p = Path::new(tok);
        let Ok(mt) = fs::metadata(p).and_then(|m| m.modified()) else {
            return false;
        };
        if mt > obj_mtime {
            return false;
        }
    }
    true
}

fn write_configs(gen_static: &Path, gen_dynamic: &Path, sysroot_inc: &Path) {
    fs::create_dir_all(gen_static).unwrap();
    fs::create_dir_all(gen_dynamic).unwrap();
    fs::create_dir_all(sysroot_inc).unwrap();

    let internal_static = r#"#pragma once
#define MLIBC_SYSTEM_NAME "silica"
#define MLIBC_DEFAULT_LIBRARY_PATHS ""
#define MLIBC_NUM_DEFAULT_LIBRARY_PATHS 0
#define MLIBC_MAP_DSO_SEGMENTS 0
#define MLIBC_MMAP_ALLOCATE_DSO 1
#define MLIBC_MAP_FILE_WINDOWS 0
#define MLIBC_STATIC_BUILD 1
#define MLIBC_DEBUG_ALLOCATOR 0
#define MLIBC_IFUNCS_SUPPORTED 0
"#;
    let internal_dynamic = r#"#pragma once
#define MLIBC_SYSTEM_NAME "silica"
#define MLIBC_DEFAULT_LIBRARY_PATHS ""
#define MLIBC_NUM_DEFAULT_LIBRARY_PATHS 0
#define MLIBC_MAP_DSO_SEGMENTS 0
#define MLIBC_MMAP_ALLOCATE_DSO 1
#define MLIBC_MAP_FILE_WINDOWS 0
#define MLIBC_DEBUG_ALLOCATOR 0
#define MLIBC_IFUNCS_SUPPORTED 0
"#;
    write_if_changed(&gen_static.join("internal-config.h"), internal_static);
    write_if_changed(&gen_dynamic.join("internal-config.h"), internal_dynamic);

    let template = fs::read_to_string("mlibc-config.h.in").expect("read mlibc-config.h.in");
    let replacements = [
        (
            "#mesondefine __MLIBC_BSD_OPTION",
            "#define __MLIBC_BSD_OPTION 0",
        ),
        (
            "#mesondefine __MLIBC_BSD_PROCDESC_OPTION",
            "#define __MLIBC_BSD_PROCDESC_OPTION 0",
        ),
        (
            "#mesondefine __MLIBC_LINUX_EPOLL_OPTION",
            "#define __MLIBC_LINUX_EPOLL_OPTION 0",
        ),
        (
            "#mesondefine __MLIBC_LINUX_TIMERFD_OPTION",
            "#define __MLIBC_LINUX_TIMERFD_OPTION 0",
        ),
        (
            "#mesondefine __MLIBC_LINUX_SIGNALFD_OPTION",
            "#define __MLIBC_LINUX_SIGNALFD_OPTION 0",
        ),
        (
            "#mesondefine __MLIBC_LINUX_EVENTFD_OPTION",
            "#define __MLIBC_LINUX_EVENTFD_OPTION 0",
        ),
        (
            "#mesondefine __MLIBC_LINUX_REBOOT_OPTION",
            "#define __MLIBC_LINUX_REBOOT_OPTION 0",
        ),
        (
            "#mesondefine __MLIBC_POSIX_OPTION",
            "#define __MLIBC_POSIX_OPTION 1",
        ),
        (
            "#mesondefine __MLIBC_LINUX_OPTION",
            "#define __MLIBC_LINUX_OPTION 0",
        ),
        (
            "#mesondefine __MLIBC_GLIBC_OPTION",
            "#define __MLIBC_GLIBC_OPTION 0",
        ),
        (
            "#mesondefine __MLIBC_LINUX_WRAPPERS_OPTION",
            "#define __MLIBC_LINUX_WRAPPERS_OPTION 0",
        ),
        (
            "#mesondefine __MLIBC_SYSDEP_HAS_BITS_SYSCALL_H",
            "#define __MLIBC_SYSDEP_HAS_BITS_SYSCALL_H 0",
        ),
    ];
    let mut cfg = template;
    for (k, v) in replacements {
        cfg = cfg.replace(k, v);
    }
    write_if_changed(&gen_static.join("mlibc-config.h"), &cfg);
    write_if_changed(&gen_dynamic.join("mlibc-config.h"), &cfg);
    write_if_changed(&sysroot_inc.join("mlibc-config.h"), &cfg);
}

const ABSENT_HEADERS: [&str; 22] = [
    "aio.h",
    "devctl.h",
    "grp.h",
    "mqueue.h",
    "net/if_arp.h",
    "netinet/icmp6.h",
    "netinet/if_ether.h",
    "netinet/ip_icmp.h",
    "pwd.h",
    "sys/auxv.h",
    "sys/ipc.h",
    "sys/msg.h",
    "sys/sem.h",
    "sys/shm.h",
    "sys/termios.h",
    "sys/ttydefaults.h",
    "sys/un.h",
    "sys/syslog.h",
    "syslog.h",
    "termios.h",
    "ucontext.h",
    "utmpx.h",
];
const ABSENT_SOURCES: [&str; 13] = [
    "aio.cpp",
    "grp.cpp",
    "mqueue.cpp",
    "posix_devctl.cpp",
    "pwd.cpp",
    "sys-ipc.cpp",
    "sys-msg.cpp",
    "sys-sem.cpp",
    "sys-shm.cpp",
    "syslog.cpp",
    "termios.cpp",
    "ucontext.cpp",
    "utmpx.cpp",
];

fn is_runtimes_header(rel: &Path) -> bool {
    let first = rel
        .components()
        .next()
        .and_then(|c| c.as_os_str().to_str())
        .unwrap_or_default();
    ["c++", "mach-o"].contains(&first)
        || ["unwind", "libunwind", "__libunwind"]
            .iter()
            .any(|p| first.starts_with(p))
}

#[cfg(unix)]
fn check_header_tree(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    if !dir.symlink_metadata()?.is_dir() {
        return Err(std::io::Error::other(format!(
            "invalid include directory: {}",
            dir.display()
        )));
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let meta = entry.metadata()?;
        if meta.is_dir() {
            check_header_tree(&entry.path())?;
        } else if !meta.is_file() || meta.nlink() != 1 {
            return Err(std::io::Error::other(format!(
                "unsafe header: {}",
                entry.path().display()
            )));
        }
    }
    Ok(())
}

fn sweep_headers(dir: &Path, root: &Path, want: &BTreeSet<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let rel = path.strip_prefix(root).unwrap();
        if is_runtimes_header(rel) {
            continue;
        }
        if path.symlink_metadata().unwrap().is_dir() {
            sweep_headers(&path, root, want);
            let _ = fs::remove_dir(&path);
        } else if !want.contains(rel) {
            fs::remove_file(&path).unwrap();
        }
    }
}

fn install_headers(mlibc_root: &Path, sysroot_inc: &Path) {
    let options = [
        "options/ansi/include",
        "options/posix/include",
        "options/elf/include",
        "options/lsb/include",
    ];
    let mut want = BTreeSet::from([PathBuf::from("mlibc-config.h")]);
    let mut install = |from: PathBuf, rel: &Path| {
        if !want.insert(rel.to_path_buf()) {
            return;
        }
        let to = sysroot_inc.join(rel);
        fs::create_dir_all(to.parent().unwrap()).unwrap();
        let text = fs::read(&from).unwrap();
        if fs::read(&to).ok().as_ref() != Some(&text) {
            fs::write(&to, text).unwrap();
        }
    };
    for dir in ["abi-bits", "sys"] {
        let from = mlibc_root.join("sysdeps/silica/include").join(dir);
        for_each_header(&from, &mut |p| {
            install(
                p.to_path_buf(),
                &Path::new(dir).join(p.strip_prefix(&from).unwrap()),
            )
        });
    }
    install(
        mlibc_root.join("sysdeps/silica/include/silica/cpu.h"),
        Path::new("silica/cpu.h"),
    );
    install(
        mlibc_root.join("sysdeps/silica/include/silica/fault.h"),
        Path::new("silica/fault.h"),
    );
    install(
        mlibc_root.join("sysdeps/silica/include/silica/flock.h"),
        Path::new("silica/flock.h"),
    );
    install(
        mlibc_root.join("sysdeps/silica/include/silica/futex.h"),
        Path::new("silica/futex.h"),
    );
    install(
        mlibc_root.join("options/internal/include/stdint.h"),
        Path::new("stdint.h"),
    );
    let bits = mlibc_root.join("options/internal/include/bits");
    for_each_header(&bits, &mut |p| {
        install(
            p.to_path_buf(),
            &Path::new("bits").join(p.strip_prefix(&bits).unwrap()),
        )
    });
    for option in options {
        let from = mlibc_root.join(option);
        for_each_header(&from, &mut |p| {
            let rel = p.strip_prefix(&from).unwrap();
            if !rel.starts_with("mlibc") && !ABSENT_HEADERS.iter().any(|a| rel == Path::new(a)) {
                install(p.to_path_buf(), rel);
            }
        });
    }
    sweep_headers(sysroot_inc, sysroot_inc, &want);
}

fn check_declared(
    arch: Arch,
    llvm_bin: &Path,
    sysroot_inc: &Path,
    libs: &[&Path],
    build_dir: &Path,
) {
    let mut headers = BTreeSet::new();
    for_each_header(sysroot_inc, &mut |p| {
        let rel = p.strip_prefix(sysroot_inc).unwrap();
        if !is_runtimes_header(rel) && !rel.starts_with("bits") && !rel.starts_with("abi-bits") {
            headers.insert(rel.to_path_buf());
        }
    });
    let mut c = String::new();
    for h in &headers {
        c.push_str(&format!("#include <{}>\n", h.display()));
    }
    let src = build_dir.join("declared.c");
    fs::write(&src, c).unwrap();
    let dump = run_capture(
        Command::new(llvm_bin.join("clang")).args([
            &format!("--target={}", arch.triple()),
            "-fsyntax-only",
            "-fno-color-diagnostics",
            "-Xclang",
            "-ast-dump",
            "-isystem",
            sysroot_inc.to_str().unwrap(),
            src.to_str().unwrap(),
        ]),
        "reading the installed headers",
    );
    let mut declared = BTreeSet::new();
    let mut last: Option<String> = None;
    for line in dump.lines() {
        if line.starts_with("|-") || line.starts_with("`-") {
            declared.extend(last.take());
            let Some((head, ty)) = line[2..]
                .strip_prefix("FunctionDecl ")
                .and_then(|l| l.split_once(" '"))
            else {
                continue;
            };
            let local = ty
                .rsplit('\'')
                .next()
                .unwrap()
                .split(' ')
                .any(|w| w == "static");
            if !local && !head.contains(" implicit ") {
                last = head.rsplit(' ').next().map(str::to_string);
            }
        } else if line[1..]
            .trim_start_matches([' ', '|', '`'])
            .starts_with("-CompoundStmt ")
        {
            last = None;
        } else if line.contains("-AsmLabelAttr ") && last.is_some() {
            last = line.split('"').nth(1).map(str::to_string);
        }
    }
    declared.extend(last);
    assert!(declared.contains("printf"), "the headers were not read");

    let mut defined = BTreeSet::new();
    for lib in libs {
        let names = run_capture(
            Command::new(llvm_bin.join("llvm-nm")).args([
                "-D",
                "--defined-only",
                "--format=just-symbols",
                lib.to_str().unwrap(),
            ]),
            "llvm-nm",
        );
        defined.extend(
            names
                .lines()
                .map(|n| n.split('@').next().unwrap().to_string()),
        );
    }
    let missing: Vec<&String> = declared.difference(&defined).collect();
    assert!(
        missing.is_empty(),
        "declared by the headers and not in the C library: {missing:?}"
    );
    eprintln!(
        "[build-sysroot] {} functions declared, all in the C library",
        declared.len()
    );
}

fn c_field(ty: &str, name: &str) -> String {
    if let Some((elem, len)) = ty
        .strip_prefix('[')
        .and_then(|t| t.strip_suffix(']'))
        .and_then(|t| t.split_once(';'))
    {
        return c_field(elem.trim(), &format!("{name}[{}]", len.trim()));
    }
    if let Some(to) = ty
        .strip_prefix("*mut ")
        .or_else(|| ty.strip_prefix("*const "))
    {
        return c_field(to, &format!("*{name}"));
    }
    let c = match ty {
        "c_void" => "void",
        "c_char" => "char",
        "c_short" | "i16" => "short",
        "c_int" | "i32" => "int",
        "c_uint" | "u32" => "unsigned",
        "c_long" | "i64" => "long",
        "c_ulong" | "u64" | "usize" => "unsigned long",
        "u16" => "unsigned short",
        "u8" => "unsigned char",
        "timespec" | "iovec" | "in_addr" | "in6_addr" => return format!("struct {ty} {name}"),
        other => other,
    };
    format!("{c} {name}")
}

fn c_name(name: &str) -> String {
    let mut out = String::new();
    for (i, c) in name.chars().enumerate() {
        if c.is_ascii_uppercase() && i != 0 {
            out.push('_');
        }
        out.push(c.to_ascii_lowercase());
    }
    out
}

fn check_rust_abi(
    arch: Arch,
    file: &Path,
    llvm_bin: &Path,
    sysroot_inc: &Path,
    abi_inc: &Path,
    build_dir: &Path,
) {
    let text = fs::read_to_string(file).unwrap_or_else(|e| panic!("{}: {e}", file.display()));
    let mut c = String::new();
    for header in [
        "dirent.h",
        "dlfcn.h",
        "elf.h",
        "errno.h",
        "fcntl.h",
        "limits.h",
        "netinet/in.h",
        "netinet/tcp.h",
        "poll.h",
        "pthread.h",
        "signal.h",
        "stddef.h",
        "stdio.h",
        "stdlib.h",
        "sys/file.h",
        "sys/ioctl.h",
        "sys/mman.h",
        "sys/select.h",
        "sys/socket.h",
        "sys/stat.h",
        "sys/time.h",
        "sys/uio.h",
        "time.h",
        "unistd.h",
        "silica/sysdeps_abi.h",
    ] {
        c.push_str(&format!("#include <{header}>\n"));
    }
    let (mut constants, mut structs) = (0, 0);
    for line in text.lines() {
        let Some((name, rest)) = line
            .trim()
            .strip_prefix("pub const ")
            .and_then(|l| l.split_once(':'))
        else {
            continue;
        };
        let Some((_, value)) = rest.split_once('=') else {
            continue;
        };
        let value = value.split(';').next().unwrap().trim();
        if value.contains(" as ") {
            continue;
        }
        c.push_str(&format!(
            "#ifndef {name}\n#error \"no {name} in C\"\n#else\n_Static_assert({name} == {value}, \"{name}\");\n#endif\n"
        ));
        constants += 1;
    }
    let mut rest = text.as_str();
    while let Some(at) = rest.find("pub struct ") {
        rest = &rest[at + "pub struct ".len()..];
        let Some((name, after)) = rest.split_once(" {") else {
            break;
        };
        let body = after.split('}').next().unwrap();
        let rust = name.to_string();
        let name = match name {
            "Dl_info" | "fd_set" => name.to_string(),
            _ if name.contains(|c: char| c.is_ascii_uppercase()) => {
                format!("struct {}", c_name(name))
            }
            _ => format!("struct {name}"),
        };
        if name == "struct dirent_header" || name.contains("_t") {
            continue;
        }
        let fields: Vec<(&str, &str)> = body
            .lines()
            .filter_map(|l| l.trim().trim_end_matches(',').split_once(": "))
            .map(|(f, t)| (f.trim_start_matches("pub "), t))
            .collect();
        let decl: String = fields
            .iter()
            .map(|(f, t)| format!("{}; ", c_field(t, &format!("r_{f}"))))
            .collect();
        c.push_str(&format!("struct rust_{rust} {{ {decl}}};\n"));
        c.push_str(&format!(
            "_Static_assert(sizeof(struct rust_{rust}) <= sizeof({name}), \"size of {name}\");\n"
        ));
        for (f, _) in fields
            .iter()
            .filter(|(f, _)| !["s6_addr", "raw"].contains(f) && !f.starts_with('_'))
        {
            c.push_str(&format!(
                "_Static_assert(offsetof(struct rust_{rust}, r_{f}) == offsetof({name}, {f}) && sizeof(((struct rust_{rust} *)0)->r_{f}) == sizeof((({name} *)0)->{f}), \"{name}.{f}\");\n"
            ));
        }
        structs += 1;
    }
    let src = build_dir.join("rust-abi.c");
    fs::write(&src, c).unwrap();
    run(
        Command::new(llvm_bin.join("clang")).args([
            &format!("--target={}", arch.triple()),
            "-fsyntax-only",
            "-ferror-limit=0",
            "-isystem",
            sysroot_inc.to_str().unwrap(),
            "-I",
            abi_inc.to_str().unwrap(),
            src.to_str().unwrap(),
        ]),
        &format!("{}: not what the C headers say", file.display()),
    );
    eprintln!(
        "[build-sysroot] {}: {constants} constants and {structs} structures are the C headers'",
        file.display()
    );
}

const WRAPPER: &str = "SILICA_RUSTC_WRAPPER";

fn build_rust(
    arch: Arch,
    mlibc_root: &Path,
    ws_root: &Path,
    build_dir: &Path,
) -> (PathBuf, PathBuf) {
    let system_dir = ws_root.join("system");
    let idl_dir = ws_root.join("idl");
    let kernel_dir = ws_root.join("kernel");
    let cargo_target = build_dir.join("rust-target");
    fs::create_dir_all(&cargo_target).unwrap();

    let tc_toml = fs::read_to_string(system_dir.join("rust-toolchain.toml")).unwrap();
    let channel = tc_toml
        .lines()
        .find_map(|l| l.trim().strip_prefix("channel = "))
        .map(|s| s.trim_matches('"').to_string())
        .expect("system/rust-toolchain.toml names no channel");

    let rustc = env::var_os("SILICA_RUSTC")
        .map(PathBuf::from)
        .unwrap_or_else(|| ws_root.join("target/rust-build/host/stage1/bin/rustc"));
    let sysroot = rustc
        .parent()
        .and_then(Path::parent)
        .unwrap()
        .join("freestanding-pic");
    assert!(
        sysroot.is_dir(),
        "{} is missing: build the Rust compiler for Silica first",
        sysroot.display()
    );
    let targets = run_capture(
        Command::new(&rustc).args(["--print", "target-list"]),
        "Silica target list",
    );
    assert!(
        targets.lines().any(|t| t == arch.triple()),
        "missing built-in target {}",
        arch.triple()
    );

    let patch_file = build_dir.join("cargo-patch.toml");
    let patch_toml = format!(
        r#"[patch."https://github.com/project-silica/idl"]
silica-idl-rt = {{ path = "{idl}/rt" }}
silica-idlc = {{ path = "{idl}/idlc" }}

[patch."https://github.com/project-silica/kernel"]
libsys = {{ path = "{kernel}/libsys" }}
silica-abi = {{ path = "{kernel}/abi" }}
silica-accel = {{ path = "{kernel}/accel" }}
silica-formats = {{ path = "{kernel}/formats" }}

[patch."https://github.com/project-silica/system"]
silica-rt = {{ path = "{system}/rt" }}
silica-proc = {{ path = "{system}/proc" }}
silica-protocols = {{ path = "{system}/protocols" }}
silica-net = {{ path = "{system}/net" }}
"#,
        idl = idl_dir.display(),
        kernel = kernel_dir.display(),
        system = system_dir.display(),
    );
    write_if_changed(&patch_file, &patch_toml);

    eprintln!(
        "[build-sysroot] compiling silica-sysdeps ({}, PIC, {})",
        arch.triple(),
        rustc.display()
    );

    let wrapper =
        env::var_os(WRAPPER).unwrap_or_else(|| panic!("{WRAPPER} names no rustc wrapper"));
    let cargo_home = env::var_os("CARGO_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env::var_os("HOME").expect("HOME")).join(".cargo"));
    let paths = [(cargo_home.as_path(), "/cargo"), (ws_root, WORKSHOP)]
        .map(|(dir, name)| format!("{}={name}\n", dir.display()))
        .concat();
    let build = |dir: &str, config: &[&str]| {
        run(
            Command::new("cargo")
                .arg(format!("+{channel}"))
                .env_remove("RUSTUP_TOOLCHAIN")
                .args([
                    "build",
                    "--release",
                    "--offline",
                    "--manifest-path",
                    mlibc_root
                        .join("sysdeps/silica")
                        .join(dir)
                        .join("Cargo.toml")
                        .to_str()
                        .unwrap(),
                    "--target",
                    arch.triple(),
                    "--locked",
                ])
                .args(config)
                .env("CARGO_TARGET_DIR", &cargo_target)
                .env("RUSTC", &rustc)
                .env(
                    "RUSTFLAGS",
                    format!(
                        "--sysroot={} -C relocation-model=pic -C force-frame-pointers=yes",
                        sysroot.display()
                    ),
                )
                .env("RUSTC_WRAPPER", &wrapper)
                .env("SILICA_PATHS", &paths),
            &format!("cargo build sysdeps/silica/{dir}"),
        )
    };
    let made = cargo_target.join(arch.triple()).join("release");
    build("rust", &["--config", patch_file.to_str().unwrap()]);
    build("memory", &[]);
    (
        made.join("libsilica_sysdeps.a"),
        made.join("libsilica_memory.a"),
    )
}

const MEMORY: [&str; 7] = [
    "memcpy", "memmove", "memset", "memcmp", "bcmp", "memchr", "strlen",
];

fn memory_objects(archive: &Path, build_dir: &Path, llvm_bin: &Path) -> (PathBuf, PathBuf) {
    let whole = build_dir.join("silica_memory_whole.o");
    let (libc_o, rtld_o) = (
        build_dir.join("libsilica_memory.o"),
        build_dir.join("rtld_silica_memory.o"),
    );
    let mut link = Command::new(llvm_bin.join("ld.lld"));
    link.arg("-r")
        .args(MEMORY.map(|f| format!("--undefined={f}")))
        .arg(archive)
        .arg("-o")
        .arg(&whole);
    run(&mut link, "ld.lld -r silica-memory");
    let mut keep = Command::new(llvm_bin.join("llvm-objcopy"));
    keep.args(MEMORY.map(|f| format!("--keep-global-symbol={f}")))
        .args(MEMORY.map(|f| format!("--weaken-symbol={f}")))
        .arg(&whole)
        .arg(&libc_o);
    run(&mut keep, "llvm-objcopy silica-memory");
    let mut hide = Command::new(llvm_bin.join("llvm-objcopy"));
    hide.args(MEMORY.map(|f| format!("--set-symbol-visibility={f}=hidden")))
        .arg(&libc_o)
        .arg(&rtld_o);
    run(&mut hide, "llvm-objcopy silica-memory for ld-silica.so");
    (libc_o, rtld_o)
}

fn sysdeps_object(archive: &Path, build_dir: &Path, llvm_bin: &Path) -> PathBuf {
    let whole_o = build_dir.join("silica_sysdeps_whole.o");
    let localized_o = build_dir.join("libsilica_sysdeps.o");

    run(
        Command::new(llvm_bin.join("ld.lld")).args([
            "-r",
            "--unique",
            "--whole-archive",
            archive.to_str().unwrap(),
            "-o",
            whole_o.to_str().unwrap(),
        ]),
        "ld.lld -r silica-sysdeps",
    );

    run(
        Command::new(llvm_bin.join("llvm-objcopy")).args([
            "-w",
            "--remove-section=.text._start",
            "--strip-symbol=silica_main",
            "--keep-global-symbol=__silica_sys_*",
            "--keep-global-symbol=__silica_rt_start",
            "--keep-global-symbol=__silica_rtld_bootstrap",
            whole_o.to_str().unwrap(),
            localized_o.to_str().unwrap(),
        ]),
        "llvm-objcopy localize silica-sysdeps",
    );

    localized_o
}

fn collect_sources(arch: Arch, mlibc_root: &Path) -> (Vec<PathBuf>, Vec<PathBuf>, Vec<PathBuf>) {
    let a = arch.upstream_dir();
    let mut rtld_only = vec![
        PathBuf::from("options/rtld/generic/main.cpp"),
        PathBuf::from("options/rtld/generic/linker.cpp"),
        PathBuf::from(format!("options/rtld/{a}/runtime.S")),
    ];
    let mut libc_cpp_and_s = vec![
        PathBuf::from("options/internal/generic/allocator.cpp"),
        PathBuf::from("options/internal/generic/c-locale-defaults.cpp"),
        PathBuf::from("options/internal/generic/charcode.cpp"),
        PathBuf::from("options/internal/generic/charset.cpp"),
        PathBuf::from("options/internal/generic/ctype.cpp"),
        PathBuf::from("options/internal/generic/debug.cpp"),
        PathBuf::from("options/internal/generic/ensure.cpp"),
        PathBuf::from("options/internal/generic/essential.cpp"),
        PathBuf::from("options/internal/generic/exiting.cpp"),
        PathBuf::from("options/internal/generic/frigg.cpp"),
        PathBuf::from("options/internal/generic/getopt.cpp"),
        PathBuf::from("options/internal/generic/global-config.cpp"),
        PathBuf::from("options/internal/generic/inline-emitter.cpp"),
        PathBuf::from("options/internal/generic/locale.cpp"),
        PathBuf::from("options/internal/generic/locale-defaults.cpp"),
        PathBuf::from("options/internal/generic/sigset.cpp"),
        PathBuf::from("options/internal/generic/strings.cpp"),
        PathBuf::from("options/internal/generic/ubsan.cpp"),
        PathBuf::from("options/internal/generic/threads.cpp"),
        PathBuf::from("options/internal/generic/search.cpp"),
        PathBuf::from("options/internal/generic/stdlib.cpp"),
        PathBuf::from("options/internal/generic/wide.cpp"),
        PathBuf::from("options/internal/gcc/stack_protector.cpp"),
        PathBuf::from("options/internal/gcc/guard-abi.cpp"),
        PathBuf::from("options/internal/gcc-extra/cxxabi.cpp"),
        PathBuf::from(format!("options/internal/{a}/setjmp.S")),
        PathBuf::from(format!("options/internal/{a}/fenv.S")),
        PathBuf::from("options/elf/generic/startup.cpp"),
        PathBuf::from("options/elf/generic/phdr.cpp"),
        PathBuf::from("options/lsb/generic/dso_exit.cpp"),
        PathBuf::from("options/lsb/generic/tls.cpp"),
        PathBuf::from("sysdeps/silica/generic/entry.cpp"),
        PathBuf::from("sysdeps/silica/generic/sysdeps.cpp"),
        PathBuf::from("sysdeps/silica/generic/thread.cpp"),
        PathBuf::from("sysdeps/silica/generic/cpu.cpp"),
    ];
    if arch == Arch::Amd64 {
        libc_cpp_and_s.push(PathBuf::from(format!(
            "options/internal/{a}/assembly-asserts.cpp"
        )));
        libc_cpp_and_s.push(PathBuf::from(format!("options/ansi/{a}/strcmp.cpp")));
    } else if mlibc_root
        .join(format!("options/internal/{a}/assembly-asserts.cpp"))
        .exists()
    {
        libc_cpp_and_s.push(PathBuf::from(format!(
            "options/internal/{a}/assembly-asserts.cpp"
        )));
    }

    let mut c_sources = Vec::new();
    for entry in fs::read_dir(mlibc_root.join("options/ansi/generic")).unwrap() {
        let p = entry.unwrap().path();
        if p.is_file() {
            let rel = p.strip_prefix(mlibc_root).unwrap().to_path_buf();
            match p.extension().and_then(|e| e.to_str()) {
                Some("cpp") => libc_cpp_and_s.push(rel),
                Some("c") => c_sources.push(rel),
                _ => {}
            }
        }
    }
    for entry in fs::read_dir(mlibc_root.join("options/ansi/generic/complex")).unwrap() {
        let p = entry.unwrap().path();
        if p.extension().is_some_and(|e| e == "c") {
            c_sources.push(p.strip_prefix(mlibc_root).unwrap().to_path_buf());
        }
    }
    for entry in fs::read_dir(mlibc_root.join("options/ansi/musl-generic-math")).unwrap() {
        let p = entry.unwrap().path();
        if p.extension().is_some_and(|e| e == "c") {
            c_sources.push(p.strip_prefix(mlibc_root).unwrap().to_path_buf());
        }
    }
    for entry in fs::read_dir(mlibc_root.join("options/posix/generic")).unwrap() {
        let p = entry.unwrap().path();
        if p.extension().is_some_and(|e| e == "cpp")
            && !ABSENT_SOURCES.iter().any(|a| p.ends_with(a))
        {
            libc_cpp_and_s.push(p.strip_prefix(mlibc_root).unwrap().to_path_buf());
        }
    }
    libc_cpp_and_s.push(PathBuf::from("options/glibc/generic/sys-ioctl.cpp"));
    for entry in fs::read_dir(mlibc_root.join("options/posix/musl-generic-regex")).unwrap() {
        let p = entry.unwrap().path();
        if p.extension().is_some_and(|e| e == "c") {
            c_sources.push(p.strip_prefix(mlibc_root).unwrap().to_path_buf());
        }
    }

    let dedup = |v: Vec<PathBuf>| -> Vec<PathBuf> {
        let set: BTreeSet<PathBuf> = v.into_iter().collect();
        set.into_iter().collect()
    };
    rtld_only = dedup(rtld_only);
    libc_cpp_and_s = dedup(libc_cpp_and_s);
    c_sources = dedup(c_sources);
    (rtld_only, libc_cpp_and_s, c_sources)
}

#[derive(Clone)]
struct CompileJob {
    src: PathBuf,
    obj: PathBuf,
    dep: PathBuf,
    is_cpp: bool,
    is_rtld: bool,
    static_mode: bool,
    extra_c_flags: bool,
}

fn compile_jobs(
    arch: Arch,
    ws_root: &Path,
    llvm_bin: &Path,
    jobs: Vec<CompileJob>,
    include_dirs_static: &[PathBuf],
    include_dirs_dynamic: &[PathBuf],
) {
    let queue = Arc::new(Mutex::new(jobs));
    let failed = Arc::new(Mutex::new(Vec::<String>::new()));
    let incs_static = Arc::new(include_dirs_static.to_vec());
    let incs_dynamic = Arc::new(include_dirs_dynamic.to_vec());
    let llvm_bin = Arc::new(llvm_bin.to_path_buf());
    let named = Arc::new(named(ws_root));
    let nthreads = thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(8);

    let mut handles = Vec::new();
    for _ in 0..nthreads {
        let q = Arc::clone(&queue);
        let f = Arc::clone(&failed);
        let is_s = Arc::clone(&incs_static);
        let is_d = Arc::clone(&incs_dynamic);
        let lbin = Arc::clone(&llvm_bin);
        let named = Arc::clone(&named);
        handles.push(thread::spawn(move || {
            loop {
                let job = {
                    let mut guard = q.lock().unwrap();
                    guard.pop()
                };
                let Some(job) = job else { break };
                if !f.lock().unwrap().is_empty() {
                    break;
                }
                let compiler = if job.is_cpp {
                    lbin.join("clang++")
                } else {
                    lbin.join("clang")
                };
                let mut cmd = Command::new(&compiler);
                cmd.args([
                    &format!("--target={}", arch.triple()),
                    arch.march_flag(),
                    &named,
                    "-O2",
                    "-fPIC",
                    "-ffreestanding",
                    "-nostdinc",
                    "-fno-builtin",
                    "-fno-stack-protector",
                    "-fno-omit-frame-pointer",
                    "-D__MLIBC_BUILDING_MLIBC=1",
                    "-Wno-unused-function",
                    "-Wno-unknown-pragmas",
                    "-MD",
                    "-MF",
                    job.dep.to_str().unwrap(),
                ]);
                if arch == Arch::Amd64 {
                    cmd.arg("-DMLIBC_ARCH_HAS_STRCMP=1");
                }
                if job.static_mode {
                    cmd.arg("-DMLIBC_STATIC_BUILD=1");
                }
                if job.is_cpp {
                    cmd.args([
                        "-std=gnu++23",
                        "-nostdinc++",
                        "-fno-rtti",
                        "-fno-exceptions",
                        "-fno-sanitize=function",
                        "-Wno-vla-cxx-extension",
                        "-Wno-extern-c-compat",
                    ]);
                } else if job.src.extension().is_some_and(|e| e == "c") {
                    cmd.args(["-std=gnu11"]);
                    if job.extra_c_flags {
                        cmd.args([
                            "-Wno-unused-parameter",
                            "-Wno-unused-but-set-variable",
                            "-Wno-implicit",
                            "-Wno-parentheses",
                            "-Wno-sign-compare",
                            "-Wno-attributes",
                            "-Wno-implicit-fallthrough",
                            "-Wno-unused-variable",
                        ]);
                    }
                }
                if job.is_rtld {
                    cmd.args([
                        "-DMLIBC_BUILDING_RTLD=1",
                        "-fvisibility=hidden",
                        "-fvisibility-inlines-hidden",
                    ]);
                } else {
                    cmd.arg("-DFRG_HAVE_LIBC=1");
                }
                let incs = if job.static_mode { &is_s } else { &is_d };
                for inc in incs.iter() {
                    cmd.arg("-isystem");
                    cmd.arg(inc);
                }
                cmd.args([
                    "-c",
                    job.src.to_str().unwrap(),
                    "-o",
                    job.obj.to_str().unwrap(),
                ]);
                let made_by = format!("{cmd:?}");
                if depfile_is_fresh(&job.obj, &job.dep, &job.src, &compiler, &made_by) {
                    continue;
                }
                let record = job.obj.with_extension("cmd");
                let _ = fs::remove_file(&record);
                cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
                let out = cmd.output().expect("spawn silica clang");
                if !out.status.success() {
                    let msg = format!(
                        "FAILED {}:\n{}",
                        job.src.display(),
                        String::from_utf8_lossy(&out.stderr)
                    );
                    f.lock().unwrap().push(msg);
                    break;
                }
                fs::write(&record, made_by).expect("record how the object was made");
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    let errs = failed.lock().unwrap();
    if !errs.is_empty() {
        for e in errs.iter() {
            eprintln!("{e}");
        }
        std::process::exit(1);
    }
}

fn build_cxx_runtimes(
    arch: Arch,
    ws_root: &Path,
    llvm_bin: &Path,
    out_sysroot: &Path,
    build_dir: &Path,
) {
    let llvm_src = ws_root.join("llvm-project");
    assert!(
        llvm_src.join("runtimes/CMakeLists.txt").exists(),
        "missing local project-silica/llvm-project checkout at {}",
        llvm_src.display()
    );
    let r_build = build_dir.join("runtimes-build");
    let cmake_mod = llvm_src.join("silica/cmake");
    let flags = format!("{} -O2 -fPIC {}", arch.march_flag(), named(ws_root));
    let jobs = thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(8)
        .to_string();

    eprintln!(
        "[build-sysroot] building libunwind, libc++abi, and libc++ natively for {}",
        arch.triple()
    );
    run(
        Command::new("cmake").args([
            "--fresh",
            "-G",
            "Ninja",
            "-S",
            llvm_src.join("runtimes").to_str().unwrap(),
            "-B",
            r_build.to_str().unwrap(),
            &format!("-DCMAKE_MODULE_PATH={}", cmake_mod.display()),
            "-DCMAKE_SYSTEM_NAME=Silica",
            &format!("-DCMAKE_SYSTEM_PROCESSOR={}", arch.name()),
            "-DCMAKE_EXE_LINKER_FLAGS=--unwindlib=none -nostdlib++",
            "-DLIBUNWIND_HAS_DL_LIB=OFF",
            "-DLIBUNWIND_HAS_PTHREAD_LIB=OFF",
            "-DLIBCXXABI_HAS_DL_LIB=OFF",
            "-DLIBCXXABI_HAS_PTHREAD_LIB=OFF",
            "-DLIBCXX_HAS_PTHREAD_LIB=OFF",
            "-DLIBCXX_HAS_RT_LIB=OFF",
            "-DLIBCXX_HAS_M_LIB=OFF",
            "-DLIBCXX_HAS_ATOMIC_LIB=OFF",
            &format!("-DCMAKE_SYSROOT={}", out_sysroot.display()),
            &format!("-DCMAKE_INSTALL_PREFIX={}", out_sysroot.display()),
            &format!("-DCMAKE_C_COMPILER={}", llvm_bin.join("clang").display()),
            &format!(
                "-DCMAKE_CXX_COMPILER={}",
                llvm_bin.join("clang++").display()
            ),
            &format!("-DCMAKE_ASM_COMPILER={}", llvm_bin.join("clang").display()),
            &format!("-DCMAKE_C_COMPILER_TARGET={}", arch.triple()),
            &format!("-DCMAKE_CXX_COMPILER_TARGET={}", arch.triple()),
            &format!("-DCMAKE_ASM_COMPILER_TARGET={}", arch.triple()),
            &format!("-DCMAKE_AR={}", llvm_bin.join("llvm-ar").display()),
            &format!("-DCMAKE_RANLIB={}", llvm_bin.join("llvm-ranlib").display()),
            &format!("-DCMAKE_NM={}", llvm_bin.join("llvm-nm").display()),
            &format!("-DCMAKE_C_FLAGS={flags}"),
            &format!("-DCMAKE_CXX_FLAGS={flags}"),
            &format!("-DCMAKE_ASM_FLAGS={flags}"),
            "-DLLVM_ENABLE_RUNTIMES=libunwind;libcxxabi;libcxx",
            "-DLLVM_INCLUDE_TESTS=OFF",
            "-DLIBUNWIND_ENABLE_SHARED=ON",
            "-DLIBUNWIND_ENABLE_STATIC=ON",
            "-DLIBUNWIND_USE_COMPILER_RT=ON",
            "-DLIBUNWIND_IS_BAREMETAL=OFF",
            "-DLIBUNWIND_ENABLE_THREADS=ON",
            "-DLIBCXXABI_ENABLE_SHARED=ON",
            "-DLIBCXXABI_ENABLE_STATIC=ON",
            "-DLIBCXXABI_USE_LLVM_UNWINDER=ON",
            "-DLIBCXXABI_USE_COMPILER_RT=ON",
            "-DLIBCXXABI_ENABLE_THREADS=ON",
            "-DLIBCXXABI_HAS_PTHREAD_API=ON",
            "-DLIBCXXABI_ENABLE_EXCEPTIONS=ON",
            "-DLIBCXX_ENABLE_SHARED=ON",
            "-DLIBCXX_ENABLE_STATIC=ON",
            "-DLIBCXX_USE_COMPILER_RT=ON",
            "-DLIBCXX_ENABLE_THREADS=ON",
            "-DLIBCXX_HAS_PTHREAD_API=ON",
            "-DLIBCXX_ENABLE_EXCEPTIONS=ON",
            "-DLIBCXX_ENABLE_RTTI=ON",
            "-DLIBCXX_ENABLE_FILESYSTEM=ON",
            "-DLIBCXX_ENABLE_LOCALIZATION=ON",
            "-DLIBCXX_ENABLE_MONOTONIC_CLOCK=ON",
            "-DLIBCXX_CXX_ABI=libcxxabi",
            "-DLIBCXX_ENABLE_ABI_LINKER_SCRIPT=OFF",
            "-DLIBCXX_INCLUDE_BENCHMARKS=OFF",
            "-DLIBCXX_INCLUDE_TESTS=OFF",
            "-DLIBCXXABI_INCLUDE_TESTS=OFF",
            "-DLIBUNWIND_INCLUDE_TESTS=OFF",
        ]),
        "cmake configure llvm runtimes",
    );
    run(
        Command::new("ninja").args([
            "-C",
            r_build.to_str().unwrap(),
            "-j",
            &jobs,
            "unwind",
            "cxxabi",
            "cxx",
        ]),
        "ninja build llvm runtimes",
    );
    run(
        Command::new("ninja").args([
            "-C",
            r_build.to_str().unwrap(),
            "install-unwind",
            "install-cxxabi",
            "install-cxx",
        ]),
        "ninja install llvm runtimes",
    );
}

fn main() {
    let mut with_cxx = true;
    let mut headers_only = false;
    let mut check_abi = Vec::new();
    let mut arch = Arch::Amd64;
    let mut positional = Vec::new();
    let mut it = env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--with-cxx" => with_cxx = true,
            "--no-cxx" => with_cxx = false,
            "--headers-only" => headers_only = true,
            "--check-abi" => check_abi.push(PathBuf::from(
                it.next().expect("--check-abi requires a Rust file"),
            )),
            "--arch" => {
                let v = it.next().expect("--arch requires amd64 or aarch64");
                arch = Arch::from_str(&v);
            }
            _ => positional.push(arg),
        }
    }

    let mlibc_root = env::var_os("SILICA_WS")
        .map(|ws| PathBuf::from(ws).join("mlibc"))
        .unwrap_or_else(|| env::current_dir().unwrap());
    let ws_root = mlibc_root.parent().expect("workshop root").to_path_buf();
    let llvm_bin = env::var("SILICA_LLVM_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|_| ws_root.join("target/llvm-silica/bin"));
    assert!(
        llvm_bin.join("clang").exists(),
        "missing Silica Clang at {} (build project-silica/llvm-project first)",
        llvm_bin.display()
    );

    let out_sysroot = positional
        .first()
        .map(PathBuf::from)
        .unwrap_or_else(|| ws_root.join(format!("target/sysroot-{}", arch.triple())));
    let build_dir = positional
        .get(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| ws_root.join(format!("target/mlibc-build-{}", arch.triple())));

    fs::create_dir_all(&build_dir).unwrap();
    let sysroot_inc = out_sysroot.join("include");
    let sysroot_lib = out_sysroot.join("lib");
    fs::create_dir_all(&sysroot_inc).unwrap();
    fs::create_dir_all(&sysroot_lib).unwrap();

    let sub_dir = mlibc_root.join("third_party");
    for req in [
        "frigg",
        "freestnd-c-hdrs",
        "freestnd-cxx-hdrs",
        "libsmarter",
    ] {
        assert!(
            sub_dir.join(req).is_dir(),
            "missing vendored mlibc/third_party/{req}"
        );
    }

    let gen_static = build_dir.join("gen-static");
    let gen_dynamic = build_dir.join("gen-dynamic");
    check_header_tree(&sysroot_inc).expect("check existing sysroot headers");
    write_configs(&gen_static, &gen_dynamic, &sysroot_inc);
    install_headers(&mlibc_root, &sysroot_inc);

    check_abi.push(mlibc_root.join("crates/libc/src/silica.rs"));
    for file in &check_abi {
        check_rust_abi(
            arch,
            file,
            &llvm_bin,
            &sysroot_inc,
            &mlibc_root.join("sysdeps/silica/include"),
            &build_dir,
        );
    }

    if headers_only {
        eprintln!(
            "[build-sysroot] {} headers ready at {}",
            arch.triple(),
            sysroot_inc.display()
        );
        return;
    }

    let (sysdeps_a, memory_a) = build_rust(arch, &mlibc_root, &ws_root, &build_dir);
    let silica_sysdeps_o = sysdeps_object(&sysdeps_a, &build_dir, &llvm_bin);
    let (memory_o, rtld_memory_o) = memory_objects(&memory_a, &build_dir, &llvm_bin);

    let clang_res = run_capture(
        Command::new(llvm_bin.join("clang")).arg("-print-resource-dir"),
        "clang -print-resource-dir",
    );
    let make_includes = |gen_dir: &Path| -> Vec<PathBuf> {
        let a = arch.upstream_dir();
        vec![
            gen_dir.to_path_buf(),
            mlibc_root.join("sysdeps/silica/include"),
            mlibc_root.join("sysdeps/generic-helpers/include"),
            mlibc_root.join("options/internal/include"),
            mlibc_root.join(format!("options/internal/{a}-include")),
            mlibc_root.join("options/rtld/include"),
            mlibc_root.join(format!("options/rtld/{a}")),
            mlibc_root.join("options/ansi/include"),
            mlibc_root.join("options/posix/include"),
            mlibc_root.join("options/elf/include"),
            mlibc_root.join("options/lsb/include"),
            sub_dir.join("frigg/include"),
            sub_dir.join("libsmarter/include"),
            sub_dir.join(format!("freestnd-cxx-hdrs/{a}/include")),
            PathBuf::from(&clang_res).join("include"),
            sub_dir.join(format!("freestnd-c-hdrs/{a}/include")),
        ]
    };
    let incs_static = make_includes(&gen_static);
    let incs_dynamic = make_includes(&gen_dynamic);

    let obj_dir = build_dir.join("objs");
    fs::create_dir_all(&obj_dir).unwrap();

    let (rtld_only, libc_cpp_and_s, c_sources) = collect_sources(arch, &mlibc_root);
    let make_obj = |prefix: &str, rel: &Path| -> (PathBuf, PathBuf) {
        let flat = rel.to_str().unwrap().replace('/', "_");
        (
            obj_dir.join(format!("{prefix}_{flat}.o")),
            obj_dir.join(format!("{prefix}_{flat}.d")),
        )
    };

    let mut jobs = Vec::new();
    let mut static_objs = Vec::new();
    let mut dynamic_libc_objs = Vec::new();
    let mut dynamic_rtld_objs = Vec::new();

    for rel in &rtld_only {
        let is_cpp = rel.extension().is_some_and(|e| e == "cpp");
        let (obj, dep) = make_obj("rtld_s", rel);
        static_objs.push(obj.clone());
        jobs.push(CompileJob {
            src: mlibc_root.join(rel),
            obj,
            dep,
            is_cpp,
            is_rtld: true,
            static_mode: true,
            extra_c_flags: false,
        });
    }
    let mut dyn_rtld_srcs = rtld_only.clone();
    dyn_rtld_srcs.push(PathBuf::from(format!(
        "sysdeps/silica/{}/rtld_entry.S",
        arch.name()
    )));
    dyn_rtld_srcs.push(PathBuf::from("options/internal/gcc/stack_protector.cpp"));
    dyn_rtld_srcs.push(PathBuf::from("options/internal/gcc/guard-abi.cpp"));
    dyn_rtld_srcs.push(PathBuf::from("options/internal/generic/allocator.cpp"));
    dyn_rtld_srcs.push(PathBuf::from("options/internal/generic/debug.cpp"));
    dyn_rtld_srcs.push(PathBuf::from("sysdeps/silica/generic/cpu.cpp"));
    dyn_rtld_srcs.push(PathBuf::from("options/internal/generic/ensure.cpp"));
    dyn_rtld_srcs.push(PathBuf::from("options/internal/generic/essential.cpp"));
    dyn_rtld_srcs.push(PathBuf::from("options/internal/generic/frigg.cpp"));
    dyn_rtld_srcs.push(PathBuf::from("options/internal/generic/inline-emitter.cpp"));
    dyn_rtld_srcs.push(PathBuf::from("sysdeps/silica/generic/sysdeps.cpp"));
    for rel in &dyn_rtld_srcs {
        let is_cpp = rel.extension().is_some_and(|e| e == "cpp");
        let (obj, dep) = make_obj("rtld_d", rel);
        dynamic_rtld_objs.push(obj.clone());
        jobs.push(CompileJob {
            src: mlibc_root.join(rel),
            obj,
            dep,
            is_cpp,
            is_rtld: true,
            static_mode: false,
            extra_c_flags: false,
        });
    }
    for rel in &libc_cpp_and_s {
        let is_cpp = rel.extension().is_some_and(|e| e == "cpp");
        let (obj_s, dep_s) = make_obj("libc_s", rel);
        static_objs.push(obj_s.clone());
        jobs.push(CompileJob {
            src: mlibc_root.join(rel),
            obj: obj_s,
            dep: dep_s,
            is_cpp,
            is_rtld: false,
            static_mode: true,
            extra_c_flags: false,
        });

        let (obj_d, dep_d) = make_obj("libc_d", rel);
        dynamic_libc_objs.push(obj_d.clone());
        jobs.push(CompileJob {
            src: mlibc_root.join(rel),
            obj: obj_d,
            dep: dep_d,
            is_cpp,
            is_rtld: false,
            static_mode: false,
            extra_c_flags: false,
        });
    }
    for rel in &c_sources {
        let (obj, dep) = make_obj("c", rel);
        static_objs.push(obj.clone());
        dynamic_libc_objs.push(obj.clone());
        jobs.push(CompileJob {
            src: mlibc_root.join(rel),
            obj,
            dep,
            is_cpp: false,
            is_rtld: false,
            static_mode: false,
            extra_c_flags: true,
        });
    }

    eprintln!(
        "[build-sysroot] compiling {} mlibc translation units ({})",
        jobs.len(),
        arch.triple()
    );
    compile_jobs(arch, &ws_root, &llvm_bin, jobs, &incs_static, &incs_dynamic);

    let libc_a = sysroot_lib.join("libc.a");
    let _ = fs::remove_file(&libc_a);
    let mut ar = Command::new(llvm_bin.join("llvm-ar"));
    ar.arg("rcsD")
        .arg(&libc_a)
        .arg(&silica_sysdeps_o)
        .arg(&memory_o);
    for o in &static_objs {
        ar.arg(o);
    }
    run(&mut ar, "llvm-ar rcsD libc.a");

    let ld_so = sysroot_lib.join("ld-silica.so");
    let builtins = PathBuf::from(&clang_res)
        .join("lib")
        .join(arch.triple())
        .join("libclang_rt.builtins.a");
    assert!(
        builtins.exists(),
        "missing compiler runtime {} (build compiler-rt for Silica first)",
        builtins.display()
    );
    let mut ld_cmd = Command::new(llvm_bin.join("ld.lld"));
    ld_cmd.args([
        "-shared",
        "-Bsymbolic",
        "-z",
        "defs",
        "-z",
        "now",
        "-z",
        "max-page-size=4096",
        "-z",
        "separate-loadable-segments",
        "-soname",
        "ld-silica.so",
        "-e",
        "_start",
        "-o",
        ld_so.to_str().unwrap(),
        silica_sysdeps_o.to_str().unwrap(),
    ]);
    ld_cmd.arg(&rtld_memory_o).args(&dynamic_rtld_objs);
    ld_cmd.arg(&builtins);
    run(&mut ld_cmd, "ld.lld ld-silica.so");

    let libc_so = sysroot_lib.join("libc.so");
    let mut libc_so_cmd = Command::new(llvm_bin.join("ld.lld"));
    libc_so_cmd.args([
        "-shared",
        "-z",
        "now",
        "-z",
        "max-page-size=4096",
        "-z",
        "separate-loadable-segments",
        "-soname",
        "libc.so",
        "-z",
        "defs",
        "-o",
        libc_so.to_str().unwrap(),
    ]);
    libc_so_cmd.arg(&memory_o).args(&dynamic_libc_objs);
    libc_so_cmd.arg(&ld_so);
    libc_so_cmd.arg(&builtins);
    run(&mut libc_so_cmd, "ld.lld libc.so");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&libc_a, fs::Permissions::from_mode(0o644));
        let _ = fs::set_permissions(&ld_so, fs::Permissions::from_mode(0o755));
        let _ = fs::set_permissions(&libc_so, fs::Permissions::from_mode(0o755));
    }
    check_declared(
        arch,
        &llvm_bin,
        &sysroot_inc,
        &[&libc_so, &ld_so],
        &build_dir,
    );

    for crt in ["crt1", "Scrt1", "rcrt1", "crti", "crtn"] {
        let src = mlibc_root.join(format!("sysdeps/silica/{}/{crt}.S", arch.name()));
        let dst = sysroot_lib.join(format!("{crt}.o"));
        run(
            Command::new(llvm_bin.join("clang")).args([
                &format!("--target={}", arch.triple()),
                arch.march_flag(),
                "-fPIC",
                "-c",
                src.to_str().unwrap(),
                "-o",
                dst.to_str().unwrap(),
            ]),
            crt,
        );
    }

    for stale in [
        "libm.a",
        "libpthread.a",
        "librt.a",
        "libdl.a",
        "libutil.a",
        "libresolv.a",
        "libssp.a",
        "libssp_nonshared.a",
        "libstdc++.a",
        "crt0.o",
    ] {
        let p = sysroot_lib.join(stale);
        if p.exists() {
            let _ = fs::remove_file(p);
        }
    }

    if with_cxx {
        build_cxx_runtimes(arch, &ws_root, &llvm_bin, &out_sysroot, &build_dir);
    }

    #[cfg(unix)]
    install_sysroot_link(&llvm_bin, arch, &out_sysroot)
        .expect("install Clang's default Silica sysroot");

    eprintln!(
        "[build-sysroot] SUCCESS: native {} sysroot ready at {}",
        arch.triple(),
        out_sysroot.display()
    );
}

#[cfg(unix)]
fn install_sysroot_link(llvm_bin: &Path, arch: Arch, out_sysroot: &Path) -> std::io::Result<()> {
    use std::io::{Error, ErrorKind};
    use std::os::unix::fs::symlink;

    let dir = llvm_bin
        .canonicalize()?
        .parent()
        .ok_or(ErrorKind::InvalidInput)?
        .join("sysroot");
    fs::create_dir_all(&dir)?;
    if !dir.symlink_metadata()?.is_dir() {
        return Err(Error::other(format!(
            "{} is not a real directory",
            dir.display()
        )));
    }

    let root = out_sysroot.canonicalize()?;
    let mut base = dir.as_path();
    let mut target = PathBuf::new();
    while !root.starts_with(base) {
        base = base.parent().ok_or(ErrorKind::InvalidInput)?;
        target.push("..");
    }
    target.push(root.strip_prefix(base).unwrap());
    let link = dir.join(arch.triple());
    match fs::read_link(&link) {
        Ok(old) if old == target => return Ok(()),
        Ok(_) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => return symlink(target, link),
        Err(e) => return Err(e),
    }
    let next = dir.join(format!(".{}.{}", arch.triple(), std::process::id()));
    symlink(target, &next)?;
    if let Err(e) = fs::rename(&next, &link) {
        let _ = fs::remove_file(next);
        return Err(e);
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn an_object_made_by_another_command_is_made_again() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = env::temp_dir().join(format!("mlibc-made-by-{}", std::process::id()));
        fs::create_dir(&tmp).unwrap();
        let clang = tmp.join("clang");
        fs::write(
            &clang,
            "#!/bin/sh\necho made >>\"$(dirname \"$0\")/runs\"\nwhile [ $# -gt 0 ]; do case $1 in\n\
             -MF) dep=$2;; -c) src=$2;; -o) obj=$2;; esac; shift; done\necho \"$obj: $src\" >\"$dep\"\n: >\"$obj\"\n",
        )
        .unwrap();
        fs::set_permissions(&clang, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(tmp.join("a.c"), "").unwrap();
        let runs = |ws: &str| {
            let job = CompileJob {
                src: tmp.join("a.c"),
                obj: tmp.join("a.o"),
                dep: tmp.join("a.d"),
                is_cpp: false,
                is_rtld: false,
                static_mode: false,
                extra_c_flags: false,
            };
            compile_jobs(Arch::Amd64, Path::new(ws), &tmp, vec![job], &[], &[]);
            fs::read_to_string(tmp.join("runs"))
                .unwrap()
                .lines()
                .count()
        };
        assert_eq!(runs("/one"), 1);
        assert_eq!(runs("/one"), 1, "nothing changed");
        assert_eq!(runs("/two"), 2, "a flag did");
        assert_eq!(runs("/two"), 2);
        let later = std::time::SystemTime::now() + std::time::Duration::from_secs(60);
        fs::File::open(&clang).unwrap().set_modified(later).unwrap();
        assert_eq!(runs("/two"), 3, "the compiler did");
        fs::remove_dir_all(tmp).unwrap();
    }

    #[test]
    fn clang_finds_both_sysroots_after_the_sdk_moves() {
        let tmp = env::temp_dir().join(format!("mlibc-relocate-{}", std::process::id()));
        fs::create_dir(&tmp).unwrap();
        let bin = Path::new("compiler/prefix/bin");
        let mut root = tmp.join("original");
        fs::create_dir_all(root.join(bin)).unwrap();
        for arch in [Arch::Amd64, Arch::Aarch64] {
            let sysroot = root.join("runtime").join(arch.triple());
            fs::create_dir_all(&sysroot).unwrap();
            fs::write(sysroot.join("identity"), arch.triple()).unwrap();
            let dir = root.join("compiler/prefix/sysroot");
            fs::create_dir_all(&dir).unwrap();
            symlink(&sysroot, dir.join(arch.triple())).unwrap();
            install_sysroot_link(&root.join(bin), arch, &sysroot).unwrap();
            install_sysroot_link(&root.join(bin), arch, &sysroot).unwrap();
        }
        fs::rename(&root, tmp.join("moved")).unwrap();
        root = tmp.join("moved");
        for arch in [Arch::Amd64, Arch::Aarch64] {
            let link = root.join("compiler/prefix/sysroot").join(arch.triple());
            assert!(fs::read_link(&link).unwrap().is_relative());
            assert_eq!(
                fs::read_to_string(link.join("identity")).unwrap(),
                arch.triple()
            );
        }
        fs::remove_dir_all(tmp).unwrap();
    }

    #[test]
    fn installing_a_sysroot_preserves_unrelated_files() {
        let tmp = env::temp_dir().join(format!("mlibc-preserve-{}", std::process::id()));
        fs::create_dir(&tmp).unwrap();
        let triple = Arch::Amd64.triple();
        let bin = tmp.join("bin");
        let dir = tmp.join("sysroot");
        let runtime = tmp.join("runtime");
        for path in [&bin, &dir, &runtime] {
            fs::create_dir(path).unwrap();
        }
        let link = dir.join(triple);
        fs::write(&link, "keep").unwrap();
        assert!(install_sysroot_link(&bin, Arch::Amd64, &runtime).is_err());
        assert_eq!(fs::read_to_string(&link).unwrap(), "keep");
        fs::rename(&dir, tmp.join("outside")).unwrap();
        symlink(tmp.join("outside"), &dir).unwrap();
        assert!(install_sysroot_link(&bin, Arch::Amd64, &runtime).is_err());
        assert_eq!(fs::read_to_string(&link).unwrap(), "keep");
        fs::remove_dir_all(tmp).unwrap();
    }

    #[test]
    fn stale_include_link_cannot_delete_other_files() {
        let root = env::temp_dir().join(format!("mlibc-sweep-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let include = root.join("include");
        let outside = root.join("outside");
        fs::create_dir(&include).unwrap();
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("keep.h"), "owned elsewhere").unwrap();
        symlink(&outside, include.join("stale")).unwrap();
        assert!(check_header_tree(&include).is_err());
        assert!(check_header_tree(&include.join("stale")).is_err());
        sweep_headers(&include, &include, &BTreeSet::new());
        check_header_tree(&include).unwrap();
        fs::hard_link(outside.join("keep.h"), include.join("mlibc-config.h")).unwrap();
        assert!(check_header_tree(&include).is_err());
        let kept = fs::read_to_string(outside.join("keep.h")).ok();
        let removed = include.join("stale").symlink_metadata().is_err();
        fs::remove_dir_all(&root).unwrap();
        assert_eq!(kept.as_deref(), Some("owned elsewhere"));
        assert!(removed);
    }
}
