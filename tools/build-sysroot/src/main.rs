use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;

struct Subproject {
    name: &'static str,
    url: &'static str,
    rev: &'static str,
}

const SUBPROJECTS: &[Subproject] = &[
    Subproject {
        name: "frigg",
        url: "https://github.com/managarm/frigg.git",
        rev: "b0dbea66bc19f7c5546f0039a3be842feb02678c",
    },
    Subproject {
        name: "freestnd-c-hdrs",
        url: "https://github.com/osdev0/freestnd-c-hdrs.git",
        rev: "d33711241b46ecb8f2ad33927fcefdcb3ac0162e",
    },
    Subproject {
        name: "freestnd-cxx-hdrs",
        url: "https://github.com/osdev0/freestnd-cxx-hdrs.git",
        rev: "a6b351e0ab3e74e5789b01fa1447e4cd62373da7",
    },
    Subproject {
        name: "libsmarter",
        url: "https://github.com/managarm/libsmarter.git",
        rev: "f7d061bc37d485418344452c7ceb28d5df3ba85d",
    },
];

fn run(cmd: &mut Command, label: &str) {
    let status = cmd.status().unwrap_or_else(|e| panic!("{label}: failed to spawn: {e}"));
    if !status.success() {
        panic!("{label}: failed with status {status}");
    }
}

fn run_capture(cmd: &mut Command, label: &str) -> String {
    let out = cmd.output().unwrap_or_else(|e| panic!("{label}: failed to spawn: {e}"));
    if !out.status.success() {
        panic!("{label}: failed ({}): {}", out.status, String::from_utf8_lossy(&out.stderr));
    }
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn ensure_subprojects(sub_dir: &Path) {
    fs::create_dir_all(sub_dir).unwrap();
    for sp in SUBPROJECTS {
        let dest = sub_dir.join(sp.name);
        if dest.join(".git").exists() {
            let head = run_capture(Command::new("git").args(["-C", dest.to_str().unwrap(), "rev-parse", "HEAD"]), sp.name);
            if head == sp.rev {
                continue;
            }
        }
        if dest.exists() {
            fs::remove_dir_all(&dest).unwrap();
        }
        eprintln!("[build-sysroot] fetching {} @ {}", sp.name, &sp.rev[..12]);
        run(Command::new("git").args(["clone", "--quiet", sp.url, dest.to_str().unwrap()]), sp.name);
        run(Command::new("git").args(["-C", dest.to_str().unwrap(), "checkout", "--quiet", sp.rev]), sp.name);
    }
}

fn copy_tree_headers(src: &Path, dst: &Path) {
    if !src.exists() {
        return;
    }
    fs::create_dir_all(dst).unwrap();
    for entry in fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        let target = dst.join(entry.file_name());
        let meta = fs::metadata(&path).unwrap();
        if meta.is_dir() {
            copy_tree_headers(&path, &target);
        } else if path.extension().is_some_and(|e| e == "h") {
            fs::copy(&path, &target).unwrap();
        }
    }
}

fn write_configs(gen_dir: &Path, sysroot_inc: &Path) {
    fs::create_dir_all(gen_dir).unwrap();
    fs::create_dir_all(sysroot_inc).unwrap();

    let internal_cfg = r#"#pragma once
#define MLIBC_SYSTEM_NAME "silica"
#define MLIBC_DEFAULT_LIBRARY_PATHS "/lib"
#define MLIBC_NUM_DEFAULT_LIBRARY_PATHS 1
#define MLIBC_MAP_DSO_SEGMENTS 0
#define MLIBC_MMAP_ALLOCATE_DSO 0
#define MLIBC_MAP_FILE_WINDOWS 0
#define MLIBC_STATIC_BUILD 1
#define MLIBC_DEBUG_ALLOCATOR 0
#define MLIBC_IFUNCS_SUPPORTED 0
"#;
    fs::write(gen_dir.join("internal-config.h"), internal_cfg).unwrap();

    let template = fs::read_to_string("mlibc-config.h.in").expect("read mlibc-config.h.in");
    let replacements = [
        ("#mesondefine __MLIBC_BSD_OPTION", "#define __MLIBC_BSD_OPTION 0"),
        ("#mesondefine __MLIBC_BSD_PROCDESC_OPTION", "#define __MLIBC_BSD_PROCDESC_OPTION 0"),
        ("#mesondefine __MLIBC_LINUX_EPOLL_OPTION", "#define __MLIBC_LINUX_EPOLL_OPTION 0"),
        ("#mesondefine __MLIBC_LINUX_TIMERFD_OPTION", "#define __MLIBC_LINUX_TIMERFD_OPTION 0"),
        ("#mesondefine __MLIBC_LINUX_SIGNALFD_OPTION", "#define __MLIBC_LINUX_SIGNALFD_OPTION 0"),
        ("#mesondefine __MLIBC_LINUX_EVENTFD_OPTION", "#define __MLIBC_LINUX_EVENTFD_OPTION 0"),
        ("#mesondefine __MLIBC_LINUX_REBOOT_OPTION", "#define __MLIBC_LINUX_REBOOT_OPTION 0"),
        ("#mesondefine __MLIBC_POSIX_OPTION", "#define __MLIBC_POSIX_OPTION 1"),
        ("#mesondefine __MLIBC_LINUX_OPTION", "#define __MLIBC_LINUX_OPTION 0"),
        ("#mesondefine __MLIBC_GLIBC_OPTION", "#define __MLIBC_GLIBC_OPTION 0"),
        ("#mesondefine __MLIBC_LINUX_WRAPPERS_OPTION", "#define __MLIBC_LINUX_WRAPPERS_OPTION 0"),
        ("#mesondefine __MLIBC_SYSDEP_HAS_BITS_SYSCALL_H", "#define __MLIBC_SYSDEP_HAS_BITS_SYSCALL_H 0"),
    ];
    let mut cfg = template;
    for (k, v) in replacements {
        cfg = cfg.replace(k, v);
    }
    fs::write(gen_dir.join("mlibc-config.h"), &cfg).unwrap();
    fs::write(sysroot_inc.join("mlibc-config.h"), &cfg).unwrap();
}

fn install_headers(mlibc_root: &Path, sysroot_inc: &Path) {
    // Install internal public headers (`stdint.h` and `bits/*`).
    fs::create_dir_all(sysroot_inc.join("bits")).unwrap();
    fs::copy(mlibc_root.join("options/internal/include/stdint.h"), sysroot_inc.join("stdint.h")).unwrap();
    copy_tree_headers(&mlibc_root.join("options/internal/include/bits"), &sysroot_inc.join("bits"));

    // ANSI, POSIX, ELF, LSB headers.
    copy_tree_headers(&mlibc_root.join("options/ansi/include"), sysroot_inc);
    copy_tree_headers(&mlibc_root.join("options/posix/include"), sysroot_inc);
    copy_tree_headers(&mlibc_root.join("options/elf/include"), sysroot_inc);
    copy_tree_headers(&mlibc_root.join("options/lsb/include"), sysroot_inc);

    // Silica abi-bits headers (following symlinks via fs::copy).
    copy_tree_headers(&mlibc_root.join("sysdeps/silica/include/abi-bits"), &sysroot_inc.join("abi-bits"));

    // Expose sys/ioctl.h for FIONBIO (strictly socket-only in silica-sysdeps) and sys/random.h for getentropy/getrandom.
    fs::create_dir_all(sysroot_inc.join("sys")).unwrap();
    fs::copy(mlibc_root.join("options/glibc/include/sys/ioctl.h"), sysroot_inc.join("sys/ioctl.h")).unwrap();
    fs::copy(mlibc_root.join("sysdeps/silica/include/sys/random.h"), sysroot_inc.join("sys/random.h")).unwrap();
}

fn build_rust_sysdeps(mlibc_root: &Path, ws_root: &Path, build_dir: &Path) -> PathBuf {
    let rust_dir = mlibc_root.join("sysdeps/silica/rust");
    let system_dir = ws_root.join("system");
    let idl_dir = ws_root.join("idl");
    let kernel_dir = ws_root.join("kernel");
    let target_spec = kernel_dir.join("targets/x86_64-silica-user.json");
    let cargo_target = build_dir.join("rust-target");
    fs::create_dir_all(&cargo_target).unwrap();

    // Read toolchain channel from system/rust-toolchain.toml
    let tc_toml = fs::read_to_string(system_dir.join("rust-toolchain.toml")).unwrap();
    let channel = tc_toml
        .lines()
        .find_map(|l| l.trim().strip_prefix("channel = "))
        .map(|s| s.trim_matches('"').to_string())
        .unwrap_or_else(|| "nightly-2026-11-11".to_string());

    // Locate the pinned Silica nightly sysroot & rust-lld/rust-objcopy.
    let rustc_sysroot = run_capture(
        Command::new("rustc")
            .arg(format!("+{channel}"))
            .args(["--print", "sysroot"])
            .env_remove("RUSTUP_TOOLCHAIN")
            .current_dir(&system_dir),
        "rustc --print sysroot",
    );
    let rustc_vv = run_capture(
        Command::new("rustc")
            .arg(format!("+{channel}"))
            .arg("-vV")
            .env_remove("RUSTUP_TOOLCHAIN")
            .current_dir(&system_dir),
        "rustc -vV",
    );
    let host_triple = rustc_vv
        .lines()
        .find_map(|l| l.strip_prefix("host: "))
        .expect("host triple")
        .to_string();
    let rust_bin = PathBuf::from(&rustc_sysroot).join("lib/rustlib").join(&host_triple).join("bin");

    // Generate a Cargo patch config pointing project-silica git URLs to local workshop checkouts.
    let patch_file = build_dir.join("cargo-patch.toml");
    let patch_toml = format!(
        r#"[patch."https://github.com/project-silica/idl"]
silica-idl-rt = {{ path = "{idl}/rt" }}
silica-idlc = {{ path = "{idl}/idlc" }}

[patch."https://github.com/project-silica/kernel"]
libsys = {{ path = "{kernel}/libsys" }}
silica-abi = {{ path = "{kernel}/abi" }}
silica-formats = {{ path = "{kernel}/formats" }}

[patch."https://github.com/project-silica/system"]
silica-rt = {{ path = "{system}/rt" }}
silica-proc = {{ path = "{system}/proc" }}
silica-protocols = {{ path = "{system}/protocols" }}
silica-net = {{ path = "{system}/net" }}
silica-inet = {{ path = "{system}/inet" }}
"#,
        idl = idl_dir.display(),
        kernel = kernel_dir.display(),
        system = system_dir.display(),
    );
    fs::write(&patch_file, patch_toml).unwrap();

    // Merge sysroot vendor + system vendor for offline builds.
    let sysroot_vendor = PathBuf::from(&rustc_sysroot).join("lib/rustlib/src/rust/library/vendor");
    let merged_vendor = build_dir.join("merged-vendor");
    if merged_vendor.exists() {
        fs::remove_dir_all(&merged_vendor).unwrap();
    }
    fs::create_dir_all(&merged_vendor).unwrap();
    for (prefix, dir) in [("sys", &sysroot_vendor), ("usr", &system_dir.join("vendor"))] {
        if let Ok(rd) = fs::read_dir(dir) {
            for ent in rd.flatten() {
                let p = ent.path();
                if p.join(".cargo-checksum.json").exists() {
                    let link = merged_vendor.join(format!("{prefix}-{}", ent.file_name().to_string_lossy()));
                    let _ = fs::remove_file(&link);
                    #[cfg(unix)]
                    std::os::unix::fs::symlink(&p, &link).unwrap();
                }
            }
        }
    }

    eprintln!("[build-sysroot] compiling silica-sysdeps (Rust no_std, +{channel})");

    run(
        Command::new("cargo")
            .arg(format!("+{channel}"))
            .env_remove("RUSTUP_TOOLCHAIN")
            .args([
                "build",
                "--release",
                "--offline",
                "--manifest-path",
                rust_dir.join("Cargo.toml").to_str().unwrap(),
                "--target",
                target_spec.to_str().unwrap(),
                "-Zjson-target-spec",
                "-Zbuild-std=core,alloc,compiler_builtins",
                "-Zbuild-std-features=compiler-builtins-mem",
                "--config",
                patch_file.to_str().unwrap(),
                "--config",
                "source.crates-io.replace-with=\"vendored-sources\"",
                "--config",
                &format!("source.vendored-sources.directory=\"{}\"", merged_vendor.display()),
            ])
            .env("CARGO_TARGET_DIR", &cargo_target)
            .env_remove("RUSTC_WRAPPER"),
        "cargo build silica-sysdeps",
    );

    let archive = cargo_target.join("x86_64-silica-user/release/libsilica_sysdeps.a");
    let whole_o = build_dir.join("silica_sysdeps_whole.o");
    let localized_o = build_dir.join("libsilica_sysdeps.o");

    run(
        Command::new(rust_bin.join("rust-lld")).args([
            "-flavor",
            "gnu",
            "-r",
            "--whole-archive",
            archive.to_str().unwrap(),
            "-o",
            whole_o.to_str().unwrap(),
        ]),
        "rust-lld -r silica-sysdeps",
    );

    let ld_lib = match env::var("LD_LIBRARY_PATH") {
        Ok(v) if !v.is_empty() => format!("{rustc_sysroot}/lib:{v}"),
        _ => format!("{rustc_sysroot}/lib"),
    };
    run(
        Command::new(rust_bin.join("rust-objcopy"))
            .args([
                "-w",
                "--keep-global-symbol=__silica_sys_*",
                "--keep-global-symbol=_start",
                whole_o.to_str().unwrap(),
                localized_o.to_str().unwrap(),
            ])
            .env("LD_LIBRARY_PATH", ld_lib),
        "rust-objcopy localize silica-sysdeps",
    );

    localized_o
}

fn collect_meson_sources(mlibc_root: &Path) -> (Vec<PathBuf>, Vec<PathBuf>, Vec<PathBuf>) {
    let mut rtld_only = vec![
        PathBuf::from("options/rtld/generic/main.cpp"),
        PathBuf::from("options/rtld/generic/linker.cpp"),
        PathBuf::from("options/rtld/x86_64/runtime.S"),
    ];
    let mut libc_cpp_and_s = vec![
        // internal_sources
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
        PathBuf::from("options/internal/x86_64/assembly-asserts.cpp"),
        PathBuf::from("options/internal/x86_64/setjmp.S"),
        PathBuf::from("options/internal/x86_64/fenv.S"),
        // elf + lsb
        PathBuf::from("options/elf/generic/startup.cpp"),
        PathBuf::from("options/elf/generic/phdr.cpp"),
        PathBuf::from("options/lsb/generic/auxv.cpp"),
        PathBuf::from("options/lsb/generic/dso_exit.cpp"),
        PathBuf::from("options/lsb/generic/tls.cpp"),
        // ansi x86_64
        PathBuf::from("options/ansi/x86_64/strcmp.cpp"),
        // sysdeps/silica
        PathBuf::from("sysdeps/silica/generic/entry.cpp"),
        PathBuf::from("sysdeps/silica/generic/sysdeps.cpp"),
        PathBuf::from("sysdeps/silica/generic/thread.cpp"),
    ];

    let mut c_sources = Vec::new();

    // ANSI generic C & C++ sources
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
    // POSIX generic C++ & regex C sources
    for entry in fs::read_dir(mlibc_root.join("options/posix/generic")).unwrap() {
        let p = entry.unwrap().path();
        if p.extension().is_some_and(|e| e == "cpp") {
            libc_cpp_and_s.push(p.strip_prefix(mlibc_root).unwrap().to_path_buf());
        }
    }
    for entry in fs::read_dir(mlibc_root.join("options/posix/musl-generic-regex")).unwrap() {
        let p = entry.unwrap().path();
        if p.extension().is_some_and(|e| e == "c") {
            c_sources.push(p.strip_prefix(mlibc_root).unwrap().to_path_buf());
        }
    }

    // Deduplicate & sort deterministically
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
    is_cpp: bool,
    is_rtld: bool,
    extra_c_flags: bool,
}

fn build_cxx_runtimes(out_sysroot: &Path, build_dir: &Path) {
    let llvm_dir = build_dir.join("llvm-project");
    if !llvm_dir.join(".git").exists() {
        eprintln!("[build-sysroot] sparse-cloning llvm-project @ llvmorg-23.1.5");
        run(
            Command::new("git").args([
                "clone",
                "--depth",
                "1",
                "--filter=blob:none",
                "--sparse",
                "--branch",
                "llvmorg-23.1.5",
                "https://github.com/llvm/llvm-project.git",
                llvm_dir.to_str().unwrap(),
            ]),
            "clone llvm-project",
        );
        run(
            Command::new("git").args([
                "-C",
                llvm_dir.to_str().unwrap(),
                "sparse-checkout",
                "set",
                "cmake",
                "runtimes",
                "libunwind",
                "libcxxabi",
                "libcxx",
                "libc",
                "llvm/cmake",
                "third-party/unittest",
            ]),
            "llvm sparse-checkout",
        );
    }

    // Wire __silica__ to POSIX uselocale/newlocale support in libc++ locale_base_api.h.
    let locale_hdr = llvm_dir.join("libcxx/include/__locale_dir/locale_base_api.h");
    let text = fs::read_to_string(&locale_hdr).expect("read locale_base_api.h");
    if !text.contains("defined(__silica__)") {
        let patched = text.replace(
            "#  elif defined(__Fuchsia__)",
            "#  elif defined(__Fuchsia__) || defined(__silica__)",
        );
        fs::write(&locale_hdr, patched).expect("patch locale_base_api.h");
    }

    let clang_res = run_capture(Command::new("clang").arg("-print-resource-dir"), "clang -print-resource-dir");
    let r_build = build_dir.join("runtimes-build");
    let cflags = format!(
        "--target=x86_64-unknown-none-elf -march=x86-64-v3 -O2 -fno-pic -fno-stack-protector -ftls-model=local-exec -D__silica__=1 -D_GNU_SOURCE=1 -nostdinc -isystem {}/include -isystem {clang_res}/include",
        out_sysroot.display()
    );
    let cxxflags = format!("{cflags} -nostdinc++ -D_LIBCPP_PROVIDES_DEFAULT_RUNE_TABLE=1 -D_LIBCPP_USING_GETENTROPY=1");
    let jobs = thread::available_parallelism().map(|n| n.get()).unwrap_or(8).to_string();

    eprintln!("[build-sysroot] building libunwind, libc++abi, and libc++");
    run(
        Command::new("cmake").args([
            "-G",
            "Ninja",
            "-S",
            llvm_dir.join("runtimes").to_str().unwrap(),
            "-B",
            r_build.to_str().unwrap(),
            "-DCMAKE_SYSTEM_NAME=Generic",
            "-DCMAKE_SYSTEM_PROCESSOR=x86_64",
            "-DCMAKE_TRY_COMPILE_TARGET_TYPE=STATIC_LIBRARY",
            &format!("-DCMAKE_INSTALL_PREFIX={}", out_sysroot.display()),
            "-DCMAKE_C_COMPILER=clang",
            "-DCMAKE_CXX_COMPILER=clang++",
            "-DCMAKE_ASM_COMPILER=clang",
            "-DCMAKE_C_COMPILER_TARGET=x86_64-unknown-none-elf",
            "-DCMAKE_CXX_COMPILER_TARGET=x86_64-unknown-none-elf",
            "-DCMAKE_ASM_COMPILER_TARGET=x86_64-unknown-none-elf",
            "-DCMAKE_AR=/usr/bin/llvm-ar",
            "-DCMAKE_RANLIB=/usr/bin/llvm-ranlib",
            "-DCMAKE_NM=/usr/bin/llvm-nm",
            &format!("-DCMAKE_C_FLAGS={cflags}"),
            &format!("-DCMAKE_CXX_FLAGS={cxxflags}"),
            &format!("-DCMAKE_ASM_FLAGS={cflags}"),
            "-DLLVM_ENABLE_RUNTIMES=libunwind;libcxxabi;libcxx",
            "-DLLVM_INCLUDE_TESTS=OFF",
            "-DLIBUNWIND_ENABLE_SHARED=OFF",
            "-DLIBUNWIND_ENABLE_STATIC=ON",
            "-DLIBUNWIND_USE_COMPILER_RT=ON",
            "-DLIBUNWIND_IS_BAREMETAL=OFF",
            "-DLIBUNWIND_ENABLE_THREADS=ON",
            "-DLIBCXXABI_ENABLE_SHARED=OFF",
            "-DLIBCXXABI_ENABLE_STATIC=ON",
            "-DLIBCXXABI_USE_LLVM_UNWINDER=ON",
            "-DLIBCXXABI_USE_COMPILER_RT=ON",
            "-DLIBCXXABI_ENABLE_THREADS=ON",
            "-DLIBCXXABI_HAS_PTHREAD_API=ON",
            "-DLIBCXXABI_ENABLE_EXCEPTIONS=ON",
            "-DLIBCXX_ENABLE_SHARED=OFF",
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
        Command::new("ninja").args(["-C", r_build.to_str().unwrap(), "-j", &jobs, "unwind", "cxxabi", "cxx"]),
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
    let raw_args: Vec<String> = env::args().collect();
    let with_cxx = raw_args.iter().any(|a| a == "--with-cxx");
    let args: Vec<String> = raw_args.into_iter().filter(|a| a != "--with-cxx").collect();
    let mlibc_root = env::current_dir().unwrap();
    let ws_root = mlibc_root.parent().expect("workshop root").to_path_buf();
    let out_sysroot = args
        .get(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| ws_root.join("target/sysroot-x86_64-silica"));
    let build_dir = args
        .get(2)
        .map(PathBuf::from)
        .unwrap_or_else(|| ws_root.join("target/mlibc-build"));

    fs::create_dir_all(&build_dir).unwrap();
    let sysroot_inc = out_sysroot.join("include");
    let sysroot_lib = out_sysroot.join("lib");
    fs::create_dir_all(&sysroot_inc).unwrap();
    fs::create_dir_all(&sysroot_lib).unwrap();

    let sub_dir = build_dir.join("subprojects");
    ensure_subprojects(&sub_dir);

    let gen_dir = build_dir.join("gen");
    write_configs(&gen_dir, &sysroot_inc);
    install_headers(&mlibc_root, &sysroot_inc);

    let silica_sysdeps_o = build_rust_sysdeps(&mlibc_root, &ws_root, &build_dir);

    let clang_res = run_capture(Command::new("clang").arg("-print-resource-dir"), "clang -print-resource-dir");
    let include_dirs = vec![
        gen_dir.clone(),
        mlibc_root.join("sysdeps/silica/include"),
        mlibc_root.join("sysdeps/generic-helpers/include"),
        mlibc_root.join("options/internal/include"),
        mlibc_root.join("options/internal/x86_64-include"),
        mlibc_root.join("options/rtld/include"),
        mlibc_root.join("options/rtld/x86_64"),
        mlibc_root.join("options/ansi/include"),
        mlibc_root.join("options/posix/include"),
        mlibc_root.join("options/elf/include"),
        mlibc_root.join("options/lsb/include"),
        mlibc_root.join("options/glibc/include"),
        sub_dir.join("frigg/include"),
        sub_dir.join("libsmarter/include"),
        sub_dir.join("freestnd-cxx-hdrs/x86_64/include"),
        PathBuf::from(clang_res).join("include"),
        sub_dir.join("freestnd-c-hdrs/x86_64/include"),
    ];

    let obj_dir = build_dir.join("objs");
    fs::create_dir_all(&obj_dir).unwrap();

    let (rtld_only, libc_cpp_and_s, c_sources) = collect_meson_sources(&mlibc_root);
    let mut jobs = Vec::new();
    let make_obj = |prefix: &str, rel: &Path| -> PathBuf {
        let flat = rel.to_str().unwrap().replace('/', "_");
        obj_dir.join(format!("{prefix}_{flat}.o"))
    };

    for rel in rtld_only {
        let is_cpp = rel.extension().is_some_and(|e| e == "cpp");
        jobs.push(CompileJob {
            obj: make_obj("rtld", &rel),
            src: mlibc_root.join(&rel),
            is_cpp,
            is_rtld: true,
            extra_c_flags: false,
        });
    }
    for rel in libc_cpp_and_s {
        let is_cpp = rel.extension().is_some_and(|e| e == "cpp");
        jobs.push(CompileJob {
            obj: make_obj("libc", &rel),
            src: mlibc_root.join(&rel),
            is_cpp,
            is_rtld: false,
            extra_c_flags: false,
        });
    }
    for rel in c_sources {
        jobs.push(CompileJob {
            obj: make_obj("c", &rel),
            src: mlibc_root.join(&rel),
            is_cpp: false,
            is_rtld: false,
            extra_c_flags: true,
        });
    }

    eprintln!("[build-sysroot] compiling {} mlibc translation units", jobs.len());

    let all_objs: Vec<PathBuf> = jobs.iter().map(|j| j.obj.clone()).collect();
    let queue = Arc::new(Mutex::new(jobs));
    let failed = Arc::new(Mutex::new(Vec::<String>::new()));
    let includes = Arc::new(include_dirs);
    let nthreads = thread::available_parallelism().map(|n| n.get()).unwrap_or(8);

    let mut handles = Vec::new();
    for _ in 0..nthreads {
        let q = Arc::clone(&queue);
        let f = Arc::clone(&failed);
        let incs = Arc::clone(&includes);
        handles.push(thread::spawn(move || loop {
            let job = {
                let mut guard = q.lock().unwrap();
                guard.pop()
            };
            let Some(job) = job else { break };
            if !f.lock().unwrap().is_empty() {
                break;
            }
            // Skip if object is newer than source (incremental rebuild).
            if let (Ok(om), Ok(sm)) = (fs::metadata(&job.obj), fs::metadata(&job.src)) {
                if let (Ok(ot), Ok(st)) = (om.modified(), sm.modified()) {
                    if ot >= st {
                        continue;
                    }
                }
            }
            let compiler = if job.is_cpp { "clang++" } else { "clang" };
            let mut cmd = Command::new(compiler);
            cmd.args([
                "--target=x86_64-unknown-none-elf",
                "-march=x86-64-v3",
                "-O2",
                "-ffreestanding",
                "-nostdinc",
                "-fno-builtin",
                "-fno-stack-protector",
                "-fno-pic",
                "-ftls-model=local-exec",
                "-fno-omit-frame-pointer",
                "-D__silica__=1",
                "-D_GNU_SOURCE=1",
                "-DMLIBC_STATIC_BUILD=1",
                "-D__MLIBC_BUILDING_MLIBC=1",
                "-DMLIBC_ARCH_HAS_STRCMP=1",
                "-Wno-unused-function",
                "-Wno-unknown-pragmas",
            ]);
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
                cmd.args(["-DMLIBC_BUILDING_RTLD=1", "-fvisibility=hidden", "-fvisibility-inlines-hidden"]);
            } else {
                cmd.arg("-DFRG_HAVE_LIBC=1");
            }
            for inc in incs.iter() {
                cmd.arg("-isystem");
                cmd.arg(inc);
            }
            cmd.args(["-c", job.src.to_str().unwrap(), "-o", job.obj.to_str().unwrap()]);
            cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
            let out = cmd.output().expect("spawn clang");
            if !out.status.success() {
                let msg = format!(
                    "FAILED {}:\n{}",
                    job.src.display(),
                    String::from_utf8_lossy(&out.stderr)
                );
                f.lock().unwrap().push(msg);
                break;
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

    // Archive libc.a (all mlibc objects + libsilica_sysdeps.o).
    let libc_a = sysroot_lib.join("libc.a");
    let _ = fs::remove_file(&libc_a);
    let mut ar = Command::new("llvm-ar");
    ar.arg("rcs").arg(&libc_a).arg(&silica_sysdeps_o);
    for o in &all_objs {
        ar.arg(o);
    }
    run(&mut ar, "llvm-ar libc.a");

    // Build CRT objects (crt1.o, crti.o, crtn.o).
    for crt in ["crt1", "crti", "crtn"] {
        let src = mlibc_root.join(format!("sysdeps/silica/x86_64/{crt}.S"));
        let dst = sysroot_lib.join(format!("{crt}.o"));
        run(
            Command::new("clang").args([
                "--target=x86_64-unknown-none-elf",
                "-march=x86-64-v3",
                "-fno-pic",
                "-c",
                src.to_str().unwrap(),
                "-o",
                dst.to_str().unwrap(),
            ]),
            crt,
        );
    }
    // Also provide crt0.o alias for crt1.o.
    fs::copy(sysroot_lib.join("crt1.o"), sysroot_lib.join("crt0.o")).unwrap();

    // Build dummy archives for -lm, -lpthread, -lrt, -ldl, -lutil, -lresolv, -lssp.
    let dummy_o = build_dir.join("dummy.o");
    run(
        Command::new("clang++").args([
            "--target=x86_64-unknown-none-elf",
            "-march=x86-64-v3",
            "-ffreestanding",
            "-fno-pic",
            "-c",
            mlibc_root.join("dummy-libs/libm/src/dummy.cpp").to_str().unwrap(),
            "-o",
            dummy_o.to_str().unwrap(),
        ]),
        "compile dummy.o",
    );
    for lib in ["m", "pthread", "rt", "dl", "util", "resolv", "ssp", "ssp_nonshared"] {
        let dst = sysroot_lib.join(format!("lib{lib}.a"));
        let _ = fs::remove_file(&dst);
        run(Command::new("llvm-ar").args(["rcs", dst.to_str().unwrap(), dummy_o.to_str().unwrap()]), lib);
    }

    if with_cxx {
        build_cxx_runtimes(&out_sysroot, &build_dir);
    }
    if sysroot_lib.join("libc++.a").exists() {
        fs::write(
            sysroot_lib.join("libstdc++.a"),
            "GROUP ( libc++.a libc++abi.a libunwind.a )\n",
        )
        .unwrap();
    }

    // Keep the local +silica-x86_64 Rust stage1 self-contained sysroot in sync if present.
    let rust_self_contained = ws_root.join(
        "target/rust-build/x86_64-unknown-linux-gnu/stage1/lib/rustlib/x86_64-unknown-silica/lib/self-contained",
    );
    if rust_self_contained.is_dir() {
        for name in [
            "libc.a",
            "crt0.o",
            "crt1.o",
            "crti.o",
            "crtn.o",
            "libm.a",
            "libpthread.a",
            "librt.a",
            "libdl.a",
            "libutil.a",
            "libresolv.a",
            "libssp.a",
            "libssp_nonshared.a",
        ] {
            let src = sysroot_lib.join(name);
            if src.exists() {
                fs::copy(&src, rust_self_contained.join(name)).unwrap();
            }
        }
        eprintln!(
            "[build-sysroot] synced self-contained libc into {}",
            rust_self_contained.display()
        );
    }

    eprintln!("[build-sysroot] SUCCESS: sysroot ready at {}", out_sysroot.display());
}
