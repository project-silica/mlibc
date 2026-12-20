# Silica `mlibc` Sysroot (`amd64-projectsilica-silica`, `aarch64-projectsilica-silica`)

This repository is Silica's native C library (`project-silica/mlibc`), forked from upstream `managarm/mlibc` `v7.0.0`, implementing `sysdeps/silica/` directly over `libsys`, `silica-rt`, and Silica IDL (`silica.fs.Directory`, `silica.fs.File`, `silica.net.Tcp`, `silica.net.Dns`, `silica.pkg.Loader`).

## Design Guarantees

- **Zero Linux `SYS_*` numbers, zero musl, zero ambient POSIX:** every OS operation routes through explicit Silica capabilities (`dirs=<name>:<slot>`, `bundle:ro`, `tcp=<slot>`, `dns=<slot>`, `SLOT_LOADER`).
- **Capability-scoped dynamic linking (`ld-silica.so` + `libc.so`):** `DT_NEEDED` and `dlopen` resolve strictly via `silica.pkg.Loader` (zero ambient `/lib` or `/usr/lib` search paths). Static PIE (`rcrt1.o` + `libc.a`) and Dynamic PIE (`Scrt1.o` + `ld-silica.so` + `libc.so`) both run with ASLR.
- **W^X enforced:** `mmap` and `mprotect` reject `PROT_WRITE | PROT_EXEC` with `EACCES`.
- **Deleted POSIX legacy absent:** `fork`, `execve`, `kill`, `sigaction`, `chmod`, `chown`, `setuid`, `chroot`, `mount`, `ptrace` return `ENOSYS`.
- **Unified Untyped heap & futex locks:** `mlibc`'s `MemoryAllocator` delegates directly to `silica_rt`'s buddy+slab Untyped allocator; internal mutexes use 3-state kernel futex locks.
- **Zero dummy archives & 100% offline reproducible builds:** `third_party/` vendors `frigg`, `freestnd-c-hdrs`, `freestnd-cxx-hdrs`, and `libsmarter`. Math, pthreads, dl, and rt live directly in `libc.{so,a}` — zero dummy `libm.a`/`libpthread.a`/`librt.a`/`libdl.a`/`libstdc++.a` stubs.

## Process startup

The process launcher can supply a data-only record in the startup page.
Its first word is `command-v1`. Each subsequent space-separated word is
an `a` followed by the hexadecimal bytes of one argument or an `e`
followed by a hexadecimal `key=value` entry. The first argument is
`argv[0]`. A bare `a` represents an empty argument. Embedded NUL bytes,
missing arguments and invalid environment entries terminate startup
before the program runs. The native option parser sees no grant selectors
in this record. Existing services continue to use named grant options.

## Building the Sysroot

Build a stage 1 Silica Rust compiler with host libraries and matching Rust sources. Its locked library dependencies must be cached for offline Cargo. Sysdeps rebuilds core and alloc with abort-on-panic and compiler memory builtins so the loader can start before the C and unwind libraries. Set `SILICA_RUSTC` to the absolute compiler path for a separate build directory. The headers-only step needs only Clang. From the workshop root run

```bash
cd mlibc
CARGO_TARGET_DIR=../target/mlibc-tools \
  cargo run --release --offline --manifest-path tools/build-sysroot/Cargo.toml -- \
  --arch amd64 --with-cxx
```

Pass `--arch aarch64` for ARM64. The build installs headers (`include/`, `include/c++/v1/`), CRT objects (`crt1.o`, `Scrt1.o`, `rcrt1.o`, `crti.o`, `crtn.o`), the dynamic linker (`ld-silica.so`), `libc.{so,a}`, and native LLVM C++ runtimes (`libunwind.{so,a}`, `libc++abi.{so,a}`, `libc++.{so,a}`) into `../target/sysroot-<arch>-projectsilica-silica`.
