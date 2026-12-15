# Silica `mlibc` Sysroot (`x86_64-unknown-silica`)

This repository is Silica's native C library (`project-silica/mlibc`), forked from upstream `managarm/mlibc` `v7.0.0`, implementing `sysdeps/silica/` directly over `libsys`, `silica-rt`, and Silica IDL (`silica.fs.Directory`, `silica.fs.File`, `silica.net.Tcp`, `silica.net.Dns`).

## Design Guarantees

- **Zero Linux `SYS_*` numbers, zero musl, zero ambient POSIX:** every OS operation routes through explicit Silica capabilities (`dirs=<name>:<slot>`, `bundle:ro`, `tcp=<slot>`, `dns=<slot>`).
- **W^X enforced:** `mmap` and `mprotect` reject `PROT_EXEC` and `PROT_WRITE | PROT_EXEC` with `EACCES`.
- **Deleted POSIX legacy absent:** `fork`, `execve`, `kill`, `sigaction`, `chmod`, `chown`, `setuid`, `chroot`, `mount`, `ptrace` return `ENOSYS`.
- **Native TCB alignment (`options/internal/include/mlibc/tcb.hpp`):** reserves `fs:[8]` (`libsys::block::IPC_BUFFER`) and `fs:[16]` (`libsys::block::RUNTIME`) while preserving `fs:[0]` (`selfPointer`), `fs:[0x28]` (`stackCanary`), and `fs:[0x30]` (`cancelBits`).
- **Unified Untyped heap:** `mlibc`'s `MemoryAllocator` delegates directly to `silica_rt`'s buddy+slab Untyped allocator (zero double-buffering).
- **Capability-scoped DNS & entropy:** `getaddrinfo()` queries `silica.net.Dns` directly without `/etc/resolv.conf` or raw UDP sockets; `getentropy()` / `<sys/random.h>` draws from `silica_rt`'s fast-key-erasure ChaCha20 generator.

## Building the Sysroot

From the Silica workshop checkout (with `idl/`, `kernel/`, `system/`, and `mlibc/` as siblings):

```bash
cd mlibc
CARGO_TARGET_DIR=../target/mlibc-tool-target \
  cargo run --release --manifest-path tools/build-sysroot/Cargo.toml -- \
  "$PWD/../target/sysroot-x86_64-silica" "$PWD/../target/mlibc-build" --with-cxx
```

The absolute paths let the C++ build find the same headers when Ninja changes directories. The build installs headers (`include/`, `include/c++/v1/`), CRT objects (`crt0.o`, `crt1.o`, `crti.o`, `crtn.o`), and static libraries (`libc.a`, `libunwind.a`, `libc++abi.a`, `libc++.a`, plus standard stub archives `libm.a`, `libpthread.a`, `librt.a`, `libdl.a`) into `../target/sysroot-x86_64-silica`.
