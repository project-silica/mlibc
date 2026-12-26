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

A program is started in one of two ways. A service is given named grants by
the options in its startup page (`dirs=<name>:<slot>`). A command, which
`__silica_sys_native_proc_spawn_command` starts and Rust's
`std::process::Command` uses, is given a record and no options.

The record holds the command's arguments, its environment as `name=value`
entries, the names of the directories it is given and the directory it starts
in, each string ended by a NUL. The parent writes it into a frame of its own
memory, of up to 2 MiB, and lends that read-only. The child copies it, checks
all of it and exits with status 1 before the program runs if anything is
wrong. No string in it can name a capability, so an argument that looks like
a grant is an argument.

`NativeCommand` names each directory by a path in the parent's tree, the name
it has in the root of the child's tree and what the child may do in it. The
filesystem itself narrows the directory (`silica.fs.Directory.restrict`), so a
parent cannot give more than it has, and a child cannot write where it was
given reading or reach what is beside or above. There are at most 32. A name
may be a path (`home/me/work`): the directories on the way then hold only the
names that lead there, and cannot be changed. It may be inside another
directory the child is given to read (`work` and `work/target`): it is then
that same directory, to be changed, and anything
else is refused. A compiler is given its sources and its output this way. The
working directory is a path in the parent's tree too, and the child starts in
the same directory by its own name for it: `EACCES` if it was not given that
one. Without one it starts where the parent is, or in `/` if it was not given
that. The parent holds the record and the directories until it destroys the
child, which takes them from it.

A directory may be given to be run (`access` 2): the child reads it, and may
start the programs in it by name. `__silica_sys_native_may_run` says whether
that is so for a path, and with `all_dirs` the started program gets every
directory of its starter with the same rights. Compilers and build scripts
start their tools this way. It carries no authority, since the child could
read the program and start it itself; it says that the parent means programs
to be found there. A command given no such directory starts nothing by name.

A command's standard streams are chosen by one mode word. Bits 0–2 request
pipes for input, output and error respectively. Bits 3–5 select empty input or
discarded output. An unset pair gives the child the descriptor of its starter
named in `fds`, normally the same one. Conflicting and reserved bits are
rejected. The call returns the child and three local
descriptors, with -1 for each unrequested pipe, and transfers ownership only
on success.

A descriptor given that way may be the log, a pipe, a file or another child's
pipe. No capability of the starter's is passed on for it: the child has a
frame as for a pipe, and a thread of the starter's moves the bytes. It takes
input only once the child waits for some, up to 4 KiB at a time, so a child
that reads nothing takes nothing. Output and errors that go to one descriptor
are one stream and keep their order (bit 7 of the child's modes). All a child wrote has been passed on when
its end is reported.

The startup page carries `command2` in the first argument word, then the
modes, the length of the record, how many arguments, environment entries and
directories it has, and a bit for each directory to be run. The record is in slot 5 and the directories follow it. A
piped child receives a write-only data-ready notification
with badge 2 in slot 0, a local wake notification in slot 1 and one 16 KiB
frame for each requested descriptor in slots 2 through 4. Slots are relative
to the first grant. Only the parent can signal cancellation. A single
receiver waits for stream notifications and the child's exit or fault. Bit 6
of the modes has the child signal before it waits for input.
Local descriptors keep buffered data alive after termination. The kernel
reports termination independently of the contents of the shared frames.

## Building the Sysroot

Build a stage 1 Silica Rust compiler with host libraries and matching Rust sources. Its locked library dependencies must be cached for offline Cargo. Sysdeps rebuilds core and alloc with abort-on-panic and compiler memory builtins so the loader can start before the C and unwind libraries. Set `SILICA_RUSTC` to the absolute compiler path for a separate build directory. Set `SILICA_RUSTC_WRAPPER` to the program that runs `rustc` in such a way that nothing of this machine's paths is left in what it writes: `SILICA_PATHS` gives it one `<directory>=<name>` per line. The headers-only step needs only Clang. From the workshop root run

```bash
cd mlibc
CARGO_TARGET_DIR=../target/mlibc-tools \
  cargo run --release --offline --manifest-path tools/build-sysroot/Cargo.toml -- \
  --arch amd64 --with-cxx
```

Pass `--arch aarch64` for ARM64. The build installs headers (`include/`, `include/c++/v1/`), CRT objects (`crt1.o`, `Scrt1.o`, `rcrt1.o`, `crti.o`, `crtn.o`), the dynamic linker (`ld-silica.so`), `libc.{so,a}`, and native LLVM C++ runtimes (`libunwind.{so,a}`, `libc++abi.{so,a}`, `libc++.{so,a}`) into `../target/sysroot-<arch>-projectsilica-silica`.
