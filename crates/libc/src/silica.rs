//! Silica (`amd64-projectsilica-silica`) C ABI definitions matching `project-silica/mlibc`.

use crate::prelude::*;

pub type intmax_t = i64;
pub type uintmax_t = u64;
pub type size_t = usize;
pub type ptrdiff_t = isize;
pub type intptr_t = isize;
pub type uintptr_t = usize;
pub type ssize_t = isize;
pub type off_t = i64;
pub type wchar_t = i32;
pub type mode_t = u32;
pub type pid_t = i32;
pub type uid_t = u32;
pub type gid_t = u32;
pub type dev_t = u64;
pub type ino_t = u64;
pub type nlink_t = u32;
pub type blksize_t = i32;
pub type blkcnt_t = i64;
pub type time_t = i64;
pub type suseconds_t = i64;
pub type clockid_t = i32;
pub type clock_t = i64;
pub type socklen_t = u32;
pub type sa_family_t = u16;
pub type in_port_t = u16;
pub type in_addr_t = u32;
pub type nfds_t = usize;
pub type pthread_t = *mut c_void;
pub type FILE = c_void;

// Every value here is the C headers' (`sysdeps/silica/include/abi-bits`, `options/*/include`), which
// `tools/build-sysroot` checks them against.

pub const EOF: c_int = -1;
pub const SEEK_SET: c_int = 0;
pub const SEEK_CUR: c_int = 1;
pub const SEEK_END: c_int = 2;

pub const STDIN_FILENO: c_int = 0;
pub const STDOUT_FILENO: c_int = 1;
pub const STDERR_FILENO: c_int = 2;

pub const CLOCK_REALTIME: clockid_t = 0;
pub const CLOCK_MONOTONIC: clockid_t = 1;
pub const CLOCK_PROCESS_CPUTIME_ID: clockid_t = 2;
pub const CLOCK_THREAD_CPUTIME_ID: clockid_t = 3;
pub const CLOCK_MONOTONIC_RAW: clockid_t = 4;
pub const CLOCK_REALTIME_COARSE: clockid_t = 5;
pub const CLOCK_MONOTONIC_COARSE: clockid_t = 6;
pub const CLOCK_BOOTTIME: clockid_t = 7;

pub const OPEN_MAX: c_int = 8192;

pub const O_RDONLY: c_int = 0x0001;
pub const O_WRONLY: c_int = 0x0002;
pub const O_RDWR: c_int = 0x0003;
pub const O_ACCMODE: c_int = 0x0003;
pub const O_CREAT: c_int = 0x0010;
pub const O_EXCL: c_int = 0x0020;
pub const O_TRUNC: c_int = 0x0040;
pub const O_DIRECTORY: c_int = 0x0080;
pub const O_APPEND: c_int = 0x0100;
pub const O_NONBLOCK: c_int = 0x0200;
pub const O_CLOEXEC: c_int = 0x0400;
pub const O_SYNC: c_int = 0x0800;
pub const O_DSYNC: c_int = O_SYNC;

pub const AT_FDCWD: c_int = -2;
pub const AT_REMOVEDIR: c_int = 0x1;
pub const AT_EMPTY_PATH: c_int = 0x10;

pub const F_DUPFD: c_int = 1;
pub const F_DUPFD_CLOEXEC: c_int = 2;
pub const F_GETFD: c_int = 3;
pub const F_SETFD: c_int = 4;
pub const F_GETFL: c_int = 5;
pub const F_SETFL: c_int = 6;
pub const F_GETLK: c_int = 7;
pub const F_SETLK: c_int = 8;
pub const F_SETLKW: c_int = 9;
pub const F_RDLCK: c_short = 0;
pub const F_WRLCK: c_short = 1;
pub const F_UNLCK: c_short = 2;
pub const FD_CLOEXEC: c_int = 1;

#[repr(C)]
#[derive(Debug, Copy, Clone)]
pub struct flock {
    pub l_type: c_short,
    pub l_whence: c_short,
    pub l_start: off_t,
    pub l_len: off_t,
    pub l_pid: pid_t,
}

pub const LOCK_SH: c_int = 1;
pub const LOCK_EX: c_int = 2;
pub const LOCK_NB: c_int = 4;
pub const LOCK_UN: c_int = 8;

pub const DT_DIR: u8 = 4;
pub const DT_REG: u8 = 8;
pub const S_IFMT: mode_t = 0xF000;
pub const S_IFIFO: mode_t = 0x1000;
pub const S_IFCHR: mode_t = 0x2000;
pub const S_IFDIR: mode_t = 0x4000;
pub const S_IFREG: mode_t = 0x8000;
pub const S_IFSOCK: mode_t = 0xC000;

pub const AT_NULL: c_ulong = 0;
pub const AT_PHDR: c_ulong = 3;
pub const AT_PHENT: c_ulong = 4;
pub const AT_PHNUM: c_ulong = 5;
pub const AT_PAGESZ: c_ulong = 6;
pub const AT_BASE: c_ulong = 7;
pub const AT_ENTRY: c_ulong = 9;
pub const AT_RANDOM: c_ulong = 32;

pub const PROT_NONE: c_int = 0;
pub const PROT_READ: c_int = 1;
pub const PROT_WRITE: c_int = 2;
pub const PROT_EXEC: c_int = 4;
pub const MAP_PRIVATE: c_int = 0x01;
pub const MAP_SHARED: c_int = 0x02;
pub const MAP_FIXED: c_int = 0x04;
pub const MAP_ANONYMOUS: c_int = 0x08;
pub const MAP_ANON: c_int = MAP_ANONYMOUS;
pub const MAP_FIXED_NOREPLACE: c_int = 0x10;
pub const MAP_FAILED: *mut c_void = !0usize as *mut c_void;
pub const MADV_DONTNEED: c_int = 5;
pub const MADV_FREE: c_int = MADV_DONTNEED;

pub const RTLD_LOCAL: c_int = 0;
pub const RTLD_LAZY: c_int = 1;
pub const RTLD_NOW: c_int = 2;
pub const RTLD_NOLOAD: c_int = 4;
pub const RTLD_DEEPBIND: c_int = 8;
pub const RTLD_GLOBAL: c_int = 256;
pub const RTLD_NODELETE: c_int = 4096;
pub const RTLD_NEXT: *mut c_void = -1isize as *mut c_void;
pub const RTLD_DEFAULT: *mut c_void = 0usize as *mut c_void;

pub const AF_UNSPEC: c_int = 0;
pub const AF_INET: c_int = 4;
pub const AF_INET6: c_int = 6;
pub const SOCK_STREAM: c_int = 1;
pub const SOCK_DGRAM: c_int = 2;
pub const SOCK_NONBLOCK: c_int = O_NONBLOCK;
pub const SOCK_CLOEXEC: c_int = O_CLOEXEC;
pub const SOL_SOCKET: c_int = 256;
pub const SO_ACCEPTCONN: c_int = 1;
pub const SO_DOMAIN: c_int = 2;
pub const SO_ERROR: c_int = 3;
pub const SO_KEEPALIVE: c_int = 4;
pub const SO_LINGER: c_int = 5;
pub const SO_PROTOCOL: c_int = 6;
pub const SO_RCVBUF: c_int = 7;
pub const SO_RCVTIMEO: c_int = 8;
pub const SO_REUSEADDR: c_int = 9;
pub const SO_SNDBUF: c_int = 10;
pub const SO_SNDTIMEO: c_int = 11;
pub const SO_TYPE: c_int = 12;
pub const SOMAXCONN: c_int = 128;
pub const IPPROTO_IP: c_int = 0;
pub const IPPROTO_ICMP: c_int = 1;
pub const IPPROTO_TCP: c_int = 6;
pub const IPPROTO_UDP: c_int = 17;
pub const IPPROTO_IPV6: c_int = 41;
pub const IPPROTO_ICMPV6: c_int = 58;
pub const IP_TTL: c_int = 1;
pub const IPV6_UNICAST_HOPS: c_int = 1;
pub const IPV6_V6ONLY: c_int = 2;
pub const TCP_NODELAY: c_int = 1;
pub const TCP_KEEPIDLE: c_int = 4;
pub const TCP_KEEPINTVL: c_int = 5;
pub const TCP_KEEPCNT: c_int = 6;
pub const SHUT_RD: c_int = 1;
pub const SHUT_WR: c_int = 2;
pub const SHUT_RDWR: c_int = 3;
pub const MSG_PEEK: c_int = 0x1;
pub const MSG_DONTWAIT: c_int = 0x2;
pub const MSG_WAITALL: c_int = 0x4;
pub const MSG_NOSIGNAL: c_int = 0x8;
pub const MSG_TRUNC: c_int = 0x10;
pub const MSG_CTRUNC: c_int = 0x20;
pub const POLLIN: c_short = 0x01;
pub const POLLOUT: c_short = 0x02;
pub const POLLPRI: c_short = 0x04;
pub const POLLERR: c_short = 0x08;
pub const POLLHUP: c_short = 0x10;
pub const POLLNVAL: c_short = 0x20;
pub const FIONBIO: c_ulong = 1;

pub const _SC_PAGESIZE: c_int = 30;
pub const _SC_PAGE_SIZE: c_int = _SC_PAGESIZE;
pub const _SC_NPROCESSORS_ONLN: c_int = 84;
pub const _SC_NPROCESSORS_CONF: c_int = 83;
pub const _SC_PHYS_PAGES: c_int = 85;
pub const _SC_AVPHYS_PAGES: c_int = 86;

pub const ENOSYS: c_int = 1;
pub const EBADF: c_int = 2;
pub const ENOTTY: c_int = 3;
pub const EACCES: c_int = 4;
pub const EINVAL: c_int = 5;
pub const ENOMEM: c_int = 6;
pub const EEXIST: c_int = 7;
pub const EALREADY: c_int = 8;
pub const EADDRINUSE: c_int = 9;
pub const EAGAIN: c_int = 10;
pub const ETIMEDOUT: c_int = 11;
pub const ESTALE: c_int = 12;
pub const ESRCH: c_int = 13;
pub const EBUSY: c_int = 14;
pub const ENOTSUP: c_int = 15;
pub const ELOOP: c_int = 16;
pub const EDQUOT: c_int = 17;
pub const EPERM: c_int = 18;
pub const EWOULDBLOCK: c_int = EAGAIN;
pub const EOPNOTSUPP: c_int = ENOTSUP;
pub const ENOENT: c_int = 33;
pub const ENOTDIR: c_int = 35;
pub const EISDIR: c_int = 36;
pub const ENOTEMPTY: c_int = 37;
pub const ENAMETOOLONG: c_int = 38;
pub const ENOSPC: c_int = 39;
pub const EIO: c_int = 40;
pub const EBADMSG: c_int = 41;
pub const EROFS: c_int = 42;
pub const ENFILE: c_int = 43;
pub const ENODEV: c_int = 44;
pub const EXDEV: c_int = 45;
pub const ECONNRESET: c_int = 65;
pub const ECONNREFUSED: c_int = 66;
pub const ECONNABORTED: c_int = 68;
pub const EADDRNOTAVAIL: c_int = 69;
pub const ENETUNREACH: c_int = 70;
pub const ENETDOWN: c_int = 71;
pub const ENETRESET: c_int = 72;
pub const EHOSTUNREACH: c_int = 73;
pub const EMSGSIZE: c_int = 74;
pub const ENOBUFS: c_int = 75;
pub const EINPROGRESS: c_int = 76;
pub const EISCONN: c_int = 77;
pub const ENOTCONN: c_int = 78;
pub const EDESTADDRREQ: c_int = 79;
pub const ENOTSOCK: c_int = 80;
pub const EPROTOTYPE: c_int = 81;
pub const EPROTO: c_int = 82;
pub const EPROTONOSUPPORT: c_int = 83;
pub const ENOPROTOOPT: c_int = 84;
pub const EAFNOSUPPORT: c_int = 85;
pub const ESOCKTNOSUPPORT: c_int = 86;
pub const EDOM: c_int = 96;
pub const ERANGE: c_int = 97;
pub const EILSEQ: c_int = 98;
pub const EOVERFLOW: c_int = 99;
pub const EFAULT: c_int = 100;
pub const EINTR: c_int = 101;
pub const EMFILE: c_int = 102;
pub const EFBIG: c_int = 103;
pub const ESPIPE: c_int = 104;
pub const EPIPE: c_int = 105;
pub const ENXIO: c_int = 106;
pub const EMLINK: c_int = 107;
pub const ETXTBSY: c_int = 108;
pub const E2BIG: c_int = 109;
pub const ENOEXEC: c_int = 110;
pub const ECHILD: c_int = 111;
pub const EDEADLK: c_int = 112;
pub const ENOLCK: c_int = 113;
pub const ECANCELED: c_int = 114;
pub const EOWNERDEAD: c_int = 115;
pub const ENOTRECOVERABLE: c_int = 116;
pub const EIDRM: c_int = 117;
pub const ENOMSG: c_int = 118;
pub const ENOLINK: c_int = 119;
pub const EMULTIHOP: c_int = 120;

pub const EXIT_SUCCESS: c_int = 0;
pub const EXIT_FAILURE: c_int = 1;

pub const SIGABRT: c_int = 1;
pub const SIGFPE: c_int = 2;
pub const SIGILL: c_int = 3;
pub const SIGINT: c_int = 4;
pub const SIGSEGV: c_int = 5;
pub const SIGTERM: c_int = 6;
pub const SIGBUS: c_int = 7;
pub const SIGKILL: c_int = 10;
pub const SIGPIPE: c_int = 16;

pub const WNOHANG: c_int = 1;
pub const WUNTRACED: c_int = 2;
pub const WCONTINUED: c_int = 8;

s! {
    pub struct timespec {
        pub tv_sec: time_t,
        pub tv_nsec: c_long,
    }

    pub struct timeval {
        pub tv_sec: time_t,
        pub tv_usec: suseconds_t,
    }

    pub struct in_addr {
        pub s_addr: in_addr_t,
    }

    pub struct in6_addr {
        pub s6_addr: [u8; 16],
    }

    pub struct sockaddr {
        pub sa_family: sa_family_t,
        pub sa_data: [c_char; 14],
    }

    #[repr(align(8))]
    pub struct sockaddr_storage {
        pub ss_family: sa_family_t,
        __padding: [c_char; 30],
    }

    pub struct sockaddr_in {
        pub sin_family: sa_family_t,
        pub sin_port: in_port_t,
        pub sin_addr: in_addr,
    }

    pub struct sockaddr_in6 {
        pub sin6_family: sa_family_t,
        pub sin6_port: in_port_t,
        pub sin6_flowinfo: u32,
        pub sin6_addr: in6_addr,
        pub sin6_scope_id: u32,
    }

    pub struct linger {
        pub l_onoff: c_int,
        pub l_linger: c_int,
    }

    pub struct iovec {
        pub iov_base: *mut c_void,
        pub iov_len: size_t,
    }

    pub struct msghdr {
        pub msg_name: *mut c_void,
        pub msg_iov: *mut iovec,
        pub msg_control: *mut c_void,
        pub msg_namelen: socklen_t,
        pub msg_controllen: socklen_t,
        pub msg_iovlen: c_int,
        pub msg_flags: c_int,
    }

    pub struct stat {
        pub st_dev: dev_t,
        pub st_ino: ino_t,
        pub st_size: off_t,
        pub st_mode: mode_t,
        pub st_nlink: nlink_t,
        pub st_uid: uid_t,
        pub st_gid: gid_t,
        pub st_rdev: dev_t,
        pub st_blocks: blkcnt_t,
        pub st_blksize: blksize_t,
        pub st_atim: timespec,
        pub st_mtim: timespec,
        pub st_ctim: timespec,
    }

    pub struct pollfd {
        pub fd: c_int,
        pub events: c_short,
        pub revents: c_short,
    }

    pub struct fd_set {
        fds_bits: [c_ulong; 128],
    }
}

/// Room for every descriptor a program may have.
pub const FD_SETSIZE: usize = 8192;

f! {
    pub unsafe fn FD_ZERO(set: *mut fd_set) -> () {
        (*set).fds_bits.fill(0);
    }

    pub unsafe fn FD_SET(fd: c_int, set: *mut fd_set) -> () {
        (*set).fds_bits[fd as usize / 64] |= 1 << (fd as usize % 64);
    }

    pub unsafe fn FD_CLR(fd: c_int, set: *mut fd_set) -> () {
        (*set).fds_bits[fd as usize / 64] &= !(1 << (fd as usize % 64));
    }

    pub unsafe fn FD_ISSET(fd: c_int, set: *const fd_set) -> bool {
        (*set).fds_bits[fd as usize / 64] & 1 << (fd as usize % 64) != 0
    }
}

extern "C" {
    pub fn malloc(size: size_t) -> *mut c_void;
    pub fn calloc(nmemb: size_t, size: size_t) -> *mut c_void;
    pub fn realloc(ptr: *mut c_void, size: size_t) -> *mut c_void;
    pub fn free(ptr: *mut c_void);
    pub fn malloc_usable_size(ptr: *mut c_void) -> size_t;
    pub fn posix_memalign(memptr: *mut *mut c_void, align: size_t, size: size_t) -> c_int;
    pub fn memalign(align: size_t, size: size_t) -> *mut c_void;
    pub fn aligned_alloc(align: size_t, size: size_t) -> *mut c_void;
    pub fn memcpy(dest: *mut c_void, src: *const c_void, n: size_t) -> *mut c_void;
    pub fn memmove(dest: *mut c_void, src: *const c_void, n: size_t) -> *mut c_void;
    pub fn memset(s: *mut c_void, c: c_int, n: size_t) -> *mut c_void;
    pub fn memcmp(s1: *const c_void, s2: *const c_void, n: size_t) -> c_int;
    pub fn strlen(s: *const c_char) -> size_t;
    pub fn strnlen(s: *const c_char, maxlen: size_t) -> size_t;
    pub fn strcmp(s1: *const c_char, s2: *const c_char) -> c_int;
    pub fn strncmp(s1: *const c_char, s2: *const c_char, n: size_t) -> c_int;
    pub fn strchr(s: *const c_char, c: c_int) -> *mut c_char;
    pub fn strerror(errnum: c_int) -> *mut c_char;
    pub fn abort() -> !;
    pub fn exit(status: c_int) -> !;
    pub fn _exit(status: c_int) -> !;
    pub fn sysconf(name: c_int) -> c_long;
    pub fn getpid() -> pid_t;
    pub fn getentropy(buf: *mut c_void, buflen: size_t) -> c_int;
    pub fn clock_gettime(clk_id: clockid_t, tp: *mut timespec) -> c_int;
    pub fn nanosleep(rqtp: *const timespec, rmtp: *mut timespec) -> c_int;
    pub fn sched_yield() -> c_int;
    pub fn mmap(addr: *mut c_void, len: size_t, prot: c_int, flags: c_int, fd: c_int, offset: off_t) -> *mut c_void;
    pub fn munmap(addr: *mut c_void, len: size_t) -> c_int;
    pub fn mprotect(addr: *mut c_void, len: size_t, prot: c_int) -> c_int;
    pub fn madvise(addr: *mut c_void, len: size_t, advice: c_int) -> c_int;
    pub fn dlopen(filename: *const c_char, flag: c_int) -> *mut c_void;
    pub fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
    pub fn dlclose(handle: *mut c_void) -> c_int;
    pub fn dlerror() -> *mut c_char;
    pub fn open(path: *const c_char, oflag: c_int, ...) -> c_int;
    pub fn close(fd: c_int) -> c_int;
    pub fn dup(oldfd: c_int) -> c_int;
    pub fn pipe(fds: *mut c_int) -> c_int;
    pub fn pipe2(fds: *mut c_int, flags: c_int) -> c_int;
    pub fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;
    pub fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
    pub fn read(fd: c_int, buf: *mut c_void, count: size_t) -> ssize_t;
    pub fn write(fd: c_int, buf: *const c_void, count: size_t) -> ssize_t;
    pub fn readv(fd: c_int, iov: *const iovec, iovcnt: c_int) -> ssize_t;
    pub fn writev(fd: c_int, iov: *const iovec, iovcnt: c_int) -> ssize_t;
    pub fn pread(fd: c_int, buf: *mut c_void, count: size_t, offset: off_t) -> ssize_t;
    pub fn pwrite(fd: c_int, buf: *const c_void, count: size_t, offset: off_t) -> ssize_t;
    pub fn stat(path: *const c_char, buf: *mut stat) -> c_int;
    pub fn fstat(fd: c_int, buf: *mut stat) -> c_int;
    pub fn flock(fd: c_int, op: c_int) -> c_int;
    pub fn lseek(fd: c_int, offset: off_t, whence: c_int) -> off_t;
    pub fn fsync(fd: c_int) -> c_int;
    pub fn ftruncate(fd: c_int, length: off_t) -> c_int;
    pub fn unlink(path: *const c_char) -> c_int;
    pub fn mkdir(path: *const c_char, mode: mode_t) -> c_int;
    pub fn rename(old: *const c_char, new: *const c_char) -> c_int;
    pub fn poll(fds: *mut pollfd, nfds: nfds_t, timeout: c_int) -> c_int;
    pub fn select(nfds: c_int, readfds: *mut fd_set, writefds: *mut fd_set, exceptfds: *mut fd_set, timeout: *mut timeval) -> c_int;
    pub fn socket(domain: c_int, ty: c_int, protocol: c_int) -> c_int;
    pub fn connect(socket: c_int, address: *const sockaddr, len: socklen_t) -> c_int;
    pub fn bind(socket: c_int, address: *const sockaddr, len: socklen_t) -> c_int;
    pub fn listen(socket: c_int, backlog: c_int) -> c_int;
    pub fn accept(socket: c_int, address: *mut sockaddr, address_len: *mut socklen_t) -> c_int;
    pub fn getsockname(socket: c_int, address: *mut sockaddr, address_len: *mut socklen_t) -> c_int;
    pub fn getpeername(socket: c_int, address: *mut sockaddr, address_len: *mut socklen_t) -> c_int;
    pub fn send(socket: c_int, buf: *const c_void, len: size_t, flags: c_int) -> ssize_t;
    pub fn sendto(
        socket: c_int,
        buf: *const c_void,
        len: size_t,
        flags: c_int,
        addr: *const sockaddr,
        addrlen: socklen_t,
    ) -> ssize_t;
    pub fn recv(socket: c_int, buf: *mut c_void, len: size_t, flags: c_int) -> ssize_t;
    pub fn recvfrom(
        socket: c_int,
        buf: *mut c_void,
        len: size_t,
        flags: c_int,
        addr: *mut sockaddr,
        addrlen: *mut socklen_t,
    ) -> ssize_t;
    pub fn sendmsg(fd: c_int, msg: *const msghdr, flags: c_int) -> ssize_t;
    pub fn recvmsg(fd: c_int, msg: *mut msghdr, flags: c_int) -> ssize_t;
    pub fn shutdown(socket: c_int, how: c_int) -> c_int;
    pub fn setsockopt(socket: c_int, level: c_int, name: c_int, value: *const c_void, option_len: socklen_t) -> c_int;
    pub fn getsockopt(socket: c_int, level: c_int, name: c_int, value: *mut c_void, option_len: *mut socklen_t) -> c_int;
    pub fn getenv(s: *const c_char) -> *mut c_char;
    pub fn setenv(name: *const c_char, val: *const c_char, overwrite: c_int) -> c_int;
    pub fn unsetenv(name: *const c_char) -> c_int;
    pub fn __errno_location() -> *mut c_int;
    pub fn pthread_self() -> pthread_t;
    pub fn pthread_key_create(key: *mut u32, dtor: Option<unsafe extern "C" fn(*mut c_void)>) -> c_int;
    pub fn pthread_key_delete(key: u32) -> c_int;
    pub fn pthread_getspecific(key: u32) -> *mut c_void;
    pub fn pthread_setspecific(key: u32, value: *const c_void) -> c_int;
}

/// What `dladdr` says of an address: the program or library it is in, and the
/// nearest symbol that one offers to others.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Dl_info {
    pub dli_fname: *const c_char,
    pub dli_fbase: *mut c_void,
    pub dli_sname: *const c_char,
    pub dli_saddr: *mut c_void,
}

// Silica's own, below the C library's functions: each gives an error number
// (zero: none) instead of setting `errno`.
extern "C" {
    pub fn dladdr(addr: *const c_void, info: *mut Dl_info) -> c_int;

    /// Sleep while `*word == expected`, at most `secs` and `nanos` if
    /// `has_timeout`.
    pub fn __silica_sys_futex_wait(word: *const i32, expected: i32, has_timeout: i32, secs: i64, nanos: i64) -> i32;
    /// Wake one thread, or `all`, that sleep on `word`, which is not read.
    pub fn __silica_sys_futex_wake(word: *const i32, all: i32) -> i32;
    /// Copy the start option `key` to `out`: its whole length, or -1 if the
    /// program was started without it.
    pub fn __silica_sys_native_option(key: *const u8, key_len: usize, out: *mut u8, out_cap: usize) -> isize;
}
