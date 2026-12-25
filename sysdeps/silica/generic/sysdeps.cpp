#include <abi-bits/errno.h>
#include <abi-bits/fcntl.h>
#include <abi-bits/limits.h>
#include <abi-bits/poll.h>
#include <abi-bits/stat.h>
#include <abi-bits/utsname.h>
#include <abi-bits/vm-flags.h>
#include <bits/ensure.h>
#include <fcntl.h>
#include <limits.h>
#include <mlibc/all-sysdeps.hpp>
#include <mlibc/spawn-types.hpp>
#include <mlibc/tcb.hpp>
#include <poll.h>
#include <pthread.h>
#include <silica/flock.h>
#include <silica/futex.h>
#include <silica/sysdeps_abi.h>
#include <signal.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/resource.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>

namespace mlibc {

void Sysdeps<LibcLog>::operator()(const char *msg) {
	if (!msg)
		return;
	__silica_sys_log(msg, strlen(msg));
	__silica_sys_log("\n", 1);
}

[[noreturn]] void Sysdeps<LibcPanic>::operator()() {
	sysdep<LibcLog>("mlibc: fatal panic");
	__silica_sys_exit(-2);
	__builtin_unreachable();
}

int Sysdeps<TcbSet>::operator()(void *pointer) {
	if (!pointer)
		return EINVAL;
#if defined(__aarch64__)
	void *tp = reinterpret_cast<char *>(pointer) + sizeof(Tcb) - TP_TCB_OFFSET;
#else
	void *tp = pointer;
#endif
	return __silica_sys_tcb_set(tp);
}

[[noreturn]] void Sysdeps<Exit>::operator()(int status) {
	__silica_sys_exit(status);
	__builtin_unreachable();
}

void Sysdeps<Yield>::operator()() {
	__silica_sys_yield();
}

pid_t Sysdeps<GetPid>::operator()() {
	return static_cast<pid_t>(__silica_sys_getpid());
}

pid_t Sysdeps<GetTid>::operator()() {
	return static_cast<pid_t>(__silica_sys_gettid());
}

pid_t Sysdeps<FutexTid>::operator()() {
	return static_cast<pid_t>(__silica_sys_gettid());
}

int Sysdeps<FutexWait>::operator()(int *pointer, int expected, const struct timespec *time) {
	if (time)
		return __silica_sys_futex_wait(pointer, expected, 1, time->tv_sec, time->tv_nsec);
	return __silica_sys_futex_wait(pointer, expected, 0, 0, 0);
}

int Sysdeps<FutexWake>::operator()(int *pointer, bool all) {
	return __silica_sys_futex_wake(pointer, all ? 1 : 0);
}

int Sysdeps<ClockGet>::operator()(int clock, time_t *secs, long *nanos) {
	int64_t s = 0, n = 0;
	int err = __silica_sys_clock_get(clock, &s, &n);
	if (err)
		return err;
	*secs = static_cast<time_t>(s);
	*nanos = static_cast<long>(n);
	return 0;
}

int Sysdeps<GetRusage>::operator()(int scope, struct rusage *usage) {
	if (scope != RUSAGE_SELF && scope != RUSAGE_CHILDREN)
		return EINVAL;
	memset(usage, 0, sizeof(*usage));
	if (scope == RUSAGE_CHILDREN)
		return 0;
	int64_t s = 0, n = 0;
	if (int err = __silica_sys_clock_get(CLOCK_PROCESS_CPUTIME_ID, &s, &n))
		return err;
	usage->ru_utime.tv_sec = s;
	usage->ru_utime.tv_usec = n / 1000;
	return 0;
}

int Sysdeps<ClockGetres>::operator()(int clock, time_t *secs, long *nanos) {
	switch (clock) {
		case CLOCK_REALTIME:
		case CLOCK_REALTIME_COARSE:
		case CLOCK_MONOTONIC:
		case CLOCK_MONOTONIC_RAW:
		case CLOCK_MONOTONIC_COARSE:
		case CLOCK_BOOTTIME:
		case CLOCK_PROCESS_CPUTIME_ID:
		case CLOCK_THREAD_CPUTIME_ID:
			break;
		default:
			return EINVAL;
	}
	if (secs)
		*secs = 0;
	if (nanos)
		*nanos = 1;
	return 0;
}

int Sysdeps<Sleep>::operator()(time_t *secs, long *nanos) {
	if (!secs || !nanos)
		return EFAULT;
	int err = __silica_sys_sleep(*secs, *nanos);
	if (!err) {
		*secs = 0;
		*nanos = 0;
	}
	return err;
}

int Sysdeps<GetEntropy>::operator()(void *buffer, size_t length) {
	return __silica_sys_getentropy(buffer, length);
}

int Sysdeps<Sysconf>::operator()(int num, long *ret) {
	switch (num) {
		case _SC_PAGESIZE:
			*ret = 4096;
			return 0;
		case _SC_NPROCESSORS_ONLN:
		case _SC_NPROCESSORS_CONF:
			*ret = static_cast<long>(__silica_sys_num_cpus());
			return 0;
		case _SC_OPEN_MAX:
			*ret = OPEN_MAX;
			return 0;
		case _SC_CLK_TCK:
			*ret = 100;
			return 0;
		case _SC_PHYS_PAGES:
		case _SC_AVPHYS_PAGES: {
			*ret = static_cast<long>(__silica_sys_mem_available() / 4096);
			return 0;
		}
		default:
			return EINVAL;
	}
}

#ifndef MLIBC_BUILDING_RTLD
int Sysdeps<Uname>::operator()(struct utsname *buf) {
	if (!buf)
		return EFAULT;
	memset(buf, 0, sizeof(*buf));
	strcpy(buf->sysname, "Silica");
	strcpy(buf->nodename, "silica");
	strcpy(buf->release, "0.1");
	strcpy(buf->version, "Silica");
#if defined(__aarch64__)
	strcpy(buf->machine, "aarch64");
#elif defined(__riscv)
	strcpy(buf->machine, "riscv64");
#else
#if defined(__amd64__)
	strcpy(buf->machine, "amd64");
#elif defined(__aarch64__)
	strcpy(buf->machine, "aarch64");
#else
#error Unsupported Silica machine
#endif
#endif
	return 0;
}
#endif

int Sysdeps<AnonAllocate>::operator()(size_t size, void **pointer) {
	return __silica_sys_anon_alloc(size, pointer);
}

int Sysdeps<AnonFree>::operator()(void *pointer, size_t size) {
	return __silica_sys_anon_free(pointer, size);
}

int Sysdeps<VmMap>::operator()(void *hint, size_t size, int prot, int flags, int fd, off_t offset, void **window) {
	return __silica_sys_vm_map(hint, size, prot, flags, fd, offset, window);
}

int Sysdeps<VmUnmap>::operator()(void *pointer, size_t size) {
	return __silica_sys_vm_unmap(pointer, size);
}

int Sysdeps<VmProtect>::operator()(void *pointer, size_t size, int prot) {
	return __silica_sys_vm_protect(pointer, size, prot);
}

#ifndef MLIBC_BUILDING_RTLD
int Sysdeps<Madvise>::operator()(void *addr, size_t length, int advice) {
	return __silica_sys_vm_madvise(addr, length, advice);
}

int Sysdeps<PosixMadvise>::operator()(void *addr, size_t length, int advice) {
	(void)addr;
	(void)length;
	return advice >= POSIX_MADV_NORMAL && advice <= POSIX_MADV_DONTNEED ? 0 : EINVAL;
}
#endif

int Sysdeps<Isatty>::operator()(int fd) {
	(void)fd;
	return ENOTTY;
}

int Sysdeps<Open>::operator()(const char *pathname, int flags, mode_t mode, int *fd) {
	return __silica_sys_openat(AT_FDCWD, pathname, flags, mode, fd);
}

int Sysdeps<Openat>::operator()(int dirfd, const char *path, int flags, mode_t mode, int *fd) {
	return __silica_sys_openat(dirfd, path, flags, mode, fd);
}

int Sysdeps<OpenDir>::operator()(const char *path, int *handle) {
	return __silica_sys_openat(AT_FDCWD, path, O_RDONLY | O_DIRECTORY, 0, handle);
}

int Sysdeps<ReadEntries>::operator()(int handle, void *buffer, size_t max_size, size_t *bytes_read) {
	return __silica_sys_read_entries(handle, buffer, max_size, bytes_read);
}

int Sysdeps<Read>::operator()(int fd, void *buf, size_t count, ssize_t *bytes_read) {
	return __silica_sys_read(fd, buf, count, bytes_read);
}

int Sysdeps<Pread>::operator()(int fd, void *buf, size_t n, off_t off, ssize_t *bytes_read) {
	return __silica_sys_pread(fd, buf, n, off, bytes_read);
}

int Sysdeps<Readv>::operator()(int fd, const struct iovec *iovs, int iovc, ssize_t *bytes_read) {
	if (iovc < 0)
		return EINVAL;
	ssize_t total = 0;
	for (int i = 0; i < iovc; i++) {
		ssize_t n = 0;
		int err = __silica_sys_read(fd, iovs[i].iov_base, iovs[i].iov_len, &n);
		if (err) {
			if (total > 0) {
				*bytes_read = total;
				return 0;
			}
			return err;
		}
		total += n;
		if (static_cast<size_t>(n) < iovs[i].iov_len)
			break;
	}
	*bytes_read = total;
	return 0;
}

int Sysdeps<Write>::operator()(int fd, const void *buf, size_t count, ssize_t *bytes_written) {
	return __silica_sys_write(fd, buf, count, bytes_written);
}

int Sysdeps<Pwrite>::operator()(int fd, const void *buf, size_t n, off_t off, ssize_t *bytes_written) {
	return __silica_sys_pwrite(fd, buf, n, off, bytes_written);
}

int Sysdeps<Writev>::operator()(int fd, const struct iovec *iovs, int iovc, ssize_t *bytes_written) {
	if (iovc < 0)
		return EINVAL;
	ssize_t total = 0;
	for (int i = 0; i < iovc; i++) {
		ssize_t n = 0;
		int err = __silica_sys_write(fd, iovs[i].iov_base, iovs[i].iov_len, &n);
		if (err) {
			if (total > 0) {
				*bytes_written = total;
				return 0;
			}
			return err;
		}
		total += n;
		if (static_cast<size_t>(n) < iovs[i].iov_len)
			break;
	}
	*bytes_written = total;
	return 0;
}

int Sysdeps<Seek>::operator()(int fd, off_t offset, int whence, off_t *new_offset) {
	int64_t out = 0;
	int err = __silica_sys_seek(fd, offset, whence, &out);
	if (err)
		return err;
	*new_offset = static_cast<off_t>(out);
	return 0;
}

int Sysdeps<Close>::operator()(int fd) {
	return __silica_sys_close(fd);
}

int Sysdeps<Stat>::operator()(mlibc::fsfd_target fsfdt, int fd, const char *path, int flags, struct stat *statbuf) {
	if (!statbuf)
		return EFAULT;
	int32_t target = 0;
	switch (fsfdt) {
		case mlibc::fsfd_target::path: target = STAT_TARGET_PATH; break;
		case mlibc::fsfd_target::fd: target = STAT_TARGET_FD; break;
		case mlibc::fsfd_target::fd_path: target = STAT_TARGET_FD_PATH; break;
		default: return EINVAL;
	}
	struct silica_stat_abi s{};
	int err = __silica_sys_stat(target, fd, path, flags, &s);
	if (err)
		return err;
	memset(statbuf, 0, sizeof(*statbuf));
	statbuf->st_dev = s.volume;
	statbuf->st_ino = s.id;
	statbuf->st_nlink = 1;
	statbuf->st_mode = s.kind | (s.readonly ? 0444 : 0644);
	if (s.kind == S_IFDIR)
		statbuf->st_mode |= 0111;
	statbuf->st_size = static_cast<off_t>(s.size);
	statbuf->st_blksize = 4096;
	statbuf->st_blocks = static_cast<blkcnt_t>((s.size + 511) / 512);
	statbuf->st_atim.tv_sec = static_cast<time_t>(s.modified_ns / 1000000000ULL);
	statbuf->st_atim.tv_nsec = static_cast<long>(s.modified_ns % 1000000000ULL);
	statbuf->st_mtim = statbuf->st_atim;
	statbuf->st_ctim = statbuf->st_atim;
	return 0;
}

int Sysdeps<Access>::operator()(const char *path, int mode) {
	return sysdep<Faccessat>(AT_FDCWD, path, mode, 0);
}

int Sysdeps<Faccessat>::operator()(int dirfd, const char *pathname, int mode, int flags) {
	struct silica_stat_abi s{};
	int32_t target = (dirfd == AT_FDCWD) ? STAT_TARGET_PATH : STAT_TARGET_FD_PATH;
	int err = __silica_sys_stat(target, dirfd, pathname, flags, &s);
	if (err)
		return err;
	if ((mode & W_OK) && s.readonly)
		return EACCES;
	if ((mode & X_OK) && S_ISREG(s.kind)) {
		if (dirfd != AT_FDCWD && pathname[0] != '/')
			return ENOTSUP;
		if (__silica_sys_native_may_run(reinterpret_cast<const uint8_t *>(pathname), strlen(pathname)))
			return EACCES;
	}
	return 0;
}

int Sysdeps<Dup>::operator()(int fd, int flags, int *newfd) {
	return __silica_sys_dup(fd, flags, newfd);
}

int Sysdeps<Dup2>::operator()(int fd, int flags, int newfd) {
	return __silica_sys_dup2(fd, flags, newfd);
}

int Sysdeps<Fcntl>::operator()(int fd, int request, va_list args, int *result) {
	int64_t arg = 0;
	if (request == F_DUPFD || request == F_DUPFD_CLOEXEC || request == F_SETFD || request == F_SETFL)
		arg = va_arg(args, int);
	else if (request == F_GETLK || request == F_SETLK || request == F_SETLKW)
		arg = static_cast<int64_t>(reinterpret_cast<intptr_t>(va_arg(args, void *)));
	return __silica_sys_fcntl(fd, request, arg, result);
}

int Sysdeps<Flock>::operator()(int fd, int options) {
	return __silica_sys_flock(fd, options);
}

int Sysdeps<Fsync>::operator()(int fd) {
	return __silica_sys_fsync(fd);
}

int Sysdeps<Fdatasync>::operator()(int fd) {
	return __silica_sys_fsync(fd);
}

int Sysdeps<Truncate>::operator()(const char *path, off_t length) {
	if (length < 0)
		return EINVAL;
	return __silica_sys_truncate(path, static_cast<uint64_t>(length));
}

int Sysdeps<Ftruncate>::operator()(int fd, size_t size) {
	return __silica_sys_ftruncate(fd, static_cast<uint64_t>(size));
}

int Sysdeps<Utimensat>::operator()(
    int dirfd, const char *pathname, const struct timespec times[2], int flags
) {
	if (flags & ~(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH))
		return EINVAL;
	uint64_t modified = 0;
	if (!times || times[1].tv_nsec == UTIME_NOW) {
		time_t secs;
		long nanos;
		if (int err = sysdep<ClockGet>(CLOCK_REALTIME, &secs, &nanos); err)
			return err;
		modified = static_cast<uint64_t>(secs) * 1000000000ULL + static_cast<uint64_t>(nanos);
	} else if (times[1].tv_nsec == UTIME_OMIT) {
		return times[0].tv_nsec == UTIME_OMIT ? 0 : ENOTSUP;
	} else {
		if (times[1].tv_nsec < 0 || times[1].tv_nsec >= 1000000000L || times[1].tv_sec < 0)
			return EINVAL;
		if (__builtin_mul_overflow(static_cast<uint64_t>(times[1].tv_sec), 1000000000ULL, &modified)
		    || __builtin_add_overflow(modified, static_cast<uint64_t>(times[1].tv_nsec), &modified))
			return EOVERFLOW;
	}
	int32_t target = dirfd == AT_FDCWD ? STAT_TARGET_PATH : STAT_TARGET_FD_PATH;
	if (!pathname || (!*pathname && (flags & AT_EMPTY_PATH)))
		target = STAT_TARGET_FD;
	return __silica_sys_set_modified(target, dirfd, pathname, modified);
}

int Sysdeps<Mkdir>::operator()(const char *path, mode_t mode) {
	return __silica_sys_mkdirat(AT_FDCWD, path, mode);
}

int Sysdeps<Mkdirat>::operator()(int dirfd, const char *path, mode_t mode) {
	return __silica_sys_mkdirat(dirfd, path, mode);
}

int Sysdeps<Rmdir>::operator()(const char *path) {
	return __silica_sys_unlinkat(AT_FDCWD, path, AT_REMOVEDIR);
}

int Sysdeps<Unlinkat>::operator()(int dirfd, const char *path, int flags) {
	return __silica_sys_unlinkat(dirfd, path, flags);
}

int Sysdeps<Rename>::operator()(const char *path, const char *new_path) {
	return __silica_sys_renameat(AT_FDCWD, path, AT_FDCWD, new_path, 1);
}

int Sysdeps<Renameat>::operator()(int olddirfd, const char *old_path, int newdirfd, const char *new_path) {
	return __silica_sys_renameat(olddirfd, old_path, newdirfd, new_path, 1);
}

int Sysdeps<GetCwd>::operator()(char *buffer, size_t size) {
	return __silica_sys_getcwd(buffer, size);
}

int Sysdeps<Chdir>::operator()(const char *path) {
	return __silica_sys_chdir(path);
}

int Sysdeps<Pipe>::operator()(int *fds, int flags) {
	return __silica_sys_pipe(fds, flags);
}

int Sysdeps<Socket>::operator()(int family, int type, int protocol, int *fd) {
	return __silica_sys_socket(family, type, protocol, fd);
}

int Sysdeps<Bind>::operator()(int fd, const struct sockaddr *addr_ptr, socklen_t addr_length) {
	return __silica_sys_bind(fd, addr_ptr, addr_length);
}

int Sysdeps<Listen>::operator()(int fd, int backlog) {
	return __silica_sys_listen(fd, backlog);
}

int Sysdeps<Accept>::operator()(int fd, int *newfd, struct sockaddr *addr_ptr, socklen_t *addr_length, int flags) {
	uint32_t len = addr_length ? *addr_length : 0;
	int err = __silica_sys_accept(fd, newfd, addr_ptr, addr_length ? &len : nullptr, flags);
	if (!err && addr_length)
		*addr_length = len;
	return err;
}

int Sysdeps<Connect>::operator()(int fd, const struct sockaddr *addr_ptr, socklen_t addr_length) {
	return __silica_sys_connect(fd, addr_ptr, addr_length);
}

int Sysdeps<Sendto>::operator()(int fd, const void *buffer, size_t size, int flags, const struct sockaddr *sock_addr, socklen_t addr_length, ssize_t *length) {
	return __silica_sys_sendto(fd, buffer, size, flags, sock_addr, addr_length, length);
}

namespace {

struct Gathered {
	char *data = nullptr;
	size_t size = 0;
	bool owned = false;

	int init(const struct msghdr *hdr) {
		if (hdr->msg_iovlen < 0 || hdr->msg_iovlen > IOV_MAX)
			return EMSGSIZE;
		for (int i = 0; i < hdr->msg_iovlen; i++) {
			if (__builtin_add_overflow(size, hdr->msg_iov[i].iov_len, &size))
				return EINVAL;
		}
		if (hdr->msg_iovlen == 1) {
			data = static_cast<char *>(hdr->msg_iov[0].iov_base);
			return 0;
		}
		if (!size)
			return 0;
		data = static_cast<char *>(__silica_sys_malloc(size));
		owned = true;
		return data ? 0 : ENOMEM;
	}

	~Gathered() {
		if (owned)
			__silica_sys_free(data);
	}
};

}

int Sysdeps<MsgSend>::operator()(int fd, const struct msghdr *hdr, int flags, ssize_t *length) {
	if (!hdr)
		return EFAULT;
	if (hdr->msg_controllen)
		return EOPNOTSUPP;
	Gathered all;
	if (int err = all.init(hdr))
		return err;
	if (all.owned) {
		size_t at = 0;
		for (int i = 0; i < hdr->msg_iovlen; i++) {
			memcpy(all.data + at, hdr->msg_iov[i].iov_base, hdr->msg_iov[i].iov_len);
			at += hdr->msg_iov[i].iov_len;
		}
	}
	return __silica_sys_sendto(fd, all.data, all.size, flags, hdr->msg_name, hdr->msg_namelen, length);
}

int Sysdeps<Recvfrom>::operator()(int fd, void *buffer, size_t size, int flags, struct sockaddr *sock_addr, socklen_t *addr_length, ssize_t *length) {
	uint32_t len = addr_length ? *addr_length : 0;
	int err = __silica_sys_recvfrom(fd, buffer, size, flags, sock_addr, addr_length ? &len : nullptr, length);
	if (!err && addr_length)
		*addr_length = len;
	return err;
}

int Sysdeps<MsgRecv>::operator()(int fd, struct msghdr *hdr, int flags, ssize_t *length) {
	if (!hdr)
		return EFAULT;
	Gathered all;
	if (int err = all.init(hdr))
		return err;
	uint32_t namelen = hdr->msg_namelen;
	int32_t said = 0;
	int err = __silica_sys_recvmsg(
		fd, all.data, all.size, flags, hdr->msg_name, hdr->msg_name ? &namelen : nullptr, length, &said
	);
	if (err)
		return err;
	if (all.owned) {
		size_t left = static_cast<size_t>(*length);
		const char *from = all.data;
		for (int i = 0; i < hdr->msg_iovlen && left; i++) {
			size_t n = hdr->msg_iov[i].iov_len < left ? hdr->msg_iov[i].iov_len : left;
			memcpy(hdr->msg_iov[i].iov_base, from, n);
			from += n;
			left -= n;
		}
	}
	if (hdr->msg_name)
		hdr->msg_namelen = namelen;
	hdr->msg_controllen = 0;
	hdr->msg_flags = said;
	return 0;
}

int Sysdeps<Shutdown>::operator()(int sockfd, int how) {
	return __silica_sys_shutdown(sockfd, how);
}

int Sysdeps<Sockname>::operator()(int fd, struct sockaddr *addr_ptr, socklen_t max_addr_length, socklen_t *actual_length) {
	uint32_t actual = 0;
	int err = __silica_sys_sockname(fd, addr_ptr, max_addr_length, &actual, 0);
	if (!err && actual_length)
		*actual_length = actual;
	return err;
}

int Sysdeps<Peername>::operator()(int fd, struct sockaddr *addr_ptr, socklen_t max_addr_length, socklen_t *actual_length) {
	uint32_t actual = 0;
	int err = __silica_sys_sockname(fd, addr_ptr, max_addr_length, &actual, 1);
	if (!err && actual_length)
		*actual_length = actual;
	return err;
}

int Sysdeps<GetSockopt>::operator()(int fd, int layer, int number, void *__restrict buffer, socklen_t *__restrict size) {
	uint32_t len = size ? *size : 0;
	int err = __silica_sys_getsockopt(fd, layer, number, buffer, size ? &len : nullptr);
	if (!err && size)
		*size = len;
	return err;
}

int Sysdeps<SetSockopt>::operator()(int fd, int layer, int number, const void *buffer, socklen_t size) {
	return __silica_sys_setsockopt(fd, layer, number, buffer, size);
}

int Sysdeps<Poll>::operator()(struct pollfd *fds, nfds_t count, int timeout, int *num_events) {
	int64_t timeout_ns = (timeout < 0) ? -1 : static_cast<int64_t>(timeout) * 1000000LL;
	return __silica_sys_poll(reinterpret_cast<struct silica_pollfd_abi *>(fds), count, timeout_ns, num_events);
}

int Sysdeps<Ppoll>::operator()(struct pollfd *fds, nfds_t count, const struct timespec *ts, const sigset_t *mask, int *num_events) {
	(void)mask;
	int64_t timeout_ns = -1;
	if (ts) {
		if (ts->tv_sec < 0 || ts->tv_nsec < 0 || ts->tv_nsec >= 1000000000L)
			return EINVAL;
		timeout_ns = static_cast<int64_t>(ts->tv_sec) * 1000000000LL + static_cast<int64_t>(ts->tv_nsec);
	}
	return __silica_sys_poll(reinterpret_cast<struct silica_pollfd_abi *>(fds), count, timeout_ns, num_events);
}

#ifndef MLIBC_BUILDING_RTLD
int Sysdeps<Pselect>::operator()(int num_fds, fd_set *read_set, fd_set *write_set, fd_set *except_set, const struct timespec *timeout, const sigset_t *sigmask, int *num_events) {
	(void)sigmask;
	if (num_fds < 0 || num_fds > FD_SETSIZE)
		return EINVAL;
	struct silica_pollfd_abi stack_pfds[64];
	struct silica_pollfd_abi *pfds = stack_pfds;
	size_t cap = 64;
	size_t n = 0;
	for (int fd = 0; fd < num_fds; fd++) {
		int16_t ev = 0;
		if (read_set && FD_ISSET(fd, read_set)) ev |= POLLIN;
		if (write_set && FD_ISSET(fd, write_set)) ev |= POLLOUT;
		if (except_set && FD_ISSET(fd, except_set)) ev |= POLLPRI;
		if (ev != 0) {
			if (n == cap) {
				size_t new_cap = cap * 2;
				auto *grown = static_cast<struct silica_pollfd_abi *>(__silica_sys_malloc(new_cap * sizeof(*pfds)));
				if (!grown) {
					if (pfds != stack_pfds)
						__silica_sys_free(pfds);
					return ENOMEM;
				}
				memcpy(grown, pfds, n * sizeof(*pfds));
				if (pfds != stack_pfds)
					__silica_sys_free(pfds);
				pfds = grown;
				cap = new_cap;
			}
			pfds[n++] = {fd, ev, 0};
		}
	}
	int64_t timeout_ns = -1;
	if (timeout) {
		if (timeout->tv_sec < 0 || timeout->tv_nsec < 0 || timeout->tv_nsec >= 1000000000L) {
			if (pfds != stack_pfds)
				__silica_sys_free(pfds);
			return EINVAL;
		}
		timeout_ns = static_cast<int64_t>(timeout->tv_sec) * 1000000000LL + static_cast<int64_t>(timeout->tv_nsec);
	}
	int32_t ready = 0;
	int err = __silica_sys_poll(pfds, n, timeout_ns, &ready);
	if (err) {
		if (pfds != stack_pfds)
			__silica_sys_free(pfds);
		return err;
	}
	if (read_set) FD_ZERO(read_set);
	if (write_set) FD_ZERO(write_set);
	if (except_set) FD_ZERO(except_set);
	int total = 0;
	for (size_t i = 0; i < n; i++) {
		if (read_set && (pfds[i].revents & (POLLIN | POLLHUP | POLLERR))) {
			FD_SET(pfds[i].fd, read_set);
			total++;
		}
		if (write_set && (pfds[i].revents & (POLLOUT | POLLERR))) {
			FD_SET(pfds[i].fd, write_set);
			total++;
		}
		if (except_set && (pfds[i].revents & (POLLPRI | POLLERR))) {
			FD_SET(pfds[i].fd, except_set);
			total++;
		}
	}
	if (pfds != stack_pfds)
		__silica_sys_free(pfds);
	*num_events = total;
	return 0;
}
#endif

int Sysdeps<Ioctl>::operator()(int fd, unsigned long request, void *arg, int *result) {
	return __silica_sys_ioctl(fd, request, arg, result);
}

int Sysdeps<InetConfigured>::operator()(bool *ipv4, bool *ipv6) {
	int32_t v4 = 0, v6 = 0;
	int err = __silica_sys_inet_configured(&v4, &v6);
	if (err)
		return err;
	if (ipv4) *ipv4 = (v4 != 0);
	if (ipv6) *ipv6 = (v6 != 0);
	return 0;
}

int Sysdeps<GetRlimit>::operator()(int resource, struct rlimit *limit) {
	if (!limit)
		return EFAULT;
	switch (resource) {
	case RLIMIT_NOFILE:
		limit->rlim_cur = OPEN_MAX;
		limit->rlim_max = OPEN_MAX;
		return 0;
	case RLIMIT_STACK: {
		void *stack_base = nullptr;
		size_t stack_size = 0;
		if (__silica_sys_main_stack_info(&stack_base, &stack_size) != 0 || stack_size == 0) {
			uint64_t avail = __silica_sys_mem_available();
			stack_size = avail >= (16ULL << 20) ? 0x80000 : 0x10000;
		}
		limit->rlim_cur = stack_size;
		limit->rlim_max = stack_size;
		return 0;
	}
	case RLIMIT_AS:
	case RLIMIT_DATA: {
		uint64_t avail = __silica_sys_mem_available();
		limit->rlim_cur = avail;
		limit->rlim_max = avail;
		return 0;
	}
	case RLIMIT_CORE:
		limit->rlim_cur = 0;
		limit->rlim_max = 0;
		return 0;
	case RLIMIT_FSIZE:
	case RLIMIT_CPU:
		limit->rlim_cur = RLIM_INFINITY;
		limit->rlim_max = RLIM_INFINITY;
		return 0;
	default:
		return EINVAL;
	}
}

#ifndef MLIBC_BUILDING_RTLD
int Sysdeps<PosixSpawn>::operator()(
    pid_t *child, const char *path, bool search, const posix_spawn_file_actions_t *actions,
    const posix_spawnattr_t *attributes, char *const argv[], char *const envp[]
) {
	if (attributes) {
		auto attr = __mlibc_spawnattr::from(attributes);
		if (attr->__flags & ~(POSIX_SPAWN_SETSIGDEF | POSIX_SPAWN_SETSIGMASK))
			return ENOTSUP;
		sigset_t none{};
		if ((attr->__flags & POSIX_SPAWN_SETSIGMASK) && memcmp(&attr->__mask, &none, sizeof none))
			return ENOTSUP;
	}
	frg::vector<silica_spawn_action, MemoryAllocator> list{getAllocator()};
	if (actions) {
		for (auto &op : __mlibc_spawn_file_actions::from(actions)->ops) {
			if (op.cmd == FDOP_FCHDIR)
				return ENOTSUP;
			list.push_back({op.cmd, op.fd, op.srcfd, op.oflag, op.path.data()});
		}
	}
	const char *where = nullptr;
	if (search) {
		where = getenv("PATH");
		if (!where)
			where = "";
	}
	return __silica_sys_spawn(path, where, argv, envp, list.data(), list.size(), child);
}

int Sysdeps<Waitpid>::operator()(pid_t pid, int *status, int flags, struct rusage *ru, pid_t *ret_pid) {
	int32_t how = 0;
	if (int err = __silica_sys_waitpid(pid, flags, &how, ret_pid); err)
		return err;
	if (status)
		*status = how;
	if (ru)
		memset(ru, 0, sizeof(*ru));
	return 0;
}
#endif

}

extern "C" int __silica_helper_start(uintptr_t *thread, void *(*run)(void *), void *argument) {
#ifdef MLIBC_BUILDING_RTLD
	(void)thread;
	(void)run;
	(void)argument;
	return ENOSYS;
#else
	pthread_attr_t attributes;
	pthread_attr_init(&attributes);
	pthread_attr_setstacksize(&attributes, 0x10000);
	pthread_t made;
	int error = pthread_create(&made, &attributes, run, argument);
	pthread_attr_destroy(&attributes);
	if (!error)
		*thread = reinterpret_cast<uintptr_t>(made);
	return error;
#endif
}

extern "C" void __silica_helper_join(uintptr_t thread) {
#ifdef MLIBC_BUILDING_RTLD
	(void)thread;
#else
	pthread_join(reinterpret_cast<pthread_t>(thread), nullptr);
#endif
}

#ifndef MLIBC_BUILDING_RTLD
extern "C" ssize_t getrandom(void *buffer, size_t length, unsigned int flags) {
	if (flags & ~(GRND_NONBLOCK | GRND_RANDOM)) {
		errno = EINVAL;
		return -1;
	}
	if (length == 0)
		return 0;
	if (!buffer) {
		errno = EFAULT;
		return -1;
	}
	uint8_t *out = static_cast<uint8_t *>(buffer);
	size_t done = 0;
	while (done < length) {
		size_t chunk = length - done;
		if (chunk > 256)
			chunk = 256;
		int err = __silica_sys_getentropy(out + done, chunk);
		if (err) {
			errno = err;
			return done > 0 ? static_cast<ssize_t>(done) : -1;
		}
		done += chunk;
	}
	return static_cast<ssize_t>(done);
}

extern "C" int silica_futex_wait(const int *word, int expected, int has_timeout, int64_t secs, int64_t nanos) {
	return __silica_sys_futex_wait(const_cast<int32_t *>(word), expected, has_timeout, secs, nanos);
}

extern "C" int silica_futex_wake(const int *word, int all) {
	return __silica_sys_futex_wake(const_cast<int32_t *>(word), all);
}

extern "C" int silica_flock_timed(int fd, int operation, uint64_t timeout_ns) {
	int err = __silica_sys_flock_timed(fd, operation, timeout_ns);
	if (err) {
		errno = err;
		return -1;
	}
	return 0;
}
#endif
