#ifndef _SILICA_SYSDEPS_ABI_H
#define _SILICA_SYSDEPS_ABI_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

/* What __silica_sys_stat is asked about. */
#define STAT_TARGET_PATH    1
#define STAT_TARGET_FD      2
#define STAT_TARGET_FD_PATH 3

struct silica_stat_abi {
	uint64_t volume; /* st_dev */
	uint64_t id;     /* st_ino */
	uint64_t size;
	uint64_t modified_ns;
	uint32_t kind;   /* S_IF* */
	int32_t readonly;
};

struct silica_fault;

struct silica_pollfd_abi {
	int32_t fd;
	int16_t events;
	int16_t revents;
};

/* Capability-scoped dynamic library loader (silica.pkg.Loader) */
int32_t __silica_sys_loader_open(const char *soname, size_t len, int32_t *fd_out);

/* Core process, logging, clocks, entropy */
void __silica_sys_log(const char *msg, size_t len);
_Noreturn void __silica_sys_exit(int32_t status);
void __silica_sys_yield(void);
int32_t __silica_sys_getpid(void);
int32_t __silica_sys_gettid(void);
int32_t __silica_sys_clock_get(int32_t clock, int64_t *secs, int64_t *nanos);
int32_t __silica_sys_sleep(int64_t secs, int64_t nanos);
int32_t __silica_sys_getentropy(void *buf, size_t len);
uint64_t __silica_sys_num_cpus(void);
uint64_t __silica_sys_mem_available(void);

/* Memory (backed by process Untyped + Frame mapping, W^X enforced) */
void *__silica_sys_malloc(size_t size);
void *__silica_sys_malloc_aligned(size_t size, size_t align);
void __silica_sys_free(void *ptr);
int32_t __silica_sys_anon_alloc(size_t size, void **out);
int32_t __silica_sys_anon_free(void *ptr, size_t size);
int32_t __silica_sys_vm_map(void *hint, size_t size, int32_t prot, int32_t flags, int32_t fd, int64_t offset, void **out);
int32_t __silica_sys_vm_unmap(void *ptr, size_t size);
int32_t __silica_sys_vm_protect(void *ptr, size_t size, int32_t prot);
int32_t __silica_sys_vm_madvise(void *ptr, size_t size, int32_t advice);

/* Threads, TLS/TCB, futex */
int32_t __silica_sys_tcb_set(void *tp);
int32_t __silica_sys_thread_spawn(
	void (*enter)(void *, void *, void *),
	void *entry,
	void *user_arg,
	void *tcb,
	void *tp,
	void *stack_top,
	void *stack_alloc_base,
	size_t stack_alloc_len,
	int32_t *tid_out
);
void __silica_sys_threads_reap(void); /* takes back the memory of threads that ended */
void __silica_sys_threads_reap_wait(void); /* blocks until exited threads park and reclaims them */
_Noreturn void __silica_sys_thread_exit(void);
int32_t __silica_sys_main_stack_info(void **stack_base_out, size_t *stack_size_out);
int32_t __silica_sys_futex_wait(int32_t *word, int32_t expected, int32_t has_timeout, int64_t secs, int64_t nanos);
int32_t __silica_sys_futex_wake(int32_t *word, int32_t all);
int32_t __silica_sys_fault_handle(
	uintptr_t (*handler)(const struct silica_fault *),
	int32_t (*spawn)(void *(*entry)(void *), void *arg)
);
struct silica_fault_action;
int32_t __silica_sys_fault_handle_ex(
	int (*handler)(const struct silica_fault *, struct silica_fault_action *),
	int32_t (*spawn)(void *(*entry)(void *), void *arg)
);
int32_t __silica_sys_thread_setname(int32_t tid, const char *name);
int32_t __silica_sys_thread_getname(int32_t tid, char *buf, size_t len);
void __silica_sys_cpu_features(uint64_t out[4]);

/* Children of this program's. The list of actions is applied in its order to
 * a table of the caller's descriptors: 1 closes `fd`, 2 makes it what `from`
 * is, 3 opens `path` there with `flags`, 4 goes to the directory `path`.
 * With `search`, a list of directories as in PATH, `name` is looked for there. */
struct silica_spawn_action {
	int32_t kind;
	int32_t fd;
	int32_t from;
	int32_t flags;
	const char *path;
};
int32_t __silica_sys_spawn(const char *name, const char *search, const char *const *args, const char *const *env,
	const struct silica_spawn_action *actions, size_t count, int32_t *pid);
int32_t __silica_sys_waitpid(int32_t pid, int32_t flags, int32_t *status, int32_t *ended);
int32_t __silica_sys_native_may_run(const uint8_t *path, size_t len);

/* Capability-scoped filesystem and descriptors */
int32_t __silica_sys_openat(int32_t dirfd, const char *path, int32_t flags, uint32_t mode, int32_t *fd_out);
int32_t __silica_sys_read(int32_t fd, void *buf, size_t count, ssize_t *out);
int32_t __silica_sys_pread(int32_t fd, void *buf, size_t count, int64_t offset, ssize_t *out);
int32_t __silica_sys_write(int32_t fd, const void *buf, size_t count, ssize_t *out);
int32_t __silica_sys_pwrite(int32_t fd, const void *buf, size_t count, int64_t offset, ssize_t *out);
int32_t __silica_sys_seek(int32_t fd, int64_t offset, int32_t whence, int64_t *new_offset);
int32_t __silica_sys_close(int32_t fd);
int32_t __silica_sys_stat(int32_t target, int32_t fd, const char *path, int32_t flags, struct silica_stat_abi *out);
int32_t __silica_sys_read_entries(int32_t fd, void *buf, size_t max_size, size_t *bytes_read);
int32_t __silica_sys_dup(int32_t fd, int32_t flags, int32_t *newfd);
int32_t __silica_sys_dup2(int32_t fd, int32_t flags, int32_t newfd);
int32_t __silica_sys_fcntl(int32_t fd, int32_t cmd, int64_t arg, int32_t *result);
int32_t __silica_sys_fsync(int32_t fd);
int32_t __silica_sys_truncate(const char *path, uint64_t size);
int32_t __silica_sys_copy(int32_t from, int32_t to, uint64_t *copied);
int32_t __silica_sys_ftruncate(int32_t fd, uint64_t size);
int32_t __silica_sys_mkdirat(int32_t dirfd, const char *path, uint32_t mode);
int32_t __silica_sys_unlinkat(int32_t dirfd, const char *path, int32_t flags);
int32_t __silica_sys_renameat(int32_t olddirfd, const char *old_path, int32_t newdirfd, const char *new_path, int32_t replace);
int32_t __silica_sys_flock(int32_t fd, int32_t operation);
int32_t __silica_sys_flock_timed(int32_t fd, int32_t operation, uint64_t timeout_ns);
int32_t __silica_sys_getcwd(char *buf, size_t size);
int32_t __silica_sys_chdir(const char *path);
int32_t __silica_sys_pipe(int32_t fds[2], int32_t flags);

/* Capability-scoped networking and polling */
int32_t __silica_sys_socket(int32_t family, int32_t type, int32_t protocol, int32_t *fd_out);
int32_t __silica_sys_bind(int32_t fd, const void *addr, uint32_t addrlen);
int32_t __silica_sys_listen(int32_t fd, int32_t backlog);
int32_t __silica_sys_accept(int32_t fd, int32_t *newfd, void *addr, uint32_t *addrlen, int32_t flags);
int32_t __silica_sys_connect(int32_t fd, const void *addr, uint32_t addrlen);
int32_t __silica_sys_sendto(int32_t fd, const void *buf, size_t len, int32_t flags, const void *addr, uint32_t addrlen, ssize_t *out);
int32_t __silica_sys_recvfrom(int32_t fd, void *buf, size_t len, int32_t flags, void *addr, uint32_t *addrlen, ssize_t *out);
int32_t __silica_sys_recvmsg(int32_t fd, void *buf, size_t len, int32_t flags, void *addr, uint32_t *addrlen, ssize_t *out, int32_t *said);
int32_t __silica_sys_shutdown(int32_t fd, int32_t how);
int32_t __silica_sys_sockname(int32_t fd, void *addr, uint32_t max_len, uint32_t *actual_len, int32_t of_peer);
int32_t __silica_sys_getsockopt(int32_t fd, int32_t level, int32_t optname, void *buf, uint32_t *len);
int32_t __silica_sys_setsockopt(int32_t fd, int32_t level, int32_t optname, const void *buf, uint32_t len);
int32_t __silica_sys_poll(struct silica_pollfd_abi *fds, size_t count, int64_t timeout_ns, int32_t *num_events);
int32_t __silica_sys_ioctl(int32_t fd, uint64_t request, void *arg, int32_t *result);
struct silica_dns_addr_abi {
	uint8_t v6;
	uint8_t _pad[7];
	uint8_t addr[16];
};

int32_t __silica_sys_dns_lookup(const char *hostname, uint32_t *addrs_be, size_t max_addrs, size_t *out_count);
int32_t __silica_sys_dns_lookup_v2(const char *hostname, int32_t family, struct silica_dns_addr_abi *out_addrs, size_t max_addrs, size_t *out_count);
int32_t __silica_sys_inet_configured(int32_t *ipv4, int32_t *ipv6);

#ifdef __cplusplus
}
#endif

#endif /* _SILICA_SYSDEPS_ABI_H */
