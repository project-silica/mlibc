#if !defined(__LP64__) || __SIZEOF_LONG__ != 8 || __SIZEOF_POINTER__ != 8
#error "Silica requires LP64"
#endif
#if !defined(__silica__) || !defined(__ELF__)
#error "Silica target identity macros missing"
#endif
#if defined(__linux__) || defined(linux) || defined(__linux) || defined(__gnu_linux__) || \
    defined(__unix__) || defined(unix) || defined(__unix) || defined(_GNU_SOURCE)
#error "Foreign Linux/Unix macro defined on Silica target"
#endif
#if __has_include(<pwd.h>) || __has_include(<grp.h>) || __has_include(<sys/un.h>) || __has_include(<termios.h>)
#error "Deleted legacy POSIX header present on Silica"
#endif

#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/random.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>

static int ctor_ran = 0;

__attribute__((constructor))
static void early_ctor(void) {
	ctor_ran = 42;
}

static _Thread_local uint64_t tls_val = 0x123456789abcdef0ULL;
static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_cv = PTHREAD_COND_INITIALIZER;
static int g_counter = 0;
static int g_ready = 0;

static void *worker(void *arg) {
	int id = (int)(intptr_t)arg;
	if (tls_val != 0x123456789abcdef0ULL)
		return (void *)(intptr_t)-1;
	tls_val = (uint64_t)(id + 100);
	for (int i = 0; i < 500; i++) {
		pthread_mutex_lock(&g_mu);
		g_counter++;
		pthread_mutex_unlock(&g_mu);
	}
	if (tls_val != (uint64_t)(id + 100))
		return (void *)(intptr_t)-2;
	pthread_mutex_lock(&g_mu);
	g_ready++;
	pthread_cond_broadcast(&g_cv);
	pthread_mutex_unlock(&g_mu);
	return (void *)(intptr_t)(id * 10);
}

static int check_idx = 0;
static int failed = 0;
static void check(const char *name, int ok) {
	++check_idx;
	printf("mlibc-c: [%d] %s: %s\n", check_idx, ok ? "ok" : "FAILED", name);
	fflush(stdout);
	if (!ok && failed == 0)
		failed = check_idx;
}

typedef int (*jit_add_fn)(int, int);

static int test_jit_rw_to_rx(void) {
	void *page = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (page == MAP_FAILED)
		return 0;
#if defined(__amd64__)
	/* lea eax, [rdi + rsi]; ret */
	static const uint8_t code[] = { 0x8d, 0x04, 0x37, 0xc3 };
#elif defined(__aarch64__)
	/* add w0, w0, w1; ret */
	static const uint8_t code[] = { 0x00, 0x00, 0x01, 0x0b, 0xc0, 0x03, 0x5f, 0xd6 };
#else
#error "unsupported architecture"
#endif
	memcpy(page, code, sizeof(code));
	if (mprotect(page, 4096, PROT_READ | PROT_EXEC) != 0) {
		munmap(page, 4096);
		return 0;
	}
	__builtin___clear_cache((char *)page, (char *)page + sizeof(code));
	jit_add_fn fn = (jit_add_fn)page;
	int res = fn(19, 23);
	int unmap_ok = (munmap(page, 4096) == 0);
	return res == 42 && unmap_ok;
}

int main(int argc, char **argv) {
	check("global constructor ran", ctor_ran == 42);
	check("argc/argv populated", argc >= 1 && argv[0] != NULL);
	check("main thread TLS initialized", tls_val == 0x123456789abcdef0ULL);

	struct utsname uts;
	check("uname reports Silica", uname(&uts) == 0 && strcmp(uts.sysname, "Silica") == 0);

	/* Heap allocation, alignment, + math */
	double *arr = (double *)calloc(64, sizeof(double));
	check("calloc allocates zeroed memory", arr != NULL && arr[0] == 0.0 && arr[63] == 0.0);
	if (arr) {
		arr[0] = sqrt(144.0) + sin(0.0) + cos(0.0);
		check("libm sqrt/sin/cos", fabs(arr[0] - 13.0) < 1e-9);
		free(arr);
	}

	int align_ok = 1;
	const size_t aligns[] = { 64, 4096, 65536 };
	for (size_t i = 0; i < 3; i++) {
		void *p = NULL;
		if (posix_memalign(&p, aligns[i], 128) != 0 || !p || (((uintptr_t)p & (aligns[i] - 1)) != 0)) {
			align_ok = 0;
		} else {
			memset(p, 0x5a, 128);
			free(p);
		}
	}
	check("posix_memalign respects 64/4096/65536 alignments", align_ok);

	/* Entropy & getrandom (> 256 bytes) */
	uint8_t r1[32] = {0}, r2[32] = {0};
	check("getentropy succeeds", getentropy(r1, sizeof(r1)) == 0 && getentropy(r2, sizeof(r2)) == 0);
	check("getentropy produces distinct bytes", memcmp(r1, r2, sizeof(r1)) != 0);
	uint8_t big1[512] = {0}, big2[512] = {0};
	check("getrandom(512) succeeds", getrandom(big1, sizeof(big1), 0) == 512 && getrandom(big2, sizeof(big2), 0) == 512);
	check("getrandom(512) produces distinct bytes", memcmp(big1, big2, sizeof(big1)) != 0);
	errno = 0;
	check("getrandom rejects invalid flags with EINVAL", getrandom(r1, sizeof(r1), 0xff) == -1 && errno == EINVAL);

	/* Clocks & nanosleep */
	struct timespec t0, t1, res;
	check("clock_gettime monotonic", clock_gettime(CLOCK_MONOTONIC, &t0) == 0);
	check("clock_getres monotonic", clock_getres(CLOCK_MONOTONIC, &res) == 0 && res.tv_nsec == 1);
	errno = 0;
	check("clock_getres rejects invalid clock", clock_getres(9999, &res) == -1 && errno == EINVAL);
	struct timespec req = { .tv_sec = 0, .tv_nsec = 5 * 1000 * 1000 };
	check("nanosleep 5ms", nanosleep(&req, NULL) == 0);
	check("clock advanced >= 5ms",
		clock_gettime(CLOCK_MONOTONIC, &t1) == 0 &&
		((t1.tv_sec - t0.tv_sec) * 1000000000LL + (t1.tv_nsec - t0.tv_nsec)) >= 5000000LL);

	/* W^X enforcement, MAP_FIXED bounds, and JIT RW->RX execution */
	errno = 0;
	void *rwx = mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	check("mmap refuses PROT_WRITE|PROT_EXEC with EACCES", rwx == MAP_FAILED && errno == EACCES);
	errno = 0;
	void *oob = mmap((void *)0x7f0000000000ULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
	check("mmap refuses out-of-arena MAP_FIXED with EINVAL", oob == MAP_FAILED && errno == EINVAL);
	check("JIT RW->RX machine code executes", test_jit_rw_to_rx());

	/* Deleted POSIX legacy returns ENOSYS honestly (no shims, no FD leaks) */
	errno = 0;
	check("fork returns ENOSYS", fork() == -1 && errno == ENOSYS);
	errno = 0;
	check("kill returns ENOSYS", kill(1, 9) == -1 && errno == ENOSYS);
	errno = 0;
	sigset_t ss;
	sigemptyset(&ss);
	check("sigprocmask returns ENOSYS", sigprocmask(SIG_BLOCK, &ss, NULL) == -1 && errno == ENOSYS);
	errno = 0;
	check("setpriority returns ENOSYS", setpriority(PRIO_PROCESS, 0, 0) == -1 && errno == ENOSYS);
	errno = 0;
	check("getpriority returns -1/ENOSYS", getpriority(PRIO_PROCESS, 0) == -1 && errno == ENOSYS);
	errno = 0;
	check("shm_open returns ENOSYS", shm_open("/test", O_CREAT | O_RDWR, 0600) == -1 && errno == ENOSYS);
	errno = 0;
	check("posix_openpt returns ENOSYS", posix_openpt(O_RDWR) == -1 && errno == ENOSYS);
	errno = 0;
	check("grantpt returns ENOSYS", grantpt(0) == -1 && errno == ENOSYS);
	errno = 0;
	check("chmod returns ENOSYS", chmod("x", 0777) == -1 && errno == ENOSYS);

	/* A program given none to run starts none, with ZERO FD leak across 64 calls */
	int probe1[2] = { -1, -1 }, probe2[2] = { -1, -1 };
	check("pipe probe1 succeeds", pipe(probe1) == 0);
	int base_fd = probe1[0];
	close(probe1[0]);
	close(probe1[1]);
	int spawn_ok = 1;
	char *sargv[] = { (char *)"x", NULL };
	for (int i = 0; i < 64; i++) {
		pid_t pid = 0;
		if (posix_spawn(&pid, "/x", NULL, NULL, sargv, NULL) != ENOTSUP)
			spawn_ok = 0;
	}
	check("pipe probe2 succeeds", pipe(probe2) == 0);
	int no_fd_leak = (probe2[0] == base_fd);
	close(probe2[0]);
	close(probe2[1]);
	check("posix_spawn returns ENOTSUP without leaking pipe FDs", spawn_ok && no_fd_leak);

	/* Pipe + poll */
	int pfd[2] = {-1, -1};
	check("pipe succeeds", pipe(pfd) == 0);
	struct pollfd pf = { .fd = pfd[0], .events = POLLIN, .revents = 0 };
	check("poll returns 0 on empty pipe", poll(&pf, 1, 0) == 0);
	check("pipe write succeeds", write(pfd[1], "hello", 5) == 5);
	check("poll detects readable pipe", poll(&pf, 1, 100) == 1 && (pf.revents & POLLIN));
	char pbuf[16] = {0};
	check("pipe read matches", read(pfd[0], pbuf, sizeof(pbuf)) == 5 && memcmp(pbuf, "hello", 5) == 0);
	close(pfd[0]);
	close(pfd[1]);

	/* Threads, mutex, condvar, TLS */
	pthread_t th[4];
	pthread_attr_t attr;
	pthread_attr_init(&attr);
	pthread_attr_setstacksize(&attr, 64 * 1024);
	int spawned = 0;
	for (int i = 0; i < 4; i++) {
		int rc = pthread_create(&th[i], &attr, worker, (void *)(intptr_t)(i + 1));
		if (rc == 0)
			spawned++;
		check("pthread_create", rc == 0);
	}
	pthread_attr_destroy(&attr);
	if (spawned == 4) {
		pthread_mutex_lock(&g_mu);
		while (g_ready < 4)
			pthread_cond_wait(&g_cv, &g_mu);
		pthread_mutex_unlock(&g_mu);
		int join_ok = 1;
		for (int i = 0; i < 4; i++) {
			void *ret = NULL;
			if (pthread_join(th[i], &ret) != 0 || (intptr_t)ret != (i + 1) * 10)
				join_ok = 0;
		}
		check("4 pthreads join with exact counter and TLS", join_ok && g_counter == 2000 && tls_val == 0x123456789abcdef0ULL);
	} else {
		check("4 pthreads join with exact counter and TLS", 0);
	}

	/* Capability-scoped FS */
	FILE *f = fopen("given.txt", "r");
	check("fopen granted given.txt", f != NULL);
	if (f) {
		char line[64] = {0};
		size_t n = fread(line, 1, sizeof(line) - 1, f);
		fclose(f);
		check("fread given.txt matches", n == 20 && memcmp(line, "given by the parent\n", 20) == 0);

		FILE *w = fopen("mlibc_out.txt", "w");
		check("fopen/fprintf mlibc_out.txt", w != NULL && fprintf(w, "mlibc-%d", 7) == 7);
		if (w) fclose(w);

		struct stat st;
		check("stat mlibc_out.txt", stat("mlibc_out.txt", &st) == 0 && st.st_size == 7 && S_ISREG(st.st_mode));
		check("rename mlibc_out.txt", rename("mlibc_out.txt", "mlibc_ren.txt") == 0);
		check("unlink mlibc_ren.txt", unlink("mlibc_ren.txt") == 0);

		/* Attack: .. escape, realpath escape, and read-only grant write must fail EACCES */
		errno = 0;
		check("open ../given.txt fails EACCES", open("../given.txt", O_RDONLY) == -1 && errno == EACCES);
		errno = 0;
		check("open /work/../ro/readme.txt fails EACCES", open("/work/../ro/readme.txt", O_RDONLY) == -1 && errno == EACCES);
		errno = 0;
		char rp[256];
		check("realpath /work/.. fails EACCES", realpath("/work/..", rp) == NULL && errno == EACCES);
		errno = 0;
		check("open /ro/x O_CREAT fails EACCES", open("/ro/x", O_WRONLY | O_CREAT, 0644) == -1 && errno == EACCES);

		/* Directory listing */
		DIR *d = opendir("/");
		int saw_work = 0, saw_ro = 0, total = 0;
		if (d) {
			struct dirent *ent;
			while ((ent = readdir(d)) != NULL) {
				if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0)
					continue;
				total++;
				if (strcmp(ent->d_name, "work") == 0) saw_work = 1;
				if (strcmp(ent->d_name, "ro") == 0) saw_ro = 1;
			}
			closedir(d);
		}
		check("opendir / lists only granted dirs", saw_work && saw_ro && total == 2);
	}

	printf("%s\n", failed == 0 ? "MLIBC-C11: PASS" : "MLIBC-C11: FAIL");
	fflush(stdout);
	return failed;
}
