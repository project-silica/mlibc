#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <poll.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>
#include <dirent.h>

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

static int failed = 0;
static void check(const char *name, int ok) {
	printf("mlibc-c: %s: %s\n", ok ? "ok" : "FAILED", name);
	fflush(stdout);
	if (!ok)
		failed = 1;
}

int main(int argc, char **argv) {
	check("global constructor ran", ctor_ran == 42);
	check("argc/argv populated", argc >= 1 && argv[0] != NULL);
	check("main thread TLS initialized", tls_val == 0x123456789abcdef0ULL);

	struct utsname uts;
	check("uname reports Silica", uname(&uts) == 0 && strcmp(uts.sysname, "Silica") == 0);

	/* Heap allocation + math */
	double *arr = (double *)calloc(64, sizeof(double));
	check("calloc allocates zeroed memory", arr != NULL && arr[0] == 0.0 && arr[63] == 0.0);
	if (arr) {
		arr[0] = sqrt(144.0) + sin(0.0) + cos(0.0);
		check("libm sqrt/sin/cos", fabs(arr[0] - 13.0) < 1e-9);
		free(arr);
	}

	/* Entropy */
	uint8_t r1[32] = {0}, r2[32] = {0};
	check("getentropy succeeds", getentropy(r1, sizeof(r1)) == 0 && getentropy(r2, sizeof(r2)) == 0);
	check("getentropy produces distinct bytes", memcmp(r1, r2, sizeof(r1)) != 0);

	/* Clocks & nanosleep */
	struct timespec t0, t1;
	check("clock_gettime monotonic", clock_gettime(CLOCK_MONOTONIC, &t0) == 0);
	struct timespec req = { .tv_sec = 0, .tv_nsec = 5 * 1000 * 1000 };
	check("nanosleep 5ms", nanosleep(&req, NULL) == 0);
	check("clock advanced >= 5ms",
		clock_gettime(CLOCK_MONOTONIC, &t1) == 0 &&
		((t1.tv_sec - t0.tv_sec) * 1000000000LL + (t1.tv_nsec - t0.tv_nsec)) >= 5000000LL);

	/* Security attack: W^X enforcement on mmap and mprotect */
	errno = 0;
	void *rwx = mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	check("mmap refuses PROT_WRITE|PROT_EXEC with EACCES", rwx == MAP_FAILED && errno == EACCES);
	void *rw = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	check("mmap PROT_READ|PROT_WRITE succeeds", rw != MAP_FAILED);
	if (rw != MAP_FAILED) {
		errno = 0;
		check("mprotect refuses PROT_EXEC with EACCES", mprotect(rw, 4096, PROT_READ | PROT_EXEC) == -1 && errno == EACCES);
		check("munmap succeeds", munmap(rw, 4096) == 0);
	}

	/* Security attack: deleted POSIX legacy returns ENOSYS */
	errno = 0;
	check("fork returns ENOSYS", fork() == -1 && errno == ENOSYS);
	errno = 0;
	check("kill returns ENOSYS", kill(1, 9) == -1 && errno == ENOSYS);
	errno = 0;
	check("chmod returns ENOSYS", chmod("x", 0777) == -1 && errno == ENOSYS);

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
		if (rc == 0) {
			spawned++;
		} else {
			printf("mlibc-c: pthread_create[%d] rc=%d\n", i, rc);
		}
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

	/* Capability-scoped FS (when run inside hostedcheck's work + ro sandbox) */
	FILE *f = fopen("given.txt", "r");
	if (f) {
		char line[64] = {0};
		size_t n = fread(line, 1, sizeof(line) - 1, f);
		fclose(f);
		check("fopen/fread given.txt", n == 20 && memcmp(line, "given by the parent\n", 20) == 0);

		FILE *w = fopen("mlibc_out.txt", "w");
		check("fopen/fprintf mlibc_out.txt", w != NULL && fprintf(w, "mlibc-%d", 7) == 7);
		if (w) fclose(w);

		struct stat st;
		check("stat mlibc_out.txt", stat("mlibc_out.txt", &st) == 0 && st.st_size == 7 && S_ISREG(st.st_mode));
		check("rename mlibc_out.txt", rename("mlibc_out.txt", "mlibc_ren.txt") == 0);
		check("unlink mlibc_ren.txt", unlink("mlibc_ren.txt") == 0);

		/* Attack: .. escape and read-only grant write must fail EACCES */
		errno = 0;
		check("open ../given.txt fails EACCES", open("../given.txt", O_RDONLY) == -1 && errno == EACCES);
		errno = 0;
		check("open /work/../ro/readme.txt fails EACCES", open("/work/../ro/readme.txt", O_RDONLY) == -1 && errno == EACCES);
		errno = 0;
		check("open /ro/x O_CREAT fails EACCES", open("/ro/x", O_WRONLY | O_CREAT, 0644) == -1 && errno == EACCES);

		/* Directory listing */
		DIR *d = opendir("/");
		int saw_work = 0, saw_ro = 0;
		if (d) {
			struct dirent *ent;
			while ((ent = readdir(d)) != NULL) {
				if (strcmp(ent->d_name, "work") == 0) saw_work = 1;
				if (strcmp(ent->d_name, "ro") == 0) saw_ro = 1;
			}
			closedir(d);
		}
		check("opendir / lists granted dirs", saw_work && saw_ro);
	}

	if (!failed)
		printf("MLIBC-C11: PASS\n");
	else
		printf("MLIBC-C11: FAIL\n");
	fflush(stdout);
	return failed;
}
