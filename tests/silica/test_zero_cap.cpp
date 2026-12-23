#if !defined(__silica__) || !defined(__ELF__)
#error "Silica target identity macros missing"
#endif
#if defined(__linux__) || defined(linux) || defined(__linux) || defined(__gnu_linux__) || \
    defined(__unix__) || defined(unix) || defined(__unix) || defined(_GNU_SOURCE)
#error "Foreign Linux/Unix macro defined on Silica target"
#endif

#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <iostream>
#include <netdb.h>
#include <signal.h>
#include <spawn.h>
#include <sys/socket.h>
#include <unistd.h>

namespace {

int g_check_idx = 0;
int g_failed = 0;

void check(const char *name, bool ok) {
	++g_check_idx;
	std::cout << "zero-cap: [" << g_check_idx << "] " << (ok ? "ok: " : "FAILED: ") << name << "\n" << std::flush;
	if (!ok && g_failed == 0)
		g_failed = g_check_idx;
}

} // namespace

int main() {
	/* 1. Filesystem completely unreachable */
	DIR *root = opendir("/");
	int entries = 0;
	if (root) {
		while (dirent *ent = readdir(root)) {
			if (std::string(ent->d_name) != "." && std::string(ent->d_name) != "..")
				entries++;
		}
		closedir(root);
	}
	check("opendir(/) has zero granted directories", entries == 0);

	const char *paths[] = {
		"given.txt",
		"/work/given.txt",
		"/ro/readme.txt",
		"/bundle/x",
		"/fonts/x",
		"/certs/x",
		"/etc/passwd",
		"/etc/hosts",
		"/dev/urandom",
		"/proc/1/status",
		"/tmp/x",
	};
	bool all_fs_blocked = true;
	for (const char *p : paths) {
		errno = 0;
		int fd = open(p, O_RDONLY);
		if (fd >= 0) {
			close(fd);
			all_fs_blocked = false;
		}
	}
	check("no filesystem path reachable without grants", all_fs_blocked);

	/* 2. Networking completely unreachable */
	errno = 0;
	check("IPv4 TCP socket refused with EACCES", socket(AF_INET, SOCK_STREAM, 0) == -1 && errno == EACCES);
	errno = 0;
	check("IPv6 TCP socket refused with EACCES", socket(AF_INET6, SOCK_STREAM, 0) == -1 && errno == EACCES);
	errno = 0;
	check("IPv4 UDP socket refused with EACCES", socket(AF_INET, SOCK_DGRAM, 0) == -1 && errno == EACCES);
	errno = 0;
	check("IPv6 UDP socket refused with EACCES", socket(AF_INET6, SOCK_DGRAM, 0) == -1 && errno == EACCES);

	addrinfo *ai = nullptr;
	int gai = getaddrinfo("example.com", "80", nullptr, &ai);
	if (ai)
		freeaddrinfo(ai);
	check("DNS lookup for remote host refused without dns cap", gai != 0);

	/* 3. Dynamic loader unreachable without loader/dir capability */
	check("dlopen(libplugin.so) refused without loader cap", dlopen("libplugin.so", RTLD_NOW) == nullptr);
	check("dlopen(/work/libdirplugin.so) refused without dir cap", dlopen("/work/libdirplugin.so", RTLD_NOW) == nullptr);

	/* 4. Other processes completely unreachable */
	errno = 0;
	check("kill(1, 0) refused with ENOSYS", kill(1, 0) == -1 && errno == ENOSYS);
	errno = 0;
	check("fork() refused with ENOSYS", fork() == -1 && errno == ENOSYS);
	char *argv[] = { const_cast<char *>("x"), nullptr };
	pid_t pid = 0;
	check("posix_spawn() refused with ENOTSUP", posix_spawn(&pid, "/x", nullptr, nullptr, argv, nullptr) == ENOTSUP);

	std::cout << (g_failed == 0 ? "ZERO-CAP: PASS\n" : "ZERO-CAP: FAIL\n") << std::flush;
	return g_failed;
}
