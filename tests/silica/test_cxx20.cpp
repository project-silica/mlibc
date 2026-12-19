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

#include <algorithm>
#include <arpa/inet.h>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <mutex>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <numeric>
#include <poll.h>
#include <pthread.h>
#include <random>
#include <semaphore>
#include <signal.h>
#include <silica/cpu.h>
#include <silica/fault.h>
#include <silica/flock.h>
#include <spawn.h>
#include <stdexcept>
#include <string>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/random.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <thread>
#include <unistd.h>
#include <unordered_map>
#include <vector>

namespace {

int g_check_idx = 0;
int g_failed = 0;
int g_global_ctor_ran = 0;

struct GlobalCtor {
	GlobalCtor() { g_global_ctor_ran = 1; }
} g_global_ctor;

void check(const char *name, bool ok) {
	++g_check_idx;
	std::cout << "mlibc-cxx20: [" << g_check_idx << "] " << (ok ? "ok: " : "FAILED: ") << name << "\n" << std::flush;
	if (!ok && g_failed == 0)
		g_failed = g_check_idx;
}

struct RaiiGuard {
	int *flag;
	explicit RaiiGuard(int *f) : flag(f) {}
	~RaiiGuard() { *flag = 1; }
};

[[gnu::noinline]] void throw_deep(int *unwound) {
	RaiiGuard guard(unwound);
	throw std::runtime_error("silica-unwind-ok");
}

[[gnu::noinline]] void middle_frame(int *unwound) {
	throw_deep(unwound);
}

std::atomic<int> g_tl_dtors{0};
struct NonTrivialTls {
	int id;
	std::string label;
	NonTrivialTls() : id(777), label("init") {}
	~NonTrivialTls() {
		g_tl_dtors.fetch_add(1, std::memory_order_release);
	}
};
thread_local NonTrivialTls g_tl_obj;

// Deliberate fault continuation test (<silica/fault.h>)
std::atomic<uintptr_t> g_fault_expected_addr{0};
std::atomic<uintptr_t> g_fault_resume_ip{0};
std::atomic<int> g_fault_caught{0};

uintptr_t test_fault_handler(const struct silica_fault *f) {
	if (f && f->kind == SILICA_FAULT_PAGE && f->address == g_fault_expected_addr.load(std::memory_order_acquire)) {
		g_fault_caught.fetch_add(1, std::memory_order_release);
		return g_fault_resume_ip.load(std::memory_order_acquire);
	}
	return 0;
}

bool test_silica_fault_recovery() {
	void *guard = mmap(nullptr, 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (guard == MAP_FAILED)
		return false;
	g_fault_expected_addr.store(reinterpret_cast<uintptr_t>(guard), std::memory_order_release);
	g_fault_caught.store(0, std::memory_order_release);
	bool recovered = false;
	std::thread t([&]() {
		if (silica_fault_handle(test_fault_handler) != 0)
			return;
		uintptr_t addr = reinterpret_cast<uintptr_t>(guard);
		uintptr_t resume_slot = 0;
#if defined(__x86_64__)
		asm volatile(
			"lea 1f(%%rip), %%rax\n"
			"mov %%rax, %0\n"
			"movb (%1), %%al\n"
			"1:\n"
			: "=m"(g_fault_resume_ip)
			: "r"(addr)
			: "rax", "memory"
		);
#elif defined(__aarch64__)
		asm volatile(
			"adr x9, 1f\n"
			"str x9, %0\n"
			"ldrb w9, [%1]\n"
			"1:\n"
			: "=m"(g_fault_resume_ip)
			: "r"(addr)
			: "x9", "memory"
		);
#else
#error "unsupported architecture"
#endif
		(void)resume_slot;
		recovered = (g_fault_caught.load(std::memory_order_acquire) == 1);
	});
	t.join();
	munmap(guard, 4096);
	return recovered;
}

using jit_add_fn = int (*)(int, int);

bool test_jit_rw_to_rx() {
	void *page = mmap(nullptr, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (page == MAP_FAILED)
		return false;
#if defined(__x86_64__)
	static const uint8_t code[] = { 0x8d, 0x04, 0x37, 0xc3 };
#elif defined(__aarch64__)
	static const uint8_t code[] = { 0x00, 0x00, 0x01, 0x0b, 0xc0, 0x03, 0x5f, 0xd6 };
#else
#error "unsupported architecture"
#endif
	std::memcpy(page, code, sizeof(code));
	if (mprotect(page, 4096, PROT_READ | PROT_EXEC) != 0) {
		munmap(page, 4096);
		return false;
	}
	__builtin___clear_cache(static_cast<char *>(page), static_cast<char *>(page) + sizeof(code));
	auto fn = reinterpret_cast<jit_add_fn>(page);
	int res = fn(19, 23);
	bool ok = (res == 42) && (munmap(page, 4096) == 0);
	return ok;
}

/* Wave 1: Concurrent atomic mprotect on a 2 MiB region — reader continuously
 * reads page 0 while writer splits page 1 (offset 4096) across RW/RX/PROT_NONE
 * 200 times. Under the old Unmap+Map model, this crashed immediately. */
bool test_concurrent_atomic_mprotect() {
	const size_t sz = 2 * 1024 * 1024;
	auto *base = static_cast<uint8_t *>(mmap(nullptr, sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
	if (base == MAP_FAILED)
		return false;
	base[0] = 0x5A;
	base[4096] = 0xA5;
	std::atomic<bool> stop{false};
	std::atomic<bool> ok{true};
	std::thread reader([&]() {
		volatile uint8_t *p0 = base;
		while (!stop.load(std::memory_order_acquire)) {
			if (*p0 != 0x5A) {
				ok.store(false, std::memory_order_release);
				break;
			}
		}
	});
	bool mprot_ok = true;
	for (int i = 0; i < 200; i++) {
		if (mprotect(base + 4096, 4096, PROT_READ | PROT_EXEC) != 0 ||
		    mprotect(base + 4096, 4096, PROT_NONE) != 0 ||
		    mprotect(base + 4096, 4096, PROT_READ | PROT_WRITE) != 0) {
			mprot_ok = false;
			break;
		}
	}
	stop.store(true, std::memory_order_release);
	reader.join();
	bool intact = (base[0] == 0x5A && base[4096] == 0xA5);
	munmap(base, sz);
	return ok.load(std::memory_order_acquire) && mprot_ok && intact;
}

/* Wave 1: Sparse 4 GiB WebAssembly-style PROT_NONE guard cage touching 24
 * widely spaced pages (each in its own 128 MiB window, requiring >48 L0/L1
 * page tables -> exceeds default 30-page AddressSpace pool, triggering Grow). */
bool test_sparse_wasm_cage_grow() {
	const size_t cage_sz = 4ULL * 1024 * 1024 * 1024;
	auto *cage = static_cast<uint8_t *>(mmap(nullptr, cage_sz, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
	if (cage == MAP_FAILED)
		return false;
	bool ok = true;
	for (size_t i = 0; i < 24; i++) {
		uint8_t *p = cage + i * (128ULL * 1024 * 1024);
		if (mprotect(p, 4096, PROT_READ | PROT_WRITE) != 0) {
			ok = false;
			break;
		}
		p[0] = static_cast<uint8_t>(i + 1);
	}
	for (size_t i = 0; ok && i < 24; i++) {
		uint8_t *p = cage + i * (128ULL * 1024 * 1024);
		if (p[0] != static_cast<uint8_t>(i + 1))
			ok = false;
	}
	munmap(cage, cage_sz);
	return ok;
}

/* Wave 1: Extended fault handler (`silica_fault_handle_ex`) redirecting IP + ARG0. */
static std::atomic<uintptr_t> g_ex_resume_ip{0};
static std::atomic<uintptr_t> g_ex_expected_addr{0};

extern "C" int test_fault_handler_ex(const struct silica_fault *f, struct silica_fault_action *act) {
	if (f && f->kind == SILICA_FAULT_PAGE && f->address == g_ex_expected_addr.load(std::memory_order_acquire)) {
		act->ip = g_ex_resume_ip.load(std::memory_order_acquire);
		act->sp = 0;
		act->arg0 = 0xCAFE1234ULL;
		act->set_arg0 = 1;
		return 1;
	}
	return 0;
}

bool test_silica_fault_ex_recovery() {
	void *guard = mmap(nullptr, 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (guard == MAP_FAILED)
		return false;
	g_ex_expected_addr.store(reinterpret_cast<uintptr_t>(guard), std::memory_order_release);
	uintptr_t got_arg0 = 0;
	std::thread t([&]() {
		if (silica_fault_handle_ex(test_fault_handler_ex) != 0)
			return;
		uintptr_t addr = reinterpret_cast<uintptr_t>(guard);
		uintptr_t res = 0;
#if defined(__x86_64__)
		asm volatile(
			"lea 1f(%%rip), %%rax\n"
			"mov %%rax, %1\n"
			"xor %%rdi, %%rdi\n"
			"movb (%2), %%al\n"
			"1:\n"
			"mov %%rdi, %0\n"
			: "=r"(res), "=m"(g_ex_resume_ip)
			: "r"(addr)
			: "rax", "rdi", "memory"
		);
#elif defined(__aarch64__)
		asm volatile(
			"adr x9, 1f\n"
			"str x9, %1\n"
			"mov x0, #0\n"
			"ldrb w9, [%2]\n"
			"1:\n"
			"mov %0, x0\n"
			: "=r"(res), "=m"(g_ex_resume_ip)
			: "r"(addr)
			: "x0", "x9", "memory"
		);
#endif
		got_arg0 = res;
	});
	t.join();
	munmap(guard, 4096);
	return got_arg0 == 0xCAFE1234ULL;
}

bool test_loopback_tcp(int family) {
	int srv = socket(family, SOCK_STREAM, 0);
	if (srv < 0)
		return false;

	sockaddr_storage bind_addr{};
	socklen_t bind_len = 0;
	if (family == AF_INET) {
		auto *s4 = reinterpret_cast<sockaddr_in *>(&bind_addr);
		s4->sin_family = AF_INET;
		s4->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		s4->sin_port = 0;
		bind_len = sizeof(sockaddr_in);
	} else {
		auto *s6 = reinterpret_cast<sockaddr_in6 *>(&bind_addr);
		s6->sin6_family = AF_INET6;
		s6->sin6_addr = in6addr_loopback;
		s6->sin6_port = 0;
		bind_len = sizeof(sockaddr_in6);
	}
	if (bind(srv, reinterpret_cast<sockaddr *>(&bind_addr), bind_len) != 0 || listen(srv, 4) != 0) {
		close(srv);
		return false;
	}
	sockaddr_storage actual{};
	socklen_t actual_len = sizeof(actual);
	if (getsockname(srv, reinterpret_cast<sockaddr *>(&actual), &actual_len) != 0) {
		close(srv);
		return false;
	}

	int cli = socket(family, SOCK_STREAM, 0);
	if (cli < 0) {
		close(srv);
		return false;
	}
	if (connect(cli, reinterpret_cast<sockaddr *>(&actual), actual_len) != 0) {
		close(cli);
		close(srv);
		return false;
	}

	pollfd pfd{ srv, POLLIN, 0 };
	if (poll(&pfd, 1, 2000) != 1 || !(pfd.revents & POLLIN)) {
		close(cli);
		close(srv);
		return false;
	}
	int acc = accept(srv, nullptr, nullptr);
	if (acc < 0) {
		close(cli);
		close(srv);
		return false;
	}

	const char msg[] = "silica-tcp";
	char buf[32] = {};
	bool ok = send(cli, msg, sizeof(msg) - 1, 0) == static_cast<ssize_t>(sizeof(msg) - 1);
	if (ok) {
		pollfd rp{ acc, POLLIN, 0 };
		ok = poll(&rp, 1, 2000) == 1 && (rp.revents & POLLIN) &&
			recv(acc, buf, sizeof(buf), 0) == static_cast<ssize_t>(sizeof(msg) - 1) &&
			std::memcmp(buf, msg, sizeof(msg) - 1) == 0;
	}
	close(acc);
	close(cli);
	close(srv);
	return ok;
}

bool test_loopback_udp(int family) {
	int rx = socket(family, SOCK_DGRAM, 0);
	int tx = socket(family, SOCK_DGRAM, 0);
	if (rx < 0 || tx < 0) {
		if (rx >= 0) close(rx);
		if (tx >= 0) close(tx);
		return false;
	}

	sockaddr_storage bind_addr{};
	socklen_t bind_len = 0;
	if (family == AF_INET) {
		auto *s4 = reinterpret_cast<sockaddr_in *>(&bind_addr);
		s4->sin_family = AF_INET;
		s4->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		s4->sin_port = 0;
		bind_len = sizeof(sockaddr_in);
	} else {
		auto *s6 = reinterpret_cast<sockaddr_in6 *>(&bind_addr);
		s6->sin6_family = AF_INET6;
		s6->sin6_addr = in6addr_loopback;
		s6->sin6_port = 0;
		bind_len = sizeof(sockaddr_in6);
	}
	if (bind(rx, reinterpret_cast<sockaddr *>(&bind_addr), bind_len) != 0) {
		close(rx);
		close(tx);
		return false;
	}
	sockaddr_storage actual{};
	socklen_t actual_len = sizeof(actual);
	if (getsockname(rx, reinterpret_cast<sockaddr *>(&actual), &actual_len) != 0) {
		close(rx);
		close(tx);
		return false;
	}

	const char msg[] = "silica-udp";
	char buf[32] = {};
	bool ok = sendto(tx, msg, sizeof(msg) - 1, 0, reinterpret_cast<sockaddr *>(&actual), actual_len) ==
		static_cast<ssize_t>(sizeof(msg) - 1);
	if (ok) {
		pollfd rp{ rx, POLLIN, 0 };
		ok = poll(&rp, 1, 2000) == 1 && (rp.revents & POLLIN) &&
			recvfrom(rx, buf, sizeof(buf), 0, nullptr, nullptr) == static_cast<ssize_t>(sizeof(msg) - 1) &&
			std::memcmp(buf, msg, sizeof(msg) - 1) == 0;
	}
	close(rx);
	close(tx);
	return ok;
}

} // namespace

int main() {
	try {
		/* 1. Startup, identity, STL */
		check("global C++ constructor ran", g_global_ctor_ran == 1);
		struct utsname uts{};
		check("uname reports Silica", uname(&uts) == 0 && std::strcmp(uts.sysname, "Silica") == 0);

		std::vector<int> v = { 5, 1, 4, 2, 3 };
		std::sort(v.begin(), v.end());
		int sum = std::accumulate(v.begin(), v.end(), 0);
		std::unordered_map<std::string, int> m;
		m["silica"] = sum;
		check("STL vector/sort/unordered_map", v[0] == 1 && v[4] == 5 && m["silica"] == 15);

		/* 2. C++ exception unwinding + RAII via libunwind + dl_iterate_phdr */
		int unwound = 0;
		std::string caught;
		try {
			middle_frame(&unwound);
		} catch (const std::runtime_error &e) {
			caught = e.what();
		}
		check("C++ throw/catch + RAII stack unwinding", unwound == 1 && caught == "silica-unwind-ok");

		/* 3. std::thread, mutex, condvar, non-trivial thread_local destructors (__cxa_thread_atexit),
		 *    C++20 futex-backed std::atomic::wait & std::counting_semaphore */
		std::mutex mu;
		std::condition_variable cv;
		int shared_count = 0;
		int done_threads = 0;
		std::atomic<int> tl_ok{0};
		std::atomic<int> futex_gate{0};
		std::counting_semaphore<4> sem{0};
		std::vector<std::thread> threads;
		for (int t = 0; t < 3; t++) {
			threads.emplace_back([&, t]() {
				if (g_tl_obj.id == 777 && g_tl_obj.label == "init") {
					g_tl_obj.id = 1000 + t;
					g_tl_obj.label = "worker-" + std::to_string(t);
					if (g_tl_obj.id == 1000 + t)
						tl_ok.fetch_add(1, std::memory_order_relaxed);
				}
				// Verify worker-thread exceptions work too
				try {
					throw std::logic_error("worker-exc");
				} catch (const std::logic_error &) {
				}
				for (int i = 0; i < 400; i++) {
					std::lock_guard<std::mutex> lk(mu);
					shared_count++;
				}
				futex_gate.wait(0);
				sem.release();
				{
					std::lock_guard<std::mutex> lk(mu);
					done_threads++;
				}
				cv.notify_all();
			});
		}
		futex_gate.store(1, std::memory_order_release);
		futex_gate.notify_all();
		for (int t = 0; t < 3; t++)
			sem.acquire();
		{
			std::unique_lock<std::mutex> lk(mu);
			cv.wait(lk, [&] { return done_threads == 3; });
		}
		for (auto &t : threads)
			t.join();
		check("std::thread + mutex + condvar + atomic::wait + semaphore",
			shared_count == 1200 && tl_ok.load() == 3 && g_tl_obj.id == 777);
		check("non-trivial C++ thread_local destructors ran (__cxa_thread_atexit)",
			g_tl_dtors.load(std::memory_order_acquire) == 3);

		/* Post-join thread resource reclamation loop */
		int reclaim_ok = 0;
		for (int i = 0; i < 32; i++) {
			std::thread w([&]() { reclaim_ok++; });
			w.join();
		}
		check("32 sequential threads join and reclaim resources", reclaim_ok == 32);

		/* 4. Dynamic loading (ld-silica.so + dlopen via Loader & granted dir + ASLR + hostile W^X DSO) */
		void *plug = dlopen("libplugin.so", RTLD_NOW);
		check("dlopen(libplugin.so) via silica.pkg.Loader", plug != nullptr);
		if (plug) {
			auto p_add = reinterpret_cast<int (*)(int, int)>(dlsym(plug, "plugin_add"));
			auto p_tls = reinterpret_cast<int (*)(int)>(dlsym(plug, "plugin_tls_bump"));
			auto p_dtors = reinterpret_cast<int (*)()>(dlsym(plug, "plugin_tls_dtor_count"));
			auto p_addr = reinterpret_cast<uintptr_t (*)()>(dlsym(plug, "plugin_code_addr"));
			auto p_throw = reinterpret_cast<void (*)(const char *)>(dlsym(plug, "plugin_throw_runtime"));
			check("dlsym plugin_add returns 42", p_add && p_add(17, 25) == 42);

			uintptr_t dso_addr = p_addr ? p_addr() : 0;
			check("DSO loaded with ASLR in VA arena (not 0x41000000)",
				dso_addr >= 0x200000000000ULL && dso_addr < 0x500000000000ULL && (dso_addr >> 28) != 4);

			std::string cross_msg;
			try {
				if (p_throw)
					p_throw("cross-dso-ok");
			} catch (const std::runtime_error &e) {
				cross_msg = e.what();
			}
			check("C++ exception thrown across dlopen DSO caught in main", cross_msg == "cross-dso-ok");

			int dso_tls_v = 0;
			std::thread dt([&]() {
				if (p_tls)
					dso_tls_v = p_tls(23);
			});
			dt.join();
			check("dynamic DSO thread_local + destructor ran",
				dso_tls_v == 123 && p_dtors && p_dtors() >= 1);
		}

		void *dirplug = dlopen("/work/libdirplugin.so", RTLD_NOW);
		check("dlopen(/work/libdirplugin.so) via granted dir cap", dirplug != nullptr);
		if (dirplug) {
			auto d_mul = reinterpret_cast<int (*)(int, int)>(dlsym(dirplug, "dirplugin_mul"));
			check("dlsym dirplugin_mul returns 42", d_mul && d_mul(6, 7) == 42);
		}

		/* Security attacks on dynamic loader */
		void *badwx = dlopen("/work/libbadwx.so", RTLD_NOW);
		check("dlopen rejects hostile W^X DSO cleanly without crashing", badwx == nullptr && dlerror() != nullptr);
		void *missing = dlopen("ungranted_missing.so", RTLD_NOW);
		check("dlopen fails closed on ungranted SONAME", missing == nullptr);

		/* 5. Memory allocation, alignment, MAP_FIXED bounds, W^X, & JIT RW->RX */
		void *aligned64k = aligned_alloc(65536, 65536);
		check("aligned_alloc(65536) succeeds with exact alignment",
			aligned64k != nullptr && (reinterpret_cast<uintptr_t>(aligned64k) & 65535) == 0);
		free(aligned64k);

		errno = 0;
		void *bad_fixed = mmap(reinterpret_cast<void *>(0x7f0000000000ULL), 4096, PROT_READ | PROT_WRITE,
			MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
		check("mmap rejects out-of-arena MAP_FIXED with EINVAL", bad_fixed == MAP_FAILED && errno == EINVAL);

		errno = 0;
		void *rwx = mmap(nullptr, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		check("mmap rejects PROT_WRITE|PROT_EXEC with EACCES", rwx == MAP_FAILED && errno == EACCES);

		check("JIT RW->RX native code executes", test_jit_rw_to_rx());
		check("concurrent atomic mprotect on 2 MiB region never faults reader", test_concurrent_atomic_mprotect());
		check("sparse 4 GiB Wasm PROT_NONE cage grows AddressSpace page tables", test_sparse_wasm_cage_grow());
		check("_SC_OPEN_MAX raised to 8192 for browser workloads", sysconf(_SC_OPEN_MAX) == 8192);

		/* 6. Time & randomness */
		auto t0 = std::chrono::steady_clock::now();
		std::this_thread::sleep_for(std::chrono::milliseconds(5));
		auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
			std::chrono::steady_clock::now() - t0).count();
		check("std::chrono steady_clock + sleep_for", elapsed >= 5);

		std::random_device rd("silica");
		uint32_t ra = rd(), rb = rd(), rc = rd();
		check("std::random_device(silica) entropy > 0 and distinct",
			rd.entropy() > 0.0 && !(ra == rb && rb == rc));

		uint8_t gr1[512] = {}, gr2[512] = {};
		check("getrandom(512) > 256 bytes works",
			getrandom(gr1, sizeof(gr1), 0) == 512 && getrandom(gr2, sizeof(gr2), 0) == 512 &&
			std::memcmp(gr1, gr2, sizeof(gr1)) != 0);

		/* 7. Networking (dual-stack TCP/UDP + localhost v4/v6 + getnameinfo without /etc/hosts) */
		check("loopback IPv4 TCP + poll", test_loopback_tcp(AF_INET));
		check("loopback IPv6 TCP + poll", test_loopback_tcp(AF_INET6));
		check("loopback IPv4 UDP + poll", test_loopback_udp(AF_INET));
		check("loopback IPv6 UDP + poll", test_loopback_udp(AF_INET6));

		addrinfo hints{};
		hints.ai_family = AF_UNSPEC;
		hints.ai_socktype = SOCK_STREAM;
		addrinfo *ai = nullptr;
		int gai = getaddrinfo("localhost", "80", &hints, &ai);
		bool saw_v4 = false, saw_v6 = false;
		if (gai == 0) {
			for (addrinfo *p = ai; p; p = p->ai_next) {
				if (p->ai_family == AF_INET) saw_v4 = true;
				if (p->ai_family == AF_INET6) saw_v6 = true;
			}
			freeaddrinfo(ai);
		}
		check("getaddrinfo(localhost) resolves both IPv4 and IPv6", gai == 0 && saw_v4 && saw_v6);

		sockaddr_in lo4{};
		lo4.sin_family = AF_INET;
		lo4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		lo4.sin_port = htons(8080);
		char hbuf[64] = {}, sbuf[32] = {};
		int gni_lo = getnameinfo(reinterpret_cast<sockaddr *>(&lo4), sizeof(lo4), hbuf, sizeof(hbuf), sbuf, sizeof(sbuf), 0);
		check("getnameinfo(127.0.0.1) succeeds without /etc/hosts",
			gni_lo == 0 && std::strcmp(hbuf, "localhost") == 0 && std::strcmp(sbuf, "8080") == 0);

		sockaddr_in ext4{};
		ext4.sin_family = AF_INET;
		inet_pton(AF_INET, "192.0.2.1", &ext4.sin_addr);
		ext4.sin_port = htons(443);
		int gni_ext = getnameinfo(reinterpret_cast<sockaddr *>(&ext4), sizeof(ext4), hbuf, sizeof(hbuf), sbuf, sizeof(sbuf), 0);
		check("getnameinfo(192.0.2.1) falls back cleanly to numeric",
			gni_ext == 0 && std::strcmp(hbuf, "192.0.2.1") == 0 && std::strcmp(sbuf, "443") == 0);

		/* 8. Silica-native fault continuation (<silica/fault.h>), CPU features (<silica/cpu.h>), & deleted POSIX ENOSYS */
		{
			uint64_t cf[4] = {0, 0, 0, 0};
			__silica_cpu_features(cf);
			check("__silica_cpu_features returns non-zero ISA words", (cf[0] | cf[1] | cf[2] | cf[3]) != 0);
#if defined(__aarch64__)
			check("aarch64 CPU features report FEAT_LSE + AES + SHA256 + CRC32",
				silica_aarch64_has_lse() && silica_aarch64_has_aes() &&
				silica_aarch64_has_sha256() && silica_aarch64_has_crc32());
			/* Exercise lazy FP/NEON across threads and syscalls */
			double fp_a = 1.5, fp_b = 2.25;
			std::thread fp_t([&] {
				volatile double acc = 0.0;
				for (int i = 0; i < 64; i++) {
					acc += 0.5;
					sched_yield();
				}
				fp_b = acc;
			});
			volatile double main_acc = fp_a;
			for (int i = 0; i < 64; i++) {
				main_acc += 0.25;
				sched_yield();
			}
			fp_t.join();
			check("aarch64 lazy FP/NEON preserves register state across switches",
				main_acc == 17.5 && fp_b == 32.0);
#elif defined(__x86_64__)
			check("x86_64 CPU features report AVX2 baseline", silica_x86_has_avx2());
#endif
		}
		check("silica_fault_handle recovers deliberate fault", test_silica_fault_recovery());
		check("silica_fault_handle_ex redirects IP + ARG0 atomically", test_silica_fault_ex_recovery());
		errno = 0;
		check("sigprocmask returns ENOSYS", sigprocmask(SIG_SETMASK, nullptr, nullptr) == -1 && errno == ENOSYS);
		errno = 0;
		check("fork returns ENOSYS", fork() == -1 && errno == ENOSYS);

		/* 9. Capability-scoped FS, no ambient /tmp or /etc, timed flock, & live revocation */
		std::error_code tmp_ec;
		auto tmp_p = std::filesystem::temp_directory_path(tmp_ec);
		check("std::filesystem::temp_directory_path fails without TMPDIR (no /tmp)",
			static_cast<bool>(tmp_ec) && tmp_p.empty());

		errno = 0;
		check("ambient /etc/passwd absent", open("/etc/passwd", O_RDONLY) == -1 && errno == ENOENT);
		errno = 0;
		check("ambient /dev/urandom absent", open("/dev/urandom", O_RDONLY) == -1 && errno == ENOENT);

		{
			std::ifstream in("/work/given.txt");
			std::string line;
			std::getline(in, line);
			check("std::ifstream reads granted /work/given.txt", line == "given by the parent");
		}
		{
			std::ofstream out("/work/cxx_out.txt");
			out << "hello-cxx20\n";
		}
		{
			std::ifstream in("/work/cxx_out.txt");
			std::string line;
			std::getline(in, line);
			check("std::ofstream/ifstream round-trip", line == "hello-cxx20");
		}
		{
			int lfd = open("/work/cxx_out.txt", O_RDWR);
			bool lock_ok = lfd >= 0 &&
				silica_flock_timed(lfd, LOCK_EX, 50ULL * 1000000ULL) == 0 &&
				flock(lfd, LOCK_UN) == 0;
			if (lfd >= 0) close(lfd);
			check("silica_flock_timed acquires and releases lock", lock_ok);
		}
		{
			/* Wave 4A: shared lock succeeds on RO grant; exclusive lock fails EACCES. */
			int rfd = open("/ro/readme.txt", O_RDONLY);
			bool ro_sh_ok = rfd >= 0 && flock(rfd, LOCK_SH | LOCK_NB) == 0;
			bool ro_ex_denied = false;
			if (rfd >= 0) {
				flock(rfd, LOCK_UN);
				errno = 0;
				ro_ex_denied = (flock(rfd, LOCK_EX | LOCK_NB) != 0 && errno == EACCES);
				close(rfd);
			}
			check("Wave 4A: flock(LOCK_SH) succeeds on RO grant", ro_sh_ok);
			check("Wave 4A: flock(LOCK_EX) fails EACCES on RO grant", ro_ex_denied);
		}
		{
			/* Wave 4A: POSIX fcntl byte-range advisory locks (SQLite WAL lock bytes). */
			int f1 = open("/work/cxx_out.txt", O_RDWR);
			int f2 = open("/work/cxx_out.txt", O_RDWR);
			bool br_ok = false;
			if (f1 >= 0 && f2 >= 0) {
				struct flock fl{};
				fl.l_type = F_WRLCK;
				fl.l_whence = SEEK_SET;
				fl.l_start = 0x40000001; /* RESERVED byte */
				fl.l_len = 1;
				bool r1 = fcntl(f1, F_SETLK, &fl) == 0;
				struct flock fl2{};
				fl2.l_type = F_RDLCK;
				fl2.l_whence = SEEK_SET;
				fl2.l_start = 0x40000002; /* SHARED range */
				fl2.l_len = 510;
				bool r2 = fcntl(f2, F_SETLK, &fl2) == 0;
				/* Conflicting exclusive lock on SHARED range from f1 must fail EAGAIN. */
				struct flock conflict = fl2;
				conflict.l_type = F_WRLCK;
				errno = 0;
				bool r3 = (fcntl(f1, F_SETLK, &conflict) != 0 && (errno == EAGAIN || errno == EACCES));
				/* F_GETLK probe reports conflict on SHARED range. */
				struct flock probe = fl2;
				probe.l_type = F_WRLCK;
				bool r4 = (fcntl(f1, F_GETLK, &probe) == 0 && probe.l_type != F_UNLCK);
				/* Unlock f2 and retry f1 exclusive lock -> succeeds! */
				fl2.l_type = F_UNLCK;
				bool r5 = fcntl(f2, F_SETLK, &fl2) == 0;
				bool r6 = fcntl(f1, F_SETLK, &conflict) == 0;
				br_ok = r1 && r2 && r3 && r4 && r5 && r6;
			}
			if (f1 >= 0) close(f1);
			if (f2 >= 0) close(f2);
			check("Wave 4A: fcntl(F_SETLK/F_GETLK) SQLite byte-range locks", br_ok);
		}
		{
			/* Wave 4D: TCP & UDP setsockopt/getsockopt backed by netd v2/v3 options. */
			int ts = socket(AF_INET, SOCK_STREAM, 0);
			int us = socket(AF_INET, SOCK_DGRAM, 0);
			bool opts_ok = false;
			if (ts >= 0 && us >= 0) {
				int one = 1, ttl = 42, buf = 65536, got_ttl = 0, got_buf = 0, got_nd = -1;
				socklen_t gl = sizeof(int);
				bool a = setsockopt(ts, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one)) == 0 &&
				         setsockopt(ts, IPPROTO_IP, IP_TTL, &ttl, sizeof(ttl)) == 0 &&
				         setsockopt(ts, SOL_SOCKET, SO_RCVBUF, &buf, sizeof(buf)) == 0 &&
				         getsockopt(ts, IPPROTO_TCP, TCP_NODELAY, &got_nd, &gl) == 0 && got_nd == 1 &&
				         getsockopt(ts, IPPROTO_IP, IP_TTL, &got_ttl, &gl) == 0 && got_ttl == 42 &&
				         getsockopt(ts, SOL_SOCKET, SO_RCVBUF, &got_buf, &gl) == 0 && got_buf == 65536;
				bool b = setsockopt(us, IPPROTO_IP, IP_TTL, &ttl, sizeof(ttl)) == 0 &&
				         setsockopt(us, SOL_SOCKET, SO_SNDBUF, &buf, sizeof(buf)) == 0;
				opts_ok = a && b;
			}
			if (ts >= 0) close(ts);
			if (us >= 0) close(us);
			check("Wave 4D: TCP/UDP setsockopt/getsockopt round-trip", opts_ok);
		}
		{
			std::ifstream esc("../given.txt");
			check("std::ifstream refuses ../ escape", !esc.is_open());
			std::ofstream ro("/ro/forbidden.txt");
			check("std::ofstream refuses /ro write", !ro.is_open());
			char rp[256];
			errno = 0;
			check("realpath(/work/..) fails EACCES", realpath("/work/..", rp) == nullptr && errno == EACCES);
		}

		/* Signal parent to revoke /work live, then verify immediate EACCES */
		{
			std::ofstream rdy("/work/ready");
			rdy << "ready\n";
			rdy.flush();
		}
		bool saw_revoked = false;
		auto rev_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
		while (std::chrono::steady_clock::now() < rev_deadline) {
			errno = 0;
			int fd = open("/work/given.txt", O_RDONLY);
			if (fd < 0 && errno == EACCES) {
				saw_revoked = true;
				break;
			}
			if (fd >= 0)
				close(fd);
			std::this_thread::sleep_for(std::chrono::milliseconds(5));
		}
		check("live revocation of /work immediately returns EACCES", saw_revoked);

		/* /ro must still work after /work is revoked */
		{
			std::ifstream in("/ro/readme.txt");
			std::string line;
			std::getline(in, line);
			check("/ro still readable after /work revoked", line == "read only");
		}

	} catch (const std::exception &e) {
		std::cout << "mlibc-cxx20: UNCAUGHT EXCEPTION: " << e.what() << "\n" << std::flush;
		g_failed = 1;
	}

	std::cout << (g_failed == 0 ? "MLIBC-CXX20: PASS\n" : "MLIBC-CXX20: FAIL\n") << std::flush;
	return g_failed;
}
