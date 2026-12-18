#if !defined(__silica__) || !defined(__ELF__)
#error "Silica target identity macros missing"
#endif
#if defined(__linux__) || defined(linux) || defined(__linux) || defined(__gnu_linux__) || \
    defined(__unix__) || defined(unix) || defined(__unix) || defined(_GNU_SOURCE)
#error "Foreign Linux/Unix macro defined on Silica target"
#endif

#include <atomic>
#include <cstdint>
#include <stdexcept>
#include <string>

namespace {

std::atomic<int> g_dso_tls_dtors{0};

struct DsoTlsGuard {
	int value;
	DsoTlsGuard() : value(100) {}
	~DsoTlsGuard() { g_dso_tls_dtors.fetch_add(1, std::memory_order_relaxed); }
};

thread_local DsoTlsGuard g_dso_tls;

} // namespace

extern "C" int plugin_add(int a, int b) {
	return a + b;
}

extern "C" int plugin_tls_bump(int delta) {
	g_dso_tls.value += delta;
	return g_dso_tls.value;
}

extern "C" int plugin_tls_dtor_count(void) {
	return g_dso_tls_dtors.load(std::memory_order_acquire);
}

extern "C" uintptr_t plugin_code_addr(void) {
	return reinterpret_cast<uintptr_t>(&plugin_add);
}

extern "C" void plugin_throw_runtime(const char *msg) {
	throw std::runtime_error(std::string(msg ? msg : "plugin-error"));
}
