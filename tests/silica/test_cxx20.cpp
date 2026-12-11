#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <iostream>
#include <mutex>
#include <numeric>
#include <random>
#include <stdexcept>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace {

int g_failed = 0;

void check(const char *name, bool ok) {
	std::cout << "mlibc-cxx20: " << (ok ? "ok: " : "FAILED: ") << name << "\n" << std::flush;
	if (!ok)
		g_failed = 1;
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

thread_local int tl_id = 777;

} // namespace

int main() {
	try {
	/* 1. STL containers + algorithms + iostream */
	std::vector<int> v = {5, 1, 4, 2, 3};
	std::sort(v.begin(), v.end());
	int sum = std::accumulate(v.begin(), v.end(), 0);
	std::unordered_map<std::string, int> m;
	m["silica"] = sum;
	check("STL vector/sort/unordered_map", v[0] == 1 && v[4] == 5 && m["silica"] == 15);

	/* 2. Real C++ exception unwinding + RAII destructors via libunwind + dl_iterate_phdr */
	int unwound = 0;
	std::string caught;
	try {
		middle_frame(&unwound);
	} catch (const std::runtime_error &e) {
		caught = e.what();
	}
	check("C++ throw/catch + RAII stack unwinding", unwound == 1 && caught == "silica-unwind-ok");

	/* 3. std::thread + std::mutex + std::condition_variable + thread_local */
	std::mutex mu;
	std::condition_variable cv;
	int shared_count = 0;
	int done_threads = 0;
	std::atomic<int> tl_ok{0};
	std::vector<std::thread> threads;
	for (int t = 0; t < 3; t++) {
		try {
			threads.emplace_back([&, t]() {
				if (tl_id == 777) {
					tl_id = 1000 + t;
					if (tl_id == 1000 + t)
						tl_ok.fetch_add(1);
				}
				for (int i = 0; i < 400; i++) {
					std::lock_guard<std::mutex> lk(mu);
					shared_count++;
				}
				{
					std::lock_guard<std::mutex> lk(mu);
					done_threads++;
				}
				cv.notify_all();
			});
		} catch (const std::exception &e) {
			std::cout << "mlibc-cxx20: thread[" << t << "] error: " << e.what() << "\n" << std::flush;
			g_failed = 1;
		}
	}
	if (threads.size() == 3) {
		std::unique_lock<std::mutex> lk(mu);
		cv.wait(lk, [&] { return done_threads == 3; });
	}
	for (auto &t : threads)
		t.join();
	check("std::thread + mutex + condvar + thread_local",
		threads.size() == 3 && shared_count == 1200 && tl_ok.load() == 3 && tl_id == 777);

	/* 4. std::chrono + sleep_for */
	auto t0 = std::chrono::steady_clock::now();
	std::this_thread::sleep_for(std::chrono::milliseconds(5));
	auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
		std::chrono::steady_clock::now() - t0).count();
	check("std::chrono steady_clock + sleep_for", elapsed >= 5);

	/* 5. std::mt19937_64 seeded from getentropy via random_device */
	std::random_device rd;
	uint32_t a = rd(), b = rd(), c = rd();
	check("std::random_device produces entropy", !(a == b && b == c));

	/* 6. Capability-confined std::fstream */
	{
		std::ifstream in("given.txt");
		std::string line;
		std::getline(in, line);
		check("std::ifstream reads granted given.txt", line == "given by the parent");
	}
	{
		std::ofstream out("cxx_out.txt");
		out << "hello-cxx20\n";
	}
	{
		std::ifstream in("cxx_out.txt");
		std::string line;
		std::getline(in, line);
		check("std::ofstream/ifstream round-trip", line == "hello-cxx20");
	}
	{
		std::ifstream esc("../given.txt");
		check("std::ifstream refuses ../ escape", !esc.is_open());
		std::ofstream ro("/ro/forbidden.txt");
		check("std::ofstream refuses /ro write", !ro.is_open());
	}

	} catch (const std::exception &e) {
		std::cout << "mlibc-cxx20: UNCAUGHT EXCEPTION: " << e.what() << "\n" << std::flush;
		g_failed = 1;
	}

	std::cout << (g_failed == 0 ? "MLIBC-CXX20: PASS\n" : "MLIBC-CXX20: FAIL\n") << std::flush;
	return g_failed;
}
