// Capability-native C++ orchestrator for `./tools/test.sh --guest toolchain`.
// Compiled with Silica's own `clang++ -static-pie` and run directly by
// unmodified Silica `init` against unmodified `fsd`, `netd`, and kernel.
#if !defined(__silica__) || !defined(__ELF__)
#error "Silica target identity macros missing"
#endif
#if defined(__linux__) || defined(linux) || defined(__linux) || defined(__gnu_linux__) || \
    defined(__unix__) || defined(unix) || defined(__unix) || defined(_GNU_SOURCE)
#error "Foreign Linux/Unix macro defined on Silica target"
#endif

#include <atomic>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <map>
#include <string>
#include <thread>
#include <vector>

namespace {

// Rights bitmask matching `silica_abi::Rights`.
constexpr uint32_t R_READ  = 1;
constexpr uint32_t R_WRITE = 2;
constexpr uint32_t R_EXEC  = 4;
constexpr uint32_t R_GRANT = 8;
constexpr uint32_t R_CALL  = R_READ | R_WRITE | R_GRANT;

// Kernel object types matching `mlibc/sysdeps/silica/rust/src/native.rs`.
constexpr uint32_t OBJ_ENDPOINT     = 6;
constexpr uint32_t OBJ_NOTIFICATION = 7;

// Wait modes matching `native.rs`.
constexpr uint32_t WAIT_FOREVER = 1;
constexpr uint32_t WAIT_TIMED   = 2;

constexpr uint64_t EXIT_LABEL  = 1;
constexpr uint64_t FAULT_BADGE = 1ULL << 62;
constexpr uint64_t SECOND_NS   = 1000000000ULL;

struct NativeGrant {
	uint64_t cap;
	uint32_t rights;
	uint32_t give;
	uint64_t badge;
};

struct NativeSpawnEx {
	const uint8_t *image_ptr;
	size_t image_len;
	uint64_t prepared_handle;
	const uint8_t *interp_ptr;
	size_t interp_len;
	uint8_t mem_bits;
	uint8_t aspace_bits;
	uint8_t space_bits;
	uint8_t stack_bits;
	uint32_t isolated;
	uint64_t id;
	uint64_t exit_ep;
	uint64_t fault_ep;
	uint64_t sched_cap;
	const uint64_t *sched_extra_ptr;
	size_t sched_extra_count;
	const NativeGrant *grants_ptr;
	size_t grant_count;
	const uint64_t *args_ptr;
	const uint8_t *opts_ptr;
	size_t opts_len;
};

struct NativeBytes {
	const char *ptr;
	size_t len;
};

struct NativeDir {
	NativeBytes name;
	NativeBytes path;
	uint64_t access;
};

struct NativeCommand {
	const NativeBytes *args;
	size_t arg_count;
	const NativeBytes *env;
	size_t env_count;
	const NativeDir *dirs;
	size_t dir_count;
	NativeBytes cwd;
	uint64_t modes;
	uint64_t event;
	uint64_t all_dirs;
	int32_t fds[4] = {0, 1, 2, 0};
};

using ServeCallback = size_t (*)(
	void *ctx,
	uint64_t badge,
	const uint8_t *req_ptr,
	size_t req_len,
	const uint64_t *req_caps,
	size_t req_cap_count,
	uint8_t *rep_ptr,
	size_t rep_cap,
	uint64_t *rep_caps_out,
	size_t *rep_cap_count_out
);

extern "C" {
uint64_t __silica_sys_native_first_grant(void);
int32_t __silica_sys_native_cap_inspect(uint64_t slot, uint32_t *ty_out, uint8_t *size_bits_out);
uint64_t __silica_sys_native_cap_free_slot(void);
void __silica_sys_native_cap_release_slot(uint64_t slot);
int32_t __silica_sys_native_cap_derive(uint64_t dst_slot, uint64_t src_slot, uint32_t rights, uint64_t badge);
int32_t __silica_sys_native_cap_delete(uint64_t slot);
int32_t __silica_sys_native_cap_revoke(uint64_t slot);
uint64_t __silica_sys_native_obj_new(uint32_t ty, uint8_t bits, uint64_t *slot_out);
int32_t __silica_sys_native_obj_destroy(uint64_t handle_id);
int32_t __silica_sys_native_notify_signal(uint64_t cap);
int32_t __silica_sys_native_notify_wait(uint64_t cap, uint32_t wait_mode, uint64_t wait_ns, uint64_t *badge_out);
uint64_t __silica_sys_native_mem_alloc(uint8_t bits, uint64_t *cap_out, size_t *addr_out);
int32_t __silica_sys_native_mem_free(uint64_t handle_id);
uint64_t __silica_sys_native_peer_map(uint64_t frame_cap, uint8_t bits, int32_t writable, size_t *addr_out);
int32_t __silica_sys_native_peer_unmap(uint64_t handle_id);
int32_t __silica_sys_native_ipc_call(
	uint64_t endpoint,
	const uint8_t *req_ptr, size_t req_len,
	const uint64_t *req_caps, size_t req_cap_count,
	uint8_t *rep_ptr, size_t rep_cap, size_t *rep_len_out,
	uint64_t *rep_caps_out, size_t *rep_cap_count_out,
	uint64_t limit_ns
);
int32_t __silica_sys_native_ipc_serve_until(uint64_t endpoint, uint64_t stop_note, void *ctx, ServeCallback cb);
int32_t __silica_sys_native_raw_recv(
	uint64_t ep, uint32_t wait_mode, uint64_t wait_ns,
	uint64_t *badge_out, uint64_t *label_out, uint64_t *words_out
);
int32_t __silica_sys_native_proc_spawn_ex(const NativeSpawnEx *spec, uint64_t *child_out);
int32_t __silica_sys_native_proc_spawn_command(
	const NativeSpawnEx *spec, const NativeCommand *command, uint64_t *child_out, int32_t *descriptors
);
int32_t __silica_sys_native_proc_destroy(uint64_t child_handle);
int32_t __silica_sys_native_proc_answer_peer_fault(
	uint64_t child_handle, uint64_t label, uint64_t w0, uint64_t w1, uint64_t w2, uint64_t w3
);
}

// ---- Little-endian wire helpers (spec/IDL.md §3) ----------------------------

void put_u16(std::vector<uint8_t> &b, uint16_t v) {
	b.push_back(static_cast<uint8_t>(v & 0xff));
	b.push_back(static_cast<uint8_t>((v >> 8) & 0xff));
}
void put_u32(std::vector<uint8_t> &b, uint32_t v) {
	for (int i = 0; i < 4; i++)
		b.push_back(static_cast<uint8_t>((v >> (8 * i)) & 0xff));
}
void put_u64(std::vector<uint8_t> &b, uint64_t v) {
	for (int i = 0; i < 8; i++)
		b.push_back(static_cast<uint8_t>((v >> (8 * i)) & 0xff));
}
uint32_t get_u32(const uint8_t *p) {
	uint32_t v = 0;
	std::memcpy(&v, p, 4);
	return v;
}
uint16_t get_u16(const uint8_t *p) {
	uint16_t v = 0;
	std::memcpy(&v, p, 2);
	return v;
}
uint64_t get_u64(const uint8_t *p) {
	uint64_t v = 0;
	std::memcpy(&v, p, 8);
	return v;
}

std::vector<uint8_t> idl_req(uint32_t ord, const std::vector<uint8_t> &body) {
	std::vector<uint8_t> msg;
	msg.reserve(20 + body.size());
	put_u32(msg, ord);
	put_u16(msg, 0); // flags: request
	put_u16(msg, 0); // status
	put_u32(msg, 1); // version
	put_u32(msg, static_cast<uint32_t>(4 + body.size()));
	put_u32(msg, static_cast<uint32_t>(body.size()));
	msg.insert(msg.end(), body.begin(), body.end());
	return msg;
}

bool idl_call(
	uint64_t ep,
	uint32_t ord,
	const std::vector<uint8_t> &body,
	const std::vector<uint64_t> &req_caps,
	std::vector<uint64_t> &rep_caps
) {
	auto req = idl_req(ord, body);
	uint8_t rep[512];
	size_t rep_len = 0;
	uint64_t out_caps[4] = {};
	size_t out_n = 0;
	int32_t rc = __silica_sys_native_ipc_call(
		ep, req.data(), req.size(),
		req_caps.empty() ? nullptr : req_caps.data(), req_caps.size(),
		rep, sizeof(rep), &rep_len,
		out_caps, &out_n,
		10 * SECOND_NS
	);
	if (rc != 0 || rep_len < 16)
		return false;
	uint16_t status = get_u16(rep + 6);
	if (status != 0)
		return false;
	rep_caps.assign(out_caps, out_caps + out_n);
	return true;
}

uint64_t derive_cap(uint64_t src, uint32_t rights, uint64_t badge = 0) {
	uint64_t slot = __silica_sys_native_cap_free_slot();
	if (slot == 0)
		return 0;
	if (__silica_sys_native_cap_derive(slot, src, rights, badge) != 0) {
		__silica_sys_native_cap_release_slot(slot);
		return 0;
	}
	return slot;
}

// ---- Minimal Directory / File / Tcp IDL clients -----------------------------

uint64_t dir_create_dir(uint64_t dir_ep, const std::string &name) {
	std::vector<uint8_t> body;
	put_u32(body, static_cast<uint32_t>(name.size()));
	body.insert(body.end(), name.begin(), name.end());
	std::vector<uint64_t> caps;
	if (!idl_call(dir_ep, 6, body, {}, caps) || caps.empty())
		return 0;
	return caps[0];
}

uint64_t dir_create_file(uint64_t dir_ep, const std::string &name) {
	std::vector<uint8_t> body;
	put_u32(body, static_cast<uint32_t>(name.size()));
	body.insert(body.end(), name.begin(), name.end());
	std::vector<uint64_t> caps;
	if (!idl_call(dir_ep, 5, body, {}, caps) || caps.empty())
		return 0;
	return caps[0];
}

bool dir_has_file(uint64_t dir_ep, const std::string &name) {
	std::vector<uint8_t> body;
	put_u32(body, static_cast<uint32_t>(name.size()));
	body.insert(body.end(), name.begin(), name.end());
	put_u32(body, 1); // READ
	std::vector<uint64_t> caps;
	if (!idl_call(dir_ep, 3, body, {}, caps) || caps.empty())
		return false;
	for (uint64_t c : caps) {
		__silica_sys_native_cap_delete(c);
		__silica_sys_native_cap_release_slot(c);
	}
	return true;
}

uint64_t dir_restrict_ro(uint64_t dir_ep) {
	std::vector<uint8_t> body;
	put_u32(body, 1); // READ only
	std::vector<uint64_t> caps;
	if (!idl_call(dir_ep, 13, body, {}, caps) || caps.empty())
		return 0;
	return caps[0];
}

bool dir_watch(uint64_t dir_ep, uint64_t note_cap) {
	uint64_t lent = derive_cap(note_cap, R_WRITE);
	if (!lent)
		return false;
	std::vector<uint8_t> body = { 0 }; // cap index 0
	std::vector<uint64_t> caps;
	return idl_call(dir_ep, 14, body, { lent }, caps);
}

bool file_write_all(uint64_t file_ep, const uint8_t *data, size_t len) {
	size_t off = 0;
	while (off < len) {
		size_t chunk = len - off;
		if (chunk > 4096)
			chunk = 4096;
		std::vector<uint8_t> body;
		body.reserve(12 + chunk);
		put_u64(body, static_cast<uint64_t>(off));
		put_u32(body, static_cast<uint32_t>(chunk));
		body.insert(body.end(), data + off, data + off + chunk);
		std::vector<uint64_t> caps;
		if (!idl_call(file_ep, 3, body, {}, caps))
			return false;
		off += chunk;
	}
	return true;
}

bool write_dir_file(uint64_t dir_ep, const std::string &name, const uint8_t *data, size_t len) {
	uint64_t f = dir_create_file(dir_ep, name);
	if (!f)
		return false;
	bool ok = file_write_all(f, data, len);
	__silica_sys_native_cap_delete(f);
	__silica_sys_native_cap_release_slot(f);
	return ok;
}

uint64_t tcp_open_dns(uint64_t tcp_ep) {
	std::vector<uint64_t> caps;
	if (!idl_call(tcp_ep, 12, {}, {}, caps) || caps.empty())
		return 0;
	return caps[0];
}

// ---- Minimal `silica.pkg.Loader` server for dynamic PIE tests ---------------

struct LoadedLib {
	uint64_t mem_handle = 0;
	uint64_t frame_cap = 0;
	uint64_t byte_len = 0;
};

struct LoaderState {
	std::map<std::string, LoadedLib> libs;
};

size_t loader_serve_cb(
	void *ctx,
	uint64_t /*badge*/,
	const uint8_t *req_ptr,
	size_t req_len,
	const uint64_t *req_caps,
	size_t req_cap_count,
	uint8_t *rep_ptr,
	size_t rep_cap,
	uint64_t *rep_caps_out,
	size_t *rep_cap_count_out
) {
	for (size_t i = 0; i < req_cap_count; i++) {
		__silica_sys_native_cap_delete(req_caps[i]);
		__silica_sys_native_cap_release_slot(req_caps[i]);
	}
	*rep_cap_count_out = 0;

	auto write_err = [&](uint32_t ord, uint16_t status, uint32_t err_code) -> size_t {
		std::vector<uint8_t> out;
		put_u32(out, ord);
		put_u16(out, 1); // reply
		put_u16(out, status);
		put_u32(out, 1); // version
		if (status == 1) {
			put_u32(out, 8);
			put_u32(out, 4);
			put_u32(out, err_code);
		} else {
			put_u32(out, 0);
		}
		if (out.size() > rep_cap)
			return 0;
		std::memcpy(rep_ptr, out.data(), out.size());
		return out.size();
	};

	if (req_len < 20)
		return write_err(0, 3, 0);
	uint32_t ord = get_u32(req_ptr);
	if (ord != 1)
		return write_err(ord, 2, 0);
	uint32_t body_len = get_u32(req_ptr + 16);
	if (20 + body_len > req_len || body_len < 4)
		return write_err(ord, 3, 0);
	uint32_t slen = get_u32(req_ptr + 20);
	if (4 + slen > body_len)
		return write_err(ord, 3, 0);
	std::string soname(reinterpret_cast<const char *>(req_ptr + 24), slen);

	auto *state = static_cast<LoaderState *>(ctx);
	auto it = state->libs.find(soname);
	if (it == state->libs.end())
		return write_err(ord, 1, 1); // Error::NotFound

	uint64_t derived = derive_cap(it->second.frame_cap, R_READ | R_EXEC);
	if (!derived)
		return write_err(ord, 1, 3); // Error::Io

	std::vector<uint8_t> out;
	put_u32(out, ord);
	put_u16(out, 1); // reply
	put_u16(out, 0); // ok
	put_u32(out, 1); // version
	put_u32(out, 13); // payload: 4 + 8 + 1
	put_u32(out, 9);  // field list body: u64 len + u8 cap_idx
	put_u64(out, it->second.byte_len);
	out.push_back(0); // cap index 0
	if (out.size() > rep_cap) {
		__silica_sys_native_cap_delete(derived);
		__silica_sys_native_cap_release_slot(derived);
		return 0;
	}
	std::memcpy(rep_ptr, out.data(), out.size());
	rep_caps_out[0] = derived;
	*rep_cap_count_out = 1;
	return out.size();
}

// ---- Bundle unpacker --------------------------------------------------------

std::map<std::string, std::vector<uint8_t>> unpack_bundle(uint64_t frame_slot) {
	std::map<std::string, std::vector<uint8_t>> out;
	uint32_t ty = 0;
	uint8_t bits = 0;
	if (__silica_sys_native_cap_inspect(frame_slot, &ty, &bits) != 0 || bits >= 40)
		return out;
	size_t addr = 0;
	uint64_t map_h = __silica_sys_native_peer_map(frame_slot, bits, 0, &addr);
	if (!map_h)
		return out;
	const uint8_t *base = reinterpret_cast<const uint8_t *>(addr);
	size_t total = static_cast<size_t>(1) << bits;
	size_t off = 0;
	if (total >= 4) {
		uint32_t count = get_u32(base);
		off = 4;
		for (uint32_t i = 0; i < count && off + 4 <= total; i++) {
			uint32_t nlen = get_u32(base + off);
			off += 4;
			if (off + nlen + 8 > total)
				break;
			std::string name(reinterpret_cast<const char *>(base + off), nlen);
			off += nlen;
			uint64_t flen = get_u64(base + off);
			off += 8;
			if (flen > total - off)
				break;
			out.emplace(std::move(name), std::vector<uint8_t>(base + off, base + off + flen));
			off += static_cast<size_t>(flen);
		}
		if (out.size() != count)
			out.clear();
	}
	__silica_sys_native_peer_unmap(map_h);
	return out;
}

uint8_t bits_for_size(size_t n) {
	uint8_t b = 12;
	while ((static_cast<size_t>(1) << b) < n && b < 30)
		b++;
	return b;
}

bool add_loader_lib(LoaderState &st, const std::string &name, const std::vector<uint8_t> &bytes) {
	uint8_t bits = bits_for_size(bytes.size());
	uint64_t cap = 0;
	size_t addr = 0;
	uint64_t h = __silica_sys_native_mem_alloc(bits, &cap, &addr);
	if (!h)
		return false;
	std::memcpy(reinterpret_cast<void *>(addr), bytes.data(), bytes.size());
	st.libs[name] = LoadedLib{ h, cap, static_cast<uint64_t>(bytes.size()) };
	return true;
}

// Synthesize a minimal hostile ELF64 DSO with a PF_W | PF_X PT_LOAD segment.
std::vector<uint8_t> make_hostile_wx_dso() {
	std::vector<uint8_t> elf(4096, 0);
	const uint8_t ident[16] = { 0x7f, 'E', 'L', 'F', 2, 1, 1, 0 };
	std::memcpy(elf.data(), ident, 16);
	uint16_t e_type = 3; // ET_DYN
#if defined(__amd64__)
	uint16_t e_machine = 62;
#elif defined(__aarch64__)
	uint16_t e_machine = 183;
#else
#error "unsupported arch"
#endif
	uint32_t e_version = 1;
	uint64_t e_phoff = 64;
	uint16_t e_ehsize = 64, e_phentsize = 56, e_phnum = 1;
	std::memcpy(elf.data() + 16, &e_type, 2);
	std::memcpy(elf.data() + 18, &e_machine, 2);
	std::memcpy(elf.data() + 20, &e_version, 4);
	std::memcpy(elf.data() + 32, &e_phoff, 8);
	std::memcpy(elf.data() + 52, &e_ehsize, 2);
	std::memcpy(elf.data() + 54, &e_phentsize, 2);
	std::memcpy(elf.data() + 56, &e_phnum, 2);

	// PT_LOAD with PF_R | PF_W | PF_X (7) — forbidden by W^X!
	uint32_t p_type = 1;
	uint32_t p_flags = 7;
	uint64_t p_offset = 0, p_vaddr = 0, p_paddr = 0, p_filesz = 4096, p_memsz = 4096, p_align = 4096;
	uint8_t *ph = elf.data() + 64;
	std::memcpy(ph + 0, &p_type, 4);
	std::memcpy(ph + 4, &p_flags, 4);
	std::memcpy(ph + 8, &p_offset, 8);
	std::memcpy(ph + 16, &p_vaddr, 8);
	std::memcpy(ph + 24, &p_paddr, 8);
	std::memcpy(ph + 32, &p_filesz, 8);
	std::memcpy(ph + 40, &p_memsz, 8);
	std::memcpy(ph + 48, &p_align, 8);
	return elf;
}

// Commands that must be refused before anything is launched. Use a real
// executable so that none is refused merely because image loading failed.
/// `ok`, saying which check it was if not.
bool checked(bool ok, int line) {
	if (!ok)
		std::cout << "toolchaincheck.cpp:" << line << ": check failed\n" << std::flush;
	return ok;
}

bool rejected_commands(const std::vector<uint8_t> &image) {
	NativeSpawnEx spec{};
	spec.image_ptr = image.data();
	spec.image_len = image.size();
	spec.mem_bits = 23;
	spec.aspace_bits = 17;
	spec.id = 109;
	uint64_t slot = 0;
	const auto event = __silica_sys_native_obj_new(OBJ_NOTIFICATION, 0, &slot);
	if (!event) return false;
	const auto endpoint = __silica_sys_native_obj_new(OBJ_ENDPOINT, 0, &spec.exit_ep);
	if (!endpoint) {
		__silica_sys_native_obj_destroy(event);
		return false;
	}
	spec.fault_ep = spec.exit_ep;
	const NativeBytes words[] = {{"x", 1}, {"ok", 2}};
	NativeCommand command{};
	command.args = words;
	command.arg_count = 2;
	auto refuses = [&](int32_t error, int line = __builtin_LINE()) {
		uint64_t child = 0;
		int32_t fds[] = {-1, -1, -1};
		const auto rc = __silica_sys_native_proc_spawn_command(&spec, &command, &child, fds);
		if (child) __silica_sys_native_proc_destroy(child);
		return checked(rc == error && !child && fds[0] == -1 && fds[1] == -1 && fds[2] == -1, line);
	};
	auto rejects = [&](uint64_t modes, uint64_t note, int line = __builtin_LINE()) {
		command.modes = modes;
		command.event = note;
		return refuses(EINVAL, line);
	};
	bool ok = rejects(64, slot) && rejects(UINT64_MAX, slot) && rejects(1, 0);
	for (unsigned i = 0; i < 3; ++i)
		ok = ok && rejects(9u << i, slot); // both pipe and null
	uint64_t args[8]{};
	spec.args_ptr = args;
	ok = ok && rejects(2, slot);
	spec.args_ptr = nullptr;
	const NativeGrant grant{slot, 0, 0, 0};
	spec.grants_ptr = &grant;
	spec.grant_count = 1;
	ok = ok && rejects(2, slot);
	spec.grants_ptr = nullptr;
	spec.grant_count = 0;
	constexpr char options[] = "dirs=work:0";
	spec.opts_ptr = reinterpret_cast<const uint8_t *>(options);
	spec.opts_len = sizeof(options) - 1;
	ok = ok && rejects(2, slot);
	spec.opts_ptr = nullptr;
	spec.opts_len = 0;

	// Strings no program can be given, and an array that is not there.
	auto with = [&](const NativeBytes *args, size_t count, const NativeBytes *env, size_t entries, int line = __builtin_LINE()) {
		command.args = args;
		command.arg_count = count;
		command.env = env;
		command.env_count = entries;
		return rejects(0, 0, line);
	};
	const NativeBytes nul{"a\0b", 3}, unnamed{"=1", 2}, bare{"1", 1}, missing{nullptr, 1};
	ok = ok && with(nullptr, 0, nullptr, 0) && with(nullptr, 1, nullptr, 0) && with(&nul, 1, nullptr, 0) &&
		with(&missing, 1, nullptr, 0) && with(words, 2, &unnamed, 1) && with(words, 2, &bare, 1) &&
		with(words, 2, &nul, 1) && with(words, 2, nullptr, 1);
	command.env = nullptr;
	command.env_count = 0;
	// The names are refused although the caller has the directory.
	for (const NativeBytes name : {NativeBytes{"", 0}, {".", 1}, {"..", 2}, {"a//b", 4}, {"a/../b", 6}, {"/a", 2}, {"a\0", 2}, {"\xff", 1}}) {
		const NativeDir dir{name, {"/work", 5}, 0};
		command.dirs = &dir;
		command.dir_count = 1;
		ok = ok && rejects(0, 0);
	}
	const NativeDir unknown{{"a", 1}, {"/work", 5}, 3}, plain{{"a", 1}, {"/work", 5}, 0};
	command.dirs = &unknown;
	ok = ok && rejects(0, 0);
	command.dirs = &plain;
	command.all_dirs = 1;
	ok = ok && rejects(0, 0);
	command.all_dirs = 0;
	const NativeDir twice[] = {{{"a", 1}, {"/work", 5}, 0}, {{"a", 1}, {"/work", 5}, 0}};
	command.dirs = twice;
	command.dir_count = 2;
	ok = ok && rejects(0, 0);
	// What the caller does not have, it cannot give.
	const NativeDir ungranted{{"a", 1}, {"/other", 6}, 0};
	command.dirs = &ungranted;
	command.dir_count = 1;
	ok = ok && refuses(ENOENT);
	const NativeDir above{{"a", 1}, {"/work/..", 8}, 0};
	command.dirs = &above;
	ok = ok && refuses(EACCES);
	const NativeDir everything{{"a", 1}, {"/", 1}, 0};
	command.dirs = &everything;
	ok = ok && refuses(EACCES);
	ok = __silica_sys_native_obj_destroy(endpoint) == 0 && ok;
	return __silica_sys_native_obj_destroy(event) == 0 && ok;
}

int run_child(
	const char *label,
	const std::vector<uint8_t> &image,
	const std::vector<uint8_t> *interp,
	uint8_t mem_bits,
	uint64_t id,
	const std::vector<NativeGrant> &grants,
	const std::string &opts,
	uint64_t watch_dir_ep = 0,
	uint64_t revoke_gate_cap = 0,
	const uint64_t *args = nullptr
) {
	uint64_t exit_ep = 0;
	uint64_t exit_obj = __silica_sys_native_obj_new(OBJ_ENDPOINT, 0, &exit_ep);
	if (!exit_obj) {
		std::cout << "toolchaincheck: failed to create exit endpoint for " << label << "\n" << std::flush;
		return -1;
	}

	uint64_t watch_note = 0;
	uint64_t watch_obj = 0;
	std::atomic<bool> stop_watch{false};
	std::thread watcher;
	if (watch_dir_ep && revoke_gate_cap) {
		watch_obj = __silica_sys_native_obj_new(OBJ_NOTIFICATION, 0, &watch_note);
		if (watch_obj && dir_watch(watch_dir_ep, watch_note)) {
			watcher = std::thread([&, watch_dir_ep, revoke_gate_cap, watch_note]() {
				while (!stop_watch.load(std::memory_order_acquire)) {
					uint64_t bits = 0;
					int32_t r = __silica_sys_native_notify_wait(watch_note, WAIT_FOREVER, 0, &bits);
					if (stop_watch.load(std::memory_order_acquire))
						break;
					if (r == 0 && dir_has_file(watch_dir_ep, "ready")) {
						__silica_sys_native_cap_revoke(revoke_gate_cap);
						std::cout << "toolchaincheck: revoked work dir for " << label << "\n" << std::flush;
						break;
					}
				}
			});
		}
	}

	NativeSpawnEx spec{};
	spec.image_ptr = image.data();
	spec.image_len = image.size();
	spec.interp_ptr = interp ? interp->data() : nullptr;
	spec.interp_len = interp ? interp->size() : 0;
	spec.mem_bits = mem_bits;
	spec.aspace_bits = 17;
	spec.id = id;
	spec.exit_ep = exit_ep;
	spec.fault_ep = exit_ep;
	spec.grants_ptr = grants.empty() ? nullptr : grants.data();
	spec.grant_count = grants.size();
	spec.args_ptr = args;
	spec.opts_ptr = opts.empty() ? nullptr : reinterpret_cast<const uint8_t *>(opts.data());
	spec.opts_len = opts.size();

	uint64_t child_h = 0;
	int32_t sr = __silica_sys_native_proc_spawn_ex(&spec, &child_h);
	if (sr != 0) {
		std::cout << "toolchaincheck: spawn failed for " << label << " rc=" << sr << "\n" << std::flush;
		stop_watch.store(true, std::memory_order_release);
		if (watch_note) __silica_sys_native_notify_signal(watch_note);
		if (watcher.joinable()) watcher.join();
		if (watch_obj) __silica_sys_native_obj_destroy(watch_obj);
		__silica_sys_native_obj_destroy(exit_obj);
		return -1;
	}

	int exit_code = -1;
	while (true) {
		uint64_t badge = 0, msg_label = 0, words[4] = {};
		int32_t rr = __silica_sys_native_raw_recv(exit_ep, WAIT_TIMED, 45 * SECOND_NS, &badge, &msg_label, words);
		if (rr != 0) {
			std::cout << "toolchaincheck: timed out waiting for " << label << " rc=" << rr << "\n" << std::flush;
			break;
		}
		if (badge == (id | FAULT_BADGE)) {
			if (__silica_sys_native_proc_answer_peer_fault(child_h, msg_label, words[0], words[1], words[2], words[3]))
				continue;
			std::cout << "toolchaincheck: child " << label << " faulted ip=0x"
			          << std::hex << words[0] << " addr=0x" << words[1] << std::dec << "\n" << std::flush;
			break;
		}
		if (badge == id && msg_label == EXIT_LABEL) {
			exit_code = static_cast<int>(static_cast<int64_t>(words[0]));
			break;
		}
	}

	stop_watch.store(true, std::memory_order_release);
	if (watch_note) __silica_sys_native_notify_signal(watch_note);
	if (watcher.joinable()) watcher.join();
	if (watch_obj) __silica_sys_native_obj_destroy(watch_obj);
	__silica_sys_native_proc_destroy(child_h);
	__silica_sys_native_obj_destroy(exit_obj);
	return exit_code;
}

// Start `image` as a command with a record this parent wrote by hand, and say
// how it ended. The program under test exits 0 for the argument "ok" and has
// to exit 1 before main for a record that is not exactly right.
int run_record(
	const std::vector<uint8_t> &image,
	const std::string &record,
	uint64_t bytes,
	uint64_t args,
	uint64_t env,
	uint64_t dirs,
	const std::vector<NativeGrant> &extra = {},
	uint32_t rights = R_READ,
	uint64_t runs = 0
) {
	constexpr uint64_t marker = 0x32646e616d6d6f63; // "command2"
	uint64_t cap = 0;
	size_t at = 0;
	const auto memory = __silica_sys_native_mem_alloc(12, &cap, &at);
	if (!memory || record.size() > 4096) return -1;
	std::memcpy(reinterpret_cast<void *>(at), record.data(), record.size());
	std::vector<NativeGrant> grants(5);
	grants.push_back({cap, rights, 0, 0});
	grants.insert(grants.end(), extra.begin(), extra.end());
	const uint64_t words[8] = {marker, 0, bytes, args, env, dirs, runs, 0};
	const int rc = run_child("record", image, nullptr, 23, 107, grants, "", 0, 0, words);
	__silica_sys_native_mem_free(memory);
	return rc;
}

bool check_records(const std::vector<uint8_t> &image, uint64_t dir) {
	using namespace std::string_literals;
	const auto good = "x\0ok\0A=1\0/\0"s;
	const auto n = good.size();
	const NativeGrant work{dir, R_CALL, 0, 0};
	const auto named = "x\0ok\0d\0/d\0"s;
	const auto refused = [](int rc, int line = __builtin_LINE()) { return checked(rc == 1, line); };
	const auto accepted = [](int rc, int line = __builtin_LINE()) { return checked(rc == 0, line); };
	return accepted(run_record(image, good, n, 2, 1, 0)) &&
		accepted(run_record(image, named, named.size(), 2, 0, 1, {work})) &&
		accepted(run_record(image, named, named.size(), 2, 0, 1, {work}, R_READ, 1)) &&
		// Counts the strings do not bear out, and a length outside the frame.
		refused(run_record(image, good, n, 0, 3, 0)) &&
		refused(run_record(image, good, n, 1, 1, 0)) &&
		refused(run_record(image, good, n, 3, 1, 0)) &&
		refused(run_record(image, good, n, UINT64_MAX, 2, 0)) &&
		refused(run_record(image, good, n - 1, 2, 1, 0)) &&
		refused(run_record(image, good, n + 1, 2, 1, 0)) &&
		refused(run_record(image, good, 0, 2, 1, 0)) &&
		refused(run_record(image, good, 4097, 2, 1, 0)) &&
		refused(run_record(image, good, UINT64_MAX, 2, 1, 0)) &&
		refused(run_record(image, "x\0ok\0=1\0/\0"s, 10, 2, 1, 0)) &&
		refused(run_record(image, "x\0ok\0A=1\0d\0"s, 11, 2, 1, 0)) &&
		// Directories named and not given, or given and not named.
		refused(run_record(image, named, named.size(), 2, 0, 1)) &&
		refused(run_record(image, good, n, 2, 1, 0, {work})) &&
		refused(run_record(image, good, n, 2, 1, UINT64_MAX - 5)) &&
		// Programs to run in a directory that was not given.
		refused(run_record(image, named, named.size(), 2, 0, 1, {work}, R_READ, 2)) &&
		refused(run_record(image, good, n, 2, 1, 0, {}, R_READ, 1)) &&
		// A record its parent also lets the child change is not one.
		refused(run_record(image, good, n, 2, 1, 0, {}, R_READ | R_WRITE));
}

// The bootstrap outputs stay in the parent's bundle. Only the source and
// output directories are granted to the compiler, never the parent's root.
struct Directory {
	uint64_t cap;
	explicit Directory(uint64_t c) : cap(c) {}
	Directory(const Directory &) = delete;
	Directory &operator=(const Directory &) = delete;
	~Directory() {
		if (cap) {
			__silica_sys_native_cap_delete(cap);
			__silica_sys_native_cap_release_slot(cap);
		}
	}
};

bool matches_file(const std::string &path, const std::vector<uint8_t> &expected) {
	auto *f = std::fopen(path.c_str(), "rb");
	if (!f)
		return false;
	uint8_t buf[4096];
	size_t off = 0;
	while (off < expected.size()) {
		size_t n = std::fread(buf, 1, sizeof(buf), f);
		if (!n || n > expected.size() - off || std::memcmp(buf, expected.data() + off, n))
			break;
		off += n;
	}
	bool ok = off && off == expected.size() && std::fgetc(f) == EOF && std::feof(f) && !std::ferror(f);
	return std::fclose(f) == 0 && ok;
}

bool check_idlc(uint64_t root, const Directory &out, const std::map<std::string, std::vector<uint8_t>> &files) {
	Directory src(dir_create_dir(root, "tc-idl"));
	if (!src.cap || !out.cap)
		return false;

	std::string args;
	size_t sources = 0;
	std::map<std::string, Directory> groups;
	for (const auto &[path, bytes] : files) {
		if (!path.starts_with("silica/"))
			continue;
		auto slash = path.find('/', 7);
		if (slash == std::string::npos || !path.ends_with(".idl"))
			return false;
		auto group = path.substr(7, slash - 7);
		if (!groups.count(group))
			groups.try_emplace(group, dir_create_dir(src.cap, group));
		auto cap = groups.at(group).cap;
		if (!cap || !write_dir_file(cap, path.substr(slash + 1), bytes.data(), bytes.size())) {
			std::cout << "toolchaincheck: failed to stage " << path << "\n" << std::flush;
			return false;
		}
		args += " arg=/" + path;
		++sources;
	}
	groups.clear();
	Directory input(dir_restrict_ro(src.cap));
	if (!sources || !input.cap)
		return false;
	const auto &image = files.at("silica-idlc");
	const std::string opts = "name=silica-idlc dirs=silica:0,out:1 arg=rust arg=";
	const std::vector<NativeGrant> grants = {{input.cap, R_CALL, 0, 0}, {out.cap, R_CALL, 0, 0}};
	int rc = run_child("idlc", image, nullptr, 25, 104, grants, opts + "/out" + args);
	if (rc != 0) {
		std::cout << "toolchaincheck: failed to generate modules, rc=" << rc << "\n" << std::flush;
		return false;
	}
	size_t modules = 0;
	for (const auto &[path, bytes] : files) {
		if (!path.starts_with("expected/"))
			continue;
		if (!matches_file("/work/tc-gen/" + path.substr(9), bytes)) {
			std::cout << "toolchaincheck: failed byte comparison for " << path << "\n" << std::flush;
			return false;
		}
		++modules;
	}
	if (modules != sources)
		return false;
	std::cout << "toolchaincheck: " << modules << " IDL modules matched byte for byte\n" << std::flush;
	// The same invocation with its destination inside the read-only tree
	// must report a write failure, never a fault or a successful exit.
	return run_child("idlc_readonly", image, nullptr, 25, 105, grants, opts + "/silica" + args) == 1;
}

// Sign the actual compiler output. The public all-zero test seed is never
// a machine credential. Only the signing invocation gets its directory.
bool check_package(uint64_t root, const Directory &generated, const std::map<std::string, std::vector<uint8_t>> &files) {
	Directory signing(dir_create_dir(root, "tc-sign")), output(dir_create_dir(root, "tc-package"));
	Directory trust(dir_create_dir(root, "tc-trust"));
	const uint8_t seed[32] = {};
	const auto &keys = files.at("package.keys");
	if (!signing.cap || !output.cap || !write_dir_file(signing.cap, "seed", seed, sizeof(seed)) ||
	    !trust.cap || !write_dir_file(trust.cap, "keys", keys.data(), keys.size()))
		return false;
	Directory source(dir_restrict_ro(generated.cap)), signer(dir_restrict_ro(signing.cap));
	if (!source.cap || !signer.cap)
		return false;
	const auto &image = files.at("pkgmake");
	const std::string opts = "name=pkgmake dirs=src:0,out:1";
	const std::string args = " arg=protocols arg=/src arg=/out/manifest arg=/out/signature";
	const std::string bundle = " arg=bundle arg=/sign/seed" + args;
	std::vector<NativeGrant> grants = {{source.cap, R_CALL, 0, 0}, {output.cap, R_CALL, 0, 0}};
	if (run_child("pkg_no_seed", image, nullptr, 25, 109, grants, opts + bundle) != 1 ||
	    dir_has_file(output.cap, "manifest") || dir_has_file(output.cap, "signature"))
		return false;
	grants.push_back({signer.cap, R_CALL, 0, 0});
	if (run_child("pkg_sign", image, nullptr, 25, 110, grants, opts + ",sign:2" + bundle) != 0 ||
	    !matches_file("/work/tc-package/manifest", files.at("package.manifest")) ||
	    !matches_file("/work/tc-package/signature", files.at("package.signature")))
		return false;
	Directory result(dir_restrict_ro(output.cap)), trusted(dir_restrict_ro(trust.cap));
	if (!result.cap || !trusted.cap)
		return false;
	const std::vector<NativeGrant> readonly = {
		{source.cap, R_CALL, 0, 0}, {result.cap, R_CALL, 0, 0}, {trusted.cap, R_CALL, 0, 0}
	};
	const std::string verify = opts + ",trust:2 arg=verify arg=/trust/keys" + args;
	return run_child("pkg_verify", image, nullptr, 25, 111, readonly, verify) == 0 &&
		write_dir_file(generated.cap, "unexpected", seed, 1) &&
		run_child("pkg_changed", image, nullptr, 25, 112, readonly, verify) == 1;
}

// Package the same compiler that generated the bindings. The verifier
// receives only the finished bundle and an independent trust directory.
bool check_sdk(uint64_t root, const std::map<std::string, std::vector<uint8_t>> &files) {
	const auto &sdk = files.at("silica-sdk");
	Directory work(dir_create_dir(root, "tc-workspace"));
	if (!work.cap || run_child("sdk_new", sdk, nullptr, 25, 115, {{work.cap, R_CALL, 0, 0}},
	    "name=silica-sdk dirs=work:0 arg=new arg=example arg=/work/example") != 0)
		return false;
	auto *cargo = std::fopen("/work/tc-workspace/example/Cargo.toml", "rb");
	if (!cargo)
		return false;
	char line[512];
	bool has_sdk = false;
	while (std::fgets(line, sizeof(line), cargo)) {
		if (std::strcmp(line, "silica-sdk = { path = \"/work/system/sdk\" }\n") == 0)
			has_sdk = true;
	}
	bool ok = has_sdk && std::feof(cargo) && !std::ferror(cargo);
	if (std::fclose(cargo) != 0 || !ok)
		return false;
	Directory src(dir_create_dir(root, "tc-app")), out(dir_create_dir(root, "tc-sdk"));
	Directory signing(dir_create_dir(root, "tc-sdk-sign")), trust(dir_create_dir(root, "tc-sdk-trust"));
	const uint8_t seed[32] = {};
	const auto &keys = files.at("package.keys");
	const auto &manifest = files.at("silica-app.toml");
	const auto &compiler = files.at("silica-idlc");
	if (!src.cap || !out.cap || !signing.cap || !trust.cap ||
	    !write_dir_file(src.cap, "silica-app.toml", manifest.data(), manifest.size()) ||
	    !write_dir_file(src.cap, "compiler", compiler.data(), compiler.size()) ||
	    !write_dir_file(signing.cap, "seed", seed, sizeof(seed)) ||
	    !write_dir_file(trust.cap, "keys", keys.data(), keys.size()))
		return false;
	Directory app(dir_restrict_ro(src.cap)), signer(dir_restrict_ro(signing.cap));
	if (!app.cap || !signer.cap || run_child("sdk_pack", sdk, nullptr, 25, 113,
	    {{app.cap, R_CALL, 0, 0}, {out.cap, R_CALL, 0, 0}, {signer.cap, R_CALL, 0, 0}},
	    "name=silica-sdk dirs=app:0,out:1,sign:2 arg=pack arg=/app arg=/out "
	    "arg=--bin arg=/app/compiler arg=--seed arg=/sign/seed") != 0)
		return false;
	Directory bundle(dir_restrict_ro(out.cap)), trusted(dir_restrict_ro(trust.cap));
	return bundle.cap && trusted.cap && run_child("sdk_verify", sdk, nullptr, 25, 114,
		{{bundle.cap, R_CALL, 0, 0}, {trusted.cap, R_CALL, 0, 0}},
		"name=silica-sdk dirs=bundle:0,trust:1 arg=verify arg=/bundle arg=/trust/keys") == 0;
}

} // namespace

int main() {
	uint64_t first = __silica_sys_native_first_grant();
	uint64_t root_dir = first + 0;
	uint64_t tcp_cap  = first + 1;
	uint64_t bundle_cap = first + 2;

	auto files = unpack_bundle(bundle_cap);
	std::cout << "toolchaincheck: unpacked " << files.size() << " artifacts\n" << std::flush;
	if (!files.count("test-cxx-dyn") || !files.count("test-c-static-pie") ||
	    !files.count("test-zero-cap") || !files.count("ld-silica.so") ||
	    !files.count("libc.so") || !files.count("libunwind.so.1") ||
	    !files.count("libc++abi.so.1") || !files.count("libc++.so.1") ||
	    !files.count("libplugin.so") || !files.count("libdirplugin.so") || !files.count("silica-idlc")) {
		std::cout << "toolchaincheck: missing required bundle artifacts\n" << std::flush;
		std::cout << "toolchaincheck: done\n" << std::flush;
		return 1;
	}

	// Start in-process `silica.pkg.Loader` server for dynamic PIE children.
	LoaderState loader_state;
	for (const char *so : { "libc.so", "libunwind.so.1", "libc++abi.so.1", "libc++.so.1", "libplugin.so" }) {
		if (!add_loader_lib(loader_state, so, files[so])) {
			std::cout << "toolchaincheck: failed to stage " << so << "\n" << std::flush;
			std::cout << "toolchaincheck: done\n" << std::flush;
			return 1;
		}
	}
	uint64_t loader_ep = 0, stop_note = 0;
	uint64_t loader_obj = __silica_sys_native_obj_new(OBJ_ENDPOINT, 0, &loader_ep);
	uint64_t stop_obj   = __silica_sys_native_obj_new(OBJ_NOTIFICATION, 0, &stop_note);
	std::thread loader_thread([&]() {
		__silica_sys_native_ipc_serve_until(loader_ep, stop_note, &loader_state, loader_serve_cb);
	});

	// Prepare `tc-work` and `tc-ro` sandbox directories.
	uint64_t work_dir = dir_create_dir(root_dir, "tc-work");
	uint64_t ro_full  = dir_create_dir(root_dir, "tc-ro");
	uint64_t ro_dir   = ro_full ? dir_restrict_ro(ro_full) : 0;
	const char given[] = "given by the parent\n";
	const char ro_txt[] = "read only\n";
	auto badwx = make_hostile_wx_dso();
	bool fs_ok = work_dir && ro_full && ro_dir &&
		write_dir_file(work_dir, "given.txt", reinterpret_cast<const uint8_t *>(given), sizeof(given) - 1) &&
		write_dir_file(work_dir, "libdirplugin.so", files["libdirplugin.so"].data(), files["libdirplugin.so"].size()) &&
		write_dir_file(work_dir, "libbadwx.so", badwx.data(), badwx.size()) &&
		write_dir_file(ro_full, "readme.txt", reinterpret_cast<const uint8_t *>(ro_txt), sizeof(ro_txt) - 1);

	uint64_t dns_cap = tcp_open_dns(tcp_cap);

	// 1. Dynamic PIE C++20 program (`test-cxx-dyn`) with Loader, FS grants + live revoke, TCP/UDP/DNS.
	int rc_cxx = -1;
	if (fs_ok && dns_cap) {
		uint64_t work_gate = derive_cap(work_dir, R_CALL);
		std::vector<NativeGrant> grants = {
			NativeGrant{ work_gate, R_CALL, 0, 0 },
			NativeGrant{ ro_dir,    R_CALL, 0, 0 },
			NativeGrant{ tcp_cap,   R_CALL, 0, 0 },
			NativeGrant{ dns_cap,   R_CALL, 0, 0 },
			NativeGrant{ loader_ep, R_CALL, 0, 0 },
		};
		std::string opts = "dirs=work:0,ro:1 tcp=2 dns=3 loader=4 LD_PRELOAD=evil.so LD_LIBRARY_PATH=/work";
		rc_cxx = run_child(
			"cxx_dyn",
			files["test-cxx-dyn"],
			&files["ld-silica.so"],
			25,
			101,
			grants,
			opts,
			work_dir,
			work_gate
		);
		__silica_sys_native_cap_delete(work_gate);
		__silica_sys_native_cap_release_slot(work_gate);
	}
	if (rc_cxx == 0)
		std::cout << "TEST toolchain.cxx_dyn PASS\n" << std::flush;
	else
		std::cout << "TEST toolchain.cxx_dyn FAIL rc=" << rc_cxx << "\n" << std::flush;

	// 2. Static PIE C11 program (`test-c-static-pie`) with fresh `tc-work-c` + `tc-ro`.
	uint64_t work_c = dir_create_dir(root_dir, "tc-work-c");
	int rc_c = -1;
	if (work_c && ro_dir &&
	    write_dir_file(work_c, "given.txt", reinterpret_cast<const uint8_t *>(given), sizeof(given) - 1)) {
		std::vector<NativeGrant> grants = {
			NativeGrant{ work_c, R_CALL, 0, 0 },
			NativeGrant{ ro_dir, R_CALL, 0, 0 },
		};
		rc_c = run_child(
			"c_static_pie",
			files["test-c-static-pie"],
			nullptr,
			24,
			102,
			grants,
			"dirs=work:0,ro:1"
		);
	}
	if (rc_c == 0)
		std::cout << "TEST toolchain.c_static_pie PASS\n" << std::flush;
	else
		std::cout << "TEST toolchain.c_static_pie FAIL rc=" << rc_c << "\n" << std::flush;

	// 3. Zero-capability C++ program (`test-zero-cap`) with ZERO grants.
	int rc_zero = run_child(
		"zero_cap",
		files["test-zero-cap"],
		nullptr,
		23,
		103,
		{},
		""
	);
	if (rc_zero == 0)
		std::cout << "TEST toolchain.zero_cap PASS\n" << std::flush;
	else
		std::cout << "TEST toolchain.zero_cap FAIL rc=" << rc_zero << "\n" << std::flush;

	Directory generated(dir_create_dir(root_dir, "tc-gen"));
	bool idlc = check_idlc(root_dir, generated, files);
	std::cout << "TEST toolchain.idlc " << (idlc ? "PASS" : "FAIL") << "\n" << std::flush;
	bool package = idlc && files.count("pkgmake") && files.count("package.keys") && files.count("package.manifest") &&
		files.count("package.signature") && check_package(root_dir, generated, files);
	std::cout << "TEST toolchain.pkgmake " << (package ? "PASS" : "FAIL") << "\n" << std::flush;
	bool sdk = files.count("silica-sdk") && files.count("silica-app.toml") && files.count("package.keys") && check_sdk(root_dir, files);
	std::cout << "TEST toolchain.sdk " << (sdk ? "PASS" : "FAIL") << "\n" << std::flush;

	Directory process_dir(dir_create_dir(root_dir, "tc-proc"));
	auto &probe = files["test-process"];
	bool process = process_dir.cap && !probe.empty() &&
		rejected_commands(probe) &&
		write_dir_file(process_dir.cap, "probe", probe.data(), probe.size()) &&
		run_child("process", probe, nullptr, 26, 106, {{process_dir.cap, R_CALL, 0, 0}}, "dirs=work:0") == 0 &&
		check_records(probe, process_dir.cap);
	std::cout << "TEST toolchain.process " << (process ? "PASS" : "FAIL") << "\n" << std::flush;

	// Clean up loader server thread.
	__silica_sys_native_notify_signal(stop_note);
	if (loader_thread.joinable())
		loader_thread.join();
	__silica_sys_native_obj_destroy(loader_obj);
	__silica_sys_native_obj_destroy(stop_obj);
	for (auto &kv : loader_state.libs)
		__silica_sys_native_mem_free(kv.second.mem_handle);

	std::cout << "toolchaincheck: done\n" << std::flush;
	return (rc_cxx == 0 && rc_c == 0 && rc_zero == 0 && idlc && package && sdk && process) ? 0 : 1;
}
