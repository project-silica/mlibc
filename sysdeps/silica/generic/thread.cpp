#include <errno.h>
#include <mlibc/all-sysdeps.hpp>
#include <mlibc/allocator.hpp>
#include <mlibc/arch-defs.hpp>
#include <mlibc/tcb.hpp>
#include <pthread.h>
#include <silica/fault.h>
#include <silica/sysdeps_abi.h>
#include <string.h>
#include <sys/mman.h>

extern "C" void __mlibc_enter_thread(void *entry, void *user_arg, void *tcb_ptr) {
	auto *tcb = reinterpret_cast<Tcb *>(tcb_ptr);
	if (mlibc::sysdep<TcbSet>(tcb))
		__ensure(!"failed to set tcb for new thread");

	while (__atomic_load_n(&tcb->tid, __ATOMIC_RELAXED) == 0)
		mlibc::sysdep<FutexWait>(&tcb->tid, 0, nullptr);

	__atomic_fetch_or(&tcb->cancelBits, tcbCancelEnableBit, __ATOMIC_RELAXED);

	tcb->invokeThreadFunc(entry, user_arg);
	mlibc::thread_exit(tcb->returnValue);
}

namespace mlibc {

namespace {
/* The stack of a thread that names no size. All of it is the program's
 * memory from the start, so it is what threads use with room to spare: in
 * Servo under WebGL, video and software rendering the deepest went 140 KiB.
 * A thread that needs more (a script engine, a compiler) asks for it. */
size_t default_stack_size() {
	uint64_t avail = __silica_sys_mem_available();
	if (avail >= (16ULL << 20))
		return 0x80000; /* 512 KiB */
	return 0x10000;     /* 64 KiB for compact sandboxes */
}

struct SilicaThreadStartArgs {
	void *entry;
	void *arg;
	void *stack_top;
	void *alloc_base;
	size_t alloc_len;
};
} // namespace

int Sysdeps<PrepareStack>::operator()(
	void **stack,
	void *entry,
	void *arg,
	void *tcb,
	size_t *stack_size,
	size_t *guard_size,
	void **stack_base
) {
	(void)tcb;
	if (*stack_size == 0)
		*stack_size = default_stack_size();
	else
		*stack_size = (*stack_size + page_size - 1) & ~(page_size - 1);

	void *alloc_base = nullptr;
	size_t alloc_len = 0;

	if (!*stack) {
		size_t guard = (*guard_size + page_size - 1) & ~(page_size - 1);
		size_t total = guard + *stack_size;
		if (total < *stack_size)
			return ENOMEM;
		int err = __silica_sys_vm_map(
			nullptr,
			total,
			PROT_NONE,
			MAP_PRIVATE | MAP_ANONYMOUS,
			-1,
			0,
			&alloc_base
		);
		if (err)
			return err;
		void *usable_base = reinterpret_cast<uint8_t *>(alloc_base) + guard;
		err = __silica_sys_vm_protect(usable_base, *stack_size, PROT_READ | PROT_WRITE);
		if (err) {
			__silica_sys_vm_unmap(alloc_base, total);
			return err;
		}
		*guard_size = guard;
		*stack_base = usable_base;
		alloc_len = total;
	} else {
		*guard_size = 0;
		*stack_base = *stack;
	}

	uintptr_t top = (reinterpret_cast<uintptr_t>(*stack_base) + *stack_size) & ~uintptr_t(15);
	uintptr_t args_addr = (top - sizeof(SilicaThreadStartArgs)) & ~uintptr_t(15);
	auto *start_args = reinterpret_cast<SilicaThreadStartArgs *>(args_addr);
	start_args->entry = entry;
	start_args->arg = arg;
	start_args->stack_top = reinterpret_cast<void *>(args_addr);
	start_args->alloc_base = alloc_base;
	start_args->alloc_len = alloc_len;
	*stack = start_args;
	return 0;
}

int Sysdeps<Clone>::operator()(void *tcb, pid_t *pid_out, void *stack) {
	auto *start_args = reinterpret_cast<SilicaThreadStartArgs *>(stack);
#if defined(__aarch64__)
	void *tp = reinterpret_cast<char *>(tcb) + sizeof(Tcb) - TP_TCB_OFFSET;
#else
	void *tp = tcb;
#endif
	int32_t tid = 0;
	int err = __silica_sys_thread_spawn(
		__mlibc_enter_thread,
		start_args->entry,
		start_args->arg,
		tcb,
		tp,
		start_args->stack_top,
		start_args->alloc_base,
		start_args->alloc_len,
		&tid
	);
	if (err)
		return err;
	*pid_out = static_cast<pid_t>(tid);
	return 0;
}

[[noreturn]] void Sysdeps<ThreadExit>::operator()() {
	__silica_sys_thread_exit();
	__builtin_unreachable();
}

int Sysdeps<GetCurrentStackInfo>::operator()(void **stack_base, size_t *stack_size) {
	if (auto *tcb = get_current_tcb(); tcb && tcb->stackAddr && tcb->stackSize) {
		*stack_base = tcb->stackAddr;
		*stack_size = tcb->stackSize;
		return 0;
	}
	if (__silica_sys_main_stack_info(stack_base, stack_size) == 0)
		return 0;
	uintptr_t sp = 0;
#if defined(__x86_64__)
	asm volatile("mov %%rsp, %0" : "=r"(sp));
#elif defined(__aarch64__)
	asm volatile("mov %0, sp" : "=r"(sp));
#else
#error "unsupported Silica architecture"
#endif
	uintptr_t top = (sp + page_size - 1) & ~(page_size - 1);
	size_t sz = default_stack_size();
	*stack_size = sz;
	*stack_base = reinterpret_cast<void *>(top > sz ? top - sz : 0);
	return 0;
}

int Sysdeps<ThreadSetname>::operator()(void *tcb, const char *name) {
	int32_t tid = tcb ? static_cast<int32_t>(reinterpret_cast<Tcb *>(tcb)->tid) : 0;
	return __silica_sys_thread_setname(tid, name);
}

int Sysdeps<ThreadGetname>::operator()(void *tcb, char *name, size_t size) {
	int32_t tid = tcb ? static_cast<int32_t>(reinterpret_cast<Tcb *>(tcb)->tid) : 0;
	return __silica_sys_thread_getname(tid, name, size);
}

} // namespace mlibc

extern "C" size_t malloc_usable_size(void *p) {
	if (!p)
		return 0;
	return getAllocator().get_size(p);
}

extern "C" int pthread_getattr_np(pthread_t thread, pthread_attr_t *attr) {
	if (!attr)
		return EINVAL;
	auto *tcb = reinterpret_cast<Tcb *>(thread);
	pthread_attr_init(attr);
	void *stack_base = nullptr;
	size_t stack_size = 0;
	if (tcb && tcb->stackAddr && tcb->stackSize) {
		stack_base = tcb->stackAddr;
		stack_size = tcb->stackSize;
	} else {
		int err = mlibc::sysdep<GetCurrentStackInfo>(&stack_base, &stack_size);
		if (err)
			return err;
	}
	pthread_attr_setstack(attr, stack_base, stack_size);
	if (tcb) {
		pthread_attr_setguardsize(attr, tcb->guardSize);
		pthread_attr_setdetachstate(
			attr, tcb->isJoinable ? PTHREAD_CREATE_JOINABLE : PTHREAD_CREATE_DETACHED
		);
	}
	return 0;
}

extern "C" int silica_fault_handle(silica_fault_handler handler) {
	return __silica_sys_fault_handle(handler, [](void *(*entry)(void *), void *arg) -> int32_t {
		pthread_t thread;
		if (int err = pthread_create(&thread, nullptr, entry, arg))
			return err;
		return pthread_detach(thread);
	});
}

extern "C" int silica_fault_handle_ex(silica_fault_handler_ex handler) {
	return __silica_sys_fault_handle_ex(handler, [](void *(*entry)(void *), void *arg) -> int32_t {
		pthread_t thread;
		if (int err = pthread_create(&thread, nullptr, entry, arg))
			return err;
		return pthread_detach(thread);
	});
}
