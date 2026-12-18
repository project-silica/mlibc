#ifndef _SILICA_FAULT_H
#define _SILICA_FAULT_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Memory not mapped, or not for the access made. */
#define SILICA_FAULT_PAGE        1
/* An instruction the processor refuses. */
#define SILICA_FAULT_INSTRUCTION 2
/* Any other exception. */
#define SILICA_FAULT_EXCEPTION   3

/* A thread stopped at the instruction that faulted. */
struct silica_fault {
	uintptr_t ip, sp, fp;
	uintptr_t address; /* what it accessed, of a page fault */
	int kind;
};

/* Answers where the thread goes on, its other registers as they were, or 0 if
 * the fault is not one it expects: then the program crashes as it would have
 * without the handler.
 *
 * It runs on another thread while the one that faulted stands still: it must
 * not wait for anything that one may hold, a lock or the allocator. */
typedef uintptr_t (*silica_fault_handler)(const struct silica_fault *fault);

/* Optional register-redirect reply for `silica_fault_handler_ex`: set `ip` to
 * resume there (0 = unhandled crash), optionally setting a new stack pointer
 * (`sp != 0`) and first ABI argument register (`arg0` when `set_arg0 != 0`). */
struct silica_fault_action {
	uintptr_t ip;
	uintptr_t sp;
	uintptr_t arg0;
	int set_arg0;
};

/* Extended fault handler receiving full fault details and returning 1 if it
 * populated `*action` (or 0 if unhandled). */
typedef int (*silica_fault_handler_ex)(
	const struct silica_fault *fault,
	struct silica_fault_action *action
);

/* From now on `handler` is asked about the faults of the calling thread, and
 * of no other (a thread it starts has none). Null: none is. Returns 0 or an
 * error number. */
int silica_fault_handle(silica_fault_handler handler);

/* Extended variant allowing the handler to redirect `ip`, `sp`, and `arg0`
 * atomically in one fault reply (for WebAssembly / JIT trap handlers). */
int silica_fault_handle_ex(silica_fault_handler_ex handler);

#ifdef __cplusplus
}
#endif

#endif
