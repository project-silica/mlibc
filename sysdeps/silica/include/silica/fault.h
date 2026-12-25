#ifndef _SILICA_FAULT_H
#define _SILICA_FAULT_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SILICA_FAULT_PAGE        1
#define SILICA_FAULT_INSTRUCTION 2
#define SILICA_FAULT_EXCEPTION   3

struct silica_fault {
	uintptr_t ip, sp, fp;
	uintptr_t address;
	int kind;
};

typedef uintptr_t (*silica_fault_handler)(const struct silica_fault *fault);

struct silica_fault_action {
	uintptr_t ip;
	uintptr_t sp;
	uintptr_t arg0;
	int set_arg0;
};

typedef int (*silica_fault_handler_ex)(
	const struct silica_fault *fault,
	struct silica_fault_action *action
);

int silica_fault_handle(silica_fault_handler handler);

int silica_fault_handle_ex(silica_fault_handler_ex handler);

#ifdef __cplusplus
}
#endif

#endif
