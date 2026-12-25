#ifndef _ABIBITS_SOCKADDR_STORAGE_H
#define _ABIBITS_SOCKADDR_STORAGE_H

#include <abi-bits/sa_family_t.h>

struct sockaddr_storage {
	sa_family_t ss_family;
	char __padding[30];
} __attribute__((aligned(8)));

#endif
