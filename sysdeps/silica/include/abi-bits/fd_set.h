#ifndef _ABIBITS_FD_SET_H
#define _ABIBITS_FD_SET_H

#include <abi-bits/limits.h>

/* Room for every descriptor a program may have. */
#define FD_SETSIZE __MLIBC_OPEN_MAX

typedef unsigned long __fd_mask;
#define __NFDBITS (8 * (int) sizeof (__fd_mask))

typedef struct {
	__fd_mask fds_bits[FD_SETSIZE / __NFDBITS];
} fd_set;

#endif /* _ABIBITS_FD_SET_H */
