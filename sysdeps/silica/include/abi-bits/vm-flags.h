#ifndef _ABIBITS_VM_FLAGS_H
#define _ABIBITS_VM_FLAGS_H

#include <mlibc-config.h>

/* The rights a frame is mapped with (silica_abi::Rights). */
#define PROT_NONE  0
#define PROT_READ  1
#define PROT_WRITE 2
#define PROT_EXEC  4

#define MAP_FAILED ((void *)(-1))
#define MAP_PRIVATE   0x01
#define MAP_SHARED    0x02
#define MAP_FIXED     0x04
#define MAP_ANONYMOUS 0x08
#define MAP_ANON      MAP_ANONYMOUS
/* MAP_FIXED that fails rather than replaces what is mapped there. */
#define MAP_FIXED_NOREPLACE 0x10

#define MS_SYNC       1
#define MS_ASYNC      2
#define MS_INVALIDATE 4

#define MCL_CURRENT 1
#define MCL_FUTURE  2

#define POSIX_MADV_NORMAL     0
#define POSIX_MADV_RANDOM     1
#define POSIX_MADV_SEQUENTIAL 2
#define POSIX_MADV_WILLNEED   3
#define POSIX_MADV_DONTNEED   4

#if defined(_DEFAULT_SOURCE)
/* Give the memory back: it reads as zeros afterwards. */
#define MADV_DONTNEED 5
#define MADV_FREE     MADV_DONTNEED
#endif

#endif /* _ABIBITS_VM_FLAGS_H */
