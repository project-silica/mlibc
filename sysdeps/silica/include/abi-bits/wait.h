#ifndef _ABIBITS_WAIT_H
#define _ABIBITS_WAIT_H

#include <mlibc-config.h>

/* What a program left with, and the signal it ended itself with, if one. */
#define WNOHANG    1
#define WUNTRACED  2
#define WSTOPPED   WUNTRACED
#define WEXITED    4
#define WCONTINUED 8
#define WNOWAIT    16

#define WEXITSTATUS(x)  ((x) & 0xff)
#define WTERMSIG(x)     (((x) >> 8) & 0xff)
#define WSTOPSIG(x)     0
#define WIFEXITED(x)    (WTERMSIG(x) == 0)
#define WIFSIGNALED(x)  (WTERMSIG(x) != 0)
#define WIFSTOPPED(x)   0
#define WIFCONTINUED(x) 0

#if defined(_DEFAULT_SOURCE) || __MLIBC_POSIX2024
#define WCOREDUMP(x) 0
#endif
#if defined(_DEFAULT_SOURCE)
#define W_EXITCODE(ret, sig) (((sig) << 8) | (ret))
#endif

#endif /* _ABIBITS_WAIT_H */
