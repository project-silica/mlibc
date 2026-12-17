#ifndef _ABIBITS_SIG_LIMITS_H
#define _ABIBITS_SIG_LIMITS_H

#include <mlibc-config.h>

#define NSIG_MAX 64

#if defined(_DEFAULT_SOURCE) || __MLIBC_XOPEN
#define NZERO 20
#endif

#endif /* _ABIBITS_SIG_LIMITS_H */
