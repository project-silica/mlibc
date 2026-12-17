#ifndef _ABIBITS_RESOURCE_H
#define _ABIBITS_RESOURCE_H

#include <mlibc-config.h>
#include <bits/timeval.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PRIO_PROCESS 1
#define PRIO_PGRP    2
#define PRIO_USER    3

#define RUSAGE_SELF     1
#define RUSAGE_CHILDREN 2

#define RLIMIT_CORE   1
#define RLIMIT_CPU    2
#define RLIMIT_DATA   3
#define RLIMIT_FSIZE  4
#define RLIMIT_NOFILE 5
#define RLIMIT_STACK  6
#define RLIMIT_AS     7

/* What the kernel accounts to a program: its processor's time. */
struct rusage {
	struct timeval ru_utime;
	struct timeval ru_stime;
};

#ifdef __cplusplus
}
#endif

#endif /* _ABIBITS_RESOURCE_H */
