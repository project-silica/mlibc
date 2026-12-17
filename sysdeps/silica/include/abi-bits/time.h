#ifndef _ABIBITS_TIME_H
#define _ABIBITS_TIME_H

#include <bits/timeval.h>

struct itimerval {
	struct timeval it_interval;
	struct timeval it_value;
};

#define ITIMER_REAL    1
#define ITIMER_VIRTUAL 2
#define ITIMER_PROF    3

#endif /* _ABIBITS_TIME_H */
