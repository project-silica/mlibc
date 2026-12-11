#ifndef _SYS_RANDOM_H
#define _SYS_RANDOM_H

#include <bits/size_t.h>
#include <bits/ssize_t.h>

#ifdef __cplusplus
extern "C" {
#endif

#define GRND_NONBLOCK 1
#define GRND_RANDOM   2

int getentropy(void *__buffer, size_t __length);

static inline ssize_t getrandom(void *__buffer, size_t __length, unsigned int __flags) {
	(void)__flags;
	return getentropy(__buffer, __length) == 0 ? (ssize_t)__length : -1;
}

#ifdef __cplusplus
}
#endif

#endif /* _SYS_RANDOM_H */
