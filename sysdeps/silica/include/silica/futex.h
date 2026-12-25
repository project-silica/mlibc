#ifndef _SILICA_FUTEX_H
#define _SILICA_FUTEX_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

int silica_futex_wait(const int *word, int expected, int has_timeout, int64_t secs, int64_t nanos);

int silica_futex_wake(const int *word, int all);

#ifdef __cplusplus
}
#endif

#endif
