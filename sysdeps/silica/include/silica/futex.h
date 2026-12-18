#ifndef _SILICA_FUTEX_H
#define _SILICA_FUTEX_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Wait until `*word != expected`, or until the relative timeout (`secs`, `nanos`)
 * expires when `has_timeout != 0`. Backed by Silica per-thread Notifications. */
int silica_futex_wait(const int *word, int expected, int has_timeout, int64_t secs, int64_t nanos);

/* Wake one waiter (`all == 0`) or all waiters (`all != 0`) parked on `word`. */
int silica_futex_wake(const int *word, int all);

#ifdef __cplusplus
}
#endif

#endif /* _SILICA_FUTEX_H */
