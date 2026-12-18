#ifndef _SILICA_FLOCK_H
#define _SILICA_FLOCK_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Acquire or release an advisory whole-file lock (`LOCK_SH`, `LOCK_EX`, `LOCK_UN`,
 * optionally OR'd with `LOCK_NB`), waiting up to `timeout_ns` nanoseconds via the
 * file lock's kernel Notification (zero polling). Returns 0 on success or -1 with
 * errno set (`EWOULDBLOCK` / `ETIMEDOUT` if the lock was not acquired in time). */
int silica_flock_timed(int fd, int operation, uint64_t timeout_ns);

#ifdef __cplusplus
}
#endif

#endif /* _SILICA_FLOCK_H */
