#ifndef _SILICA_FLOCK_H
#define _SILICA_FLOCK_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

int silica_flock_timed(int fd, int operation, uint64_t timeout_ns);

#ifdef __cplusplus
}
#endif

#endif
