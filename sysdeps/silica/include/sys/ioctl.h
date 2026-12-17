#ifndef _SILICA_SYS_IOCTL_H
#define _SILICA_SYS_IOCTL_H

#ifdef __cplusplus
extern "C" {
#endif

/* A connection's reads and writes return at once (int *: whether to). */
#define FIONBIO 1

int ioctl(int __fd, unsigned long __request, ...);

#ifdef __cplusplus
}
#endif

#endif /* _SILICA_SYS_IOCTL_H */
