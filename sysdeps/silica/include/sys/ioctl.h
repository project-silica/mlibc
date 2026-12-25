#ifndef _SILICA_SYS_IOCTL_H
#define _SILICA_SYS_IOCTL_H

#ifdef __cplusplus
extern "C" {
#endif

#define FIONBIO 1

int ioctl(int __fd, unsigned long __request, ...);

#ifdef __cplusplus
}
#endif

#endif
