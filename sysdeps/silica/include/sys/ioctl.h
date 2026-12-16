#ifndef _SILICA_SYS_IOCTL_H
#define _SILICA_SYS_IOCTL_H

#include <abi-bits/ioctls.h>

#ifdef __cplusplus
extern "C" {
#endif

#ifndef FIONBIO
#define FIONBIO 0x5421
#endif

#ifndef FIONREAD
#define FIONREAD 0x541B
#endif

#ifndef FIOCLEX
#define FIOCLEX 0x5451
#endif

#ifndef FIONCLEX
#define FIONCLEX 0x5450
#endif

#ifndef TIOCGWINSZ
#define TIOCGWINSZ 0x5413
#endif

#ifndef TIOCSWINSZ
#define TIOCSWINSZ 0x5414
#endif

struct winsize {
	unsigned short ws_row;
	unsigned short ws_col;
	unsigned short ws_xpixel;
	unsigned short ws_ypixel;
};

int ioctl(int __fd, unsigned long __request, ...);

#ifdef __cplusplus
}
#endif

#endif /* _SILICA_SYS_IOCTL_H */
