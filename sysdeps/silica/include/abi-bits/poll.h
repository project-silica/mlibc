#ifndef _ABIBITS_POLL_H
#define _ABIBITS_POLL_H

#define POLLIN   0x01
#define POLLOUT  0x02
#define POLLPRI  0x04
#define POLLERR  0x08
#define POLLHUP  0x10
#define POLLNVAL 0x20

/* A stream has one band. */
#define POLLRDNORM POLLIN
#define POLLRDBAND POLLPRI
#define POLLWRNORM POLLOUT
#define POLLWRBAND POLLOUT

#endif /* _ABIBITS_POLL_H */
