#ifndef _ABIBITS_SOCKET_H
#define _ABIBITS_SOCKET_H

#include <abi-bits/fcntl.h>
#include <abi-bits/sa_family_t.h>
#include <abi-bits/sockaddr_storage.h>
#include <abi-bits/socklen_t.h>
#include <bits/posix/iovec.h>
#include <bits/size_t.h>
#include <bits/ssize_t.h>

#ifdef __cplusplus
extern "C" {
#endif

struct msghdr {
	void *msg_name;
	struct iovec *msg_iov;
	void *msg_control;
	socklen_t msg_namelen;
	socklen_t msg_controllen;
	int msg_iovlen;
	int msg_flags;
};

struct cmsghdr {
	socklen_t cmsg_len;
	int cmsg_level;
	int cmsg_type;
};

#ifdef __cplusplus
}
#endif

/* The families are the versions of the protocol. */
#define AF_UNSPEC 0
#define AF_INET   4
#define AF_INET6  6
#if defined(_DEFAULT_SOURCE) || __MLIBC_XOPEN
#define PF_UNSPEC AF_UNSPEC
#define PF_INET   AF_INET
#define PF_INET6  AF_INET6
#endif

#define SOCK_STREAM   1 /* silica.net.Tcp */
#define SOCK_DGRAM    2 /* silica.net.Udp */
#define SOCK_NONBLOCK O_NONBLOCK
#define SOCK_CLOEXEC  O_CLOEXEC

/* A level below 256 is a protocol's number. */
#define SOL_SOCKET    256
#define SO_ACCEPTCONN 1
#define SO_DOMAIN     2
#define SO_ERROR      3
#define SO_KEEPALIVE  4
#define SO_LINGER     5
#define SO_PROTOCOL   6
#define SO_RCVBUF     7
#define SO_RCVTIMEO   8
#define SO_REUSEADDR  9
#define SO_SNDBUF     10
#define SO_SNDTIMEO   11
#define SO_TYPE       12

#define SOMAXCONN 128

#define MSG_PEEK     0x1
#define MSG_DONTWAIT 0x2
#define MSG_WAITALL  0x4
/* Writing to a closed connection is an error and never a signal. */
#define MSG_NOSIGNAL 0x8
#define MSG_TRUNC    0x10
#define MSG_CTRUNC   0x20

#define SHUT_RD   1
#define SHUT_WR   2
#define SHUT_RDWR 3

#endif /* _ABIBITS_SOCKET_H */
