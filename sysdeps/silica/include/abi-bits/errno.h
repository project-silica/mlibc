#ifndef _ABIBITS_ERRNO_H
#define _ABIBITS_ERRNO_H

#define ENOSYS           1
#define EBADF            2
#define ENOTTY           3
#define EACCES           4
#define EINVAL           5
#define ENOMEM           6
#define EEXIST           7
#define EALREADY         8
#define EADDRINUSE       9
#define EAGAIN          10
#define ETIMEDOUT       11
#define ESTALE          12
#define ESRCH           13
#define EBUSY           14
#define ENOTSUP         15
#define ELOOP           16
#define EDQUOT          17
#define EPERM           18

#define EWOULDBLOCK     EAGAIN
#define EOPNOTSUPP      ENOTSUP

#define ENOENT          33
#define ENOTDIR         35
#define EISDIR          36
#define ENOTEMPTY       37
#define ENAMETOOLONG    38
#define ENOSPC          39
#define EIO             40
#define EBADMSG         41
#define EROFS           42
#define ENFILE          43
#define ENODEV          44
#define EXDEV           45

#define ECONNRESET      65
#define ECONNREFUSED    66
#define ECONNABORTED    68
#define EADDRNOTAVAIL   69
#define ENETUNREACH     70
#define ENETDOWN        71
#define ENETRESET       72
#define EHOSTUNREACH    73
#define EMSGSIZE        74
#define ENOBUFS         75
#define EINPROGRESS     76
#define EISCONN         77
#define ENOTCONN        78
#define EDESTADDRREQ    79
#define ENOTSOCK        80
#define EPROTOTYPE      81
#define EPROTO          82
#define EPROTONOSUPPORT 83
#define ENOPROTOOPT     84
#define EAFNOSUPPORT    85
#define ESOCKTNOSUPPORT 86

#define EDOM            96
#define ERANGE          97
#define EILSEQ          98
#define EOVERFLOW       99
#define EFAULT         100
#define EINTR          101
#define EMFILE         102
#define EFBIG          103
#define ESPIPE         104
#define EPIPE          105
#define ENXIO          106
#define EMLINK         107
#define ETXTBSY        108
#define E2BIG          109
#define ENOEXEC        110
#define ECHILD         111
#define EDEADLK        112
#define ENOLCK         113
#define ECANCELED      114
#define EOWNERDEAD     115
#define ENOTRECOVERABLE 116
#define EIDRM          117
#define ENOMSG         118
#define ENOLINK        119
#define EMULTIHOP      120

#define EIEIO         4095

#endif
