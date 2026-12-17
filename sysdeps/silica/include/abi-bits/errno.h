#ifndef _ABIBITS_ERRNO_H
#define _ABIBITS_ERRNO_H

/* A failed system call's status is an error number as it is: the first block
 * is the kernel's own (silica_abi::Error), number for number. */
#define ENOSYS           1 /* BadSyscall */
#define EBADF            2 /* BadCap */
#define ENOTTY           3 /* WrongType */
#define EACCES           4 /* NoRights */
#define EINVAL           5 /* BadArg */
#define ENOMEM           6 /* NoMemory */
#define EEXIST           7 /* SlotFull */
#define EALREADY         8 /* Mapped */
#define EADDRINUSE       9 /* Overlap */
#define EAGAIN          10 /* WouldBlock */
#define ETIMEDOUT       11 /* Timeout */
#define ESTALE          12 /* Gone */
#define ESRCH           13 /* NoCaller */
#define EBUSY           14 /* InUse */
#define ENOTSUP         15 /* Unsupported */
#define ELOOP           16 /* TooDeep */
#define EDQUOT          17 /* Overload */
#define EPERM           18 /* NoTime */

#define EWOULDBLOCK     EAGAIN
#define EOPNOTSUPP      ENOTSUP

/* 32 and the error of silica.fs.Directory, where the kernel has none. */
#define ENOENT          33 /* not_found */
#define ENOTDIR         35 /* not_a_directory */
#define EISDIR          36 /* not_a_file */
#define ENOTEMPTY       37 /* not_empty */
#define ENAMETOOLONG    38 /* invalid_name */
#define ENOSPC          39 /* no_space */
#define EIO             40 /* io */
#define EBADMSG         41 /* corrupt */
#define EROFS           42 /* read_only */
#define ENFILE          43 /* no_room */
#define ENODEV          44 /* no_volume */
#define EXDEV           45 /* invalid: the two directories are not one service's */

/* 64 and up: what ends or refuses a connection (silica.net). */
#define ECONNRESET      65 /* reset */
#define ECONNREFUSED    66 /* refused */
#define ECONNABORTED    68 /* broken */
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

/* 96 and up: what the C library itself finds wrong. */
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

/* This is mlibc-specific. */
#define EIEIO         4095

#endif /* _ABIBITS_ERRNO_H */
