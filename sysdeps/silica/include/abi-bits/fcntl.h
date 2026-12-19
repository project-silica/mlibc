#ifndef _ABIBITS_FCNTL_H
#define _ABIBITS_FCNTL_H

#include <mlibc-config.h>
#include <abi-bits/mode-bits.h>

/* How a file is opened is the rights asked of its directory: the scopes of
 * silica.fs.File. A file opened for neither is not opened. */
#define O_RDONLY    0x0001
#define O_WRONLY    0x0002
#define O_RDWR      0x0003
#define O_ACCMODE   0x0003
#define O_SEARCH    O_RDONLY
#define O_EXEC      O_RDONLY

#define O_CREAT     0x0010
#define O_EXCL      0x0020
#define O_TRUNC     0x0040
#define O_DIRECTORY 0x0080
#define O_APPEND    0x0100
#define O_NONBLOCK  0x0200
#define O_CLOEXEC   0x0400
/* Each write is durable when it returns (silica.fs.File.sync). */
#define O_SYNC      0x0800
#define O_DSYNC     O_SYNC
#define O_RSYNC     O_SYNC

/* A volume has no links to follow, and no file becomes a program's terminal. */
#define O_NOFOLLOW  0
#define O_NOCTTY    0
#define O_TTY_INIT  0

#define F_DUPFD         1
#define F_DUPFD_CLOEXEC 2
#define F_GETFD         3
#define F_SETFD         4
#define F_GETFL         5
#define F_SETFL         6
#define F_GETLK         7
#define F_SETLK         8
#define F_SETLKW        9

#define F_RDLCK         0
#define F_WRLCK         1
#define F_UNLCK         2

#define FD_CLOEXEC 1

/* Not -1: that is the descriptor of a file that failed to open. */
#define AT_FDCWD            (-2)
#define AT_REMOVEDIR        0x1
#define AT_SYMLINK_NOFOLLOW 0x2
#define AT_SYMLINK_FOLLOW   0x4
#define AT_EACCESS          0x8
#define AT_EMPTY_PATH       0x10

#define POSIX_FADV_NORMAL     0
#define POSIX_FADV_RANDOM     1
#define POSIX_FADV_SEQUENTIAL 2
#define POSIX_FADV_WILLNEED   3
#define POSIX_FADV_DONTNEED   4
#define POSIX_FADV_NOREUSE    5

#endif /* _ABIBITS_FCNTL_H */
