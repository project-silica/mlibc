#ifndef _ABIBITS_STAT_H
#define _ABIBITS_STAT_H

#include <abi-bits/blkcnt_t.h>
#include <abi-bits/blksize_t.h>
#include <abi-bits/dev_t.h>
#include <abi-bits/gid_t.h>
#include <abi-bits/ino_t.h>
#include <abi-bits/mode-bits.h>
#include <abi-bits/mode_t.h>
#include <abi-bits/nlink_t.h>
#include <abi-bits/uid_t.h>
#include <bits/ansi/time_t.h>
#include <bits/ansi/timespec.h>
#include <bits/off_t.h>

/* The types of <dirent.h>, where DTTOIF puts them. */
#define S_IFMT   0xF000
#define S_IFIFO  0x1000
#define S_IFCHR  0x2000
#define S_IFDIR  0x4000
#define S_IFBLK  0x6000
#define S_IFREG  0x8000
#define S_IFLNK  0xA000
#define S_IFSOCK 0xC000

#ifdef __cplusplus
extern "C" {
#endif

struct stat {
	dev_t st_dev;  /* the volume, as this program was given it */
	ino_t st_ino;
	off_t st_size;
	mode_t st_mode;
	nlink_t st_nlink;
	uid_t st_uid;
	gid_t st_gid;
	dev_t st_rdev;
	blkcnt_t st_blocks;
	blksize_t st_blksize;
	struct timespec st_atim;
	struct timespec st_mtim;
	struct timespec st_ctim;
};

#ifdef __cplusplus
}
#endif

#endif /* _ABIBITS_STAT_H */
