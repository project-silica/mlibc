#ifndef _ABIBITS_SIGNAL_H
#define _ABIBITS_SIGNAL_H

#include <mlibc-config.h>
#include <abi-bits/pid_t.h>
#include <abi-bits/sigevent.h>
#include <abi-bits/sigset_t.h>
#include <abi-bits/sigval.h>
#include <abi-bits/uid_t.h>
#include <bits/size_t.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Silica sends no signals: a program is told what happens to it by messages
 * and notifications, and one that faults is its parent's to answer. These are
 * the names C and POSIX have for raise() and abort(), in the program itself. */
typedef void (*__sighandler) (int);

/* And so no handler is given the registers of what it interrupted. */
#define __MLIBC_NO_UCONTEXT 1

#define SIG_ERR ((__sighandler)(void *)(-1))
#define SIG_DFL ((__sighandler)(void *)(0))
#define SIG_IGN ((__sighandler)(void *)(1))

#define SIGABRT    1
#define SIGFPE     2
#define SIGILL     3
#define SIGINT     4
#define SIGSEGV    5
#define SIGTERM    6
#define SIGBUS     7
#define SIGTRAP    8
#define SIGSYS     9
#define SIGKILL   10
#define SIGSTOP   11
#define SIGCONT   12
#define SIGTSTP   13
#define SIGQUIT   14
#define SIGHUP    15
#define SIGPIPE   16
#define SIGALRM   17
#define SIGCHLD   18
#define SIGUSR1   19
#define SIGUSR2   20
#define SIGTTIN   21
#define SIGTTOU   22
#define SIGURG    23
#define SIGXCPU   24
#define SIGXFSZ   25
#define SIGVTALRM 26
#define SIGPROF   27
#define SIGWINCH  28
#define SIGCANCEL 29
#define SIGRTMIN  32
#define SIGRTMAX  63
#define _NSIG     64
#if defined(_DEFAULT_SOURCE)
#define NSIG _NSIG
#endif

#define SIG_BLOCK   1
#define SIG_UNBLOCK 2
#define SIG_SETMASK 3

#define SA_NOCLDSTOP 0x01
#define SA_NOCLDWAIT 0x02
#define SA_SIGINFO   0x04
#define SA_ONSTACK   0x08
#define SA_RESTART   0x10
#define SA_NODEFER   0x20
#define SA_RESETHAND 0x40

#define SI_USER    0
#define SI_QUEUE   1
#define SI_TIMER   2
#define SI_TKILL   3

#define SIGEV_NONE   0
#define SIGEV_SIGNAL 1
#define SIGEV_THREAD 2

#define SS_ONSTACK 1
#define SS_DISABLE 2
#define MINSIGSTKSZ 4096
#define SIGSTKSZ   16384

typedef struct {
	int si_signo;
	int si_code;
	int si_errno;
	int si_status;
	pid_t si_pid;
	uid_t si_uid;
	void *si_addr;
	union sigval si_value;
} siginfo_t;

typedef struct {
	void *ss_sp;
	size_t ss_size;
	int ss_flags;
} stack_t;

struct sigaction {
	union {
		void (*sa_handler)(int);
		void (*sa_sigaction)(int, siginfo_t *, void *);
	} __sa_handler;
	int sa_flags;
	sigset_t sa_mask;
};
#define sa_handler __sa_handler.sa_handler
#define sa_sigaction __sa_handler.sa_sigaction

#ifdef __cplusplus
}
#endif

#endif /* _ABIBITS_SIGNAL_H */
