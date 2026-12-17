#ifndef _ABIBITS_AUXV_H
#define _ABIBITS_AUXV_H

/* What a program's own start-up code hands to the C library, beside what ELF
 * has names for. Nothing is passed as AT_EXECFN or AT_SECURE: a program has no
 * path it was started from, and no more rights than its capabilities. */
#define AT_RANDOM 32
#define AT_EXECFN 33
#define AT_SECURE 34

#endif /* _ABIBITS_AUXV_H */
