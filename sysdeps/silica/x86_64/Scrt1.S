/* Dynamic PIE startup (Scrt1.o) for x86_64-projectsilica-silica.
 * Entered by ld-silica.so with rdi = SysV entry stack (argc/argv/envp/auxv).
 */
.section .text
.global _start
.type _start, @function
_start:
	xor %ebp, %ebp
	and $-16, %rsp
	mov main@GOTPCREL(%rip), %rsi
	call __mlibc_entry@PLT
	ud2

.global __silica_crt_enter_mlibc
.type __silica_crt_enter_mlibc, @function
__silica_crt_enter_mlibc:
	mov main@GOTPCREL(%rip), %rsi
	jmp __mlibc_entry@PLT

.section .note.GNU-stack,"",%progbits
