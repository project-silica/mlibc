.section .text
.global _start
.type _start, @function
_start:
	xor %ebp, %ebp
	and $-16, %rsp
	lea __silica_crt_enter_mlibc(%rip), %rsi
	call __silica_rt_start
	ud2

.global __silica_crt_enter_mlibc
.type __silica_crt_enter_mlibc, @function
__silica_crt_enter_mlibc:
	/* rdi = synthesized entry stack from silica-sysdeps */
	lea main(%rip), %rsi
	jmp __mlibc_entry

.section .note.GNU-stack,"",%progbits
