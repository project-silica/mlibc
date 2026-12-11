.section .text
.global __silica_crt_enter_mlibc
.type __silica_crt_enter_mlibc, @function
__silica_crt_enter_mlibc:
	/* rdi = synthesized entry stack from silica-sysdeps */
	lea main(%rip), %rsi
	jmp __mlibc_entry

.section .note.GNU-stack,"",%progbits
