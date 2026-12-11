.section .text
.global __mlibc_start_thread
.type __mlibc_start_thread, @function
__mlibc_start_thread:
	pop %rdi
	pop %rsi
	pop %rdx
	call __mlibc_enter_thread
	ud2

.section .note.GNU-stack,"",%progbits
