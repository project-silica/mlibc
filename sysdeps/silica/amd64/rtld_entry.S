.section .text
.global _start
.type _start, @function
_start:
	xor %ebp, %ebp
	and $-16, %rsp
	mov %rdi, %r15
	call relocateSelf
	mov %r15, %rdi
	call __silica_rtld_bootstrap
	mov %rax, %r14
	mov %rax, %rdi
	call interpreterMain
	mov %r14, %rdi
	jmp *%rax

.section .note.GNU-stack,"",%progbits
