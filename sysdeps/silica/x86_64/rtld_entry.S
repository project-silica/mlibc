/* Dynamic linker entry (ld-silica.so) for x86_64-projectsilica-silica.
 * Entered by silica_proc with rdi = ProcessInfo*.
 */
.section .text
.global _start
.type _start, @function
_start:
	xor %ebp, %ebp
	and $-16, %rsp
	mov %rdi, %r15 /* preserve ProcessInfo* across relocateSelf */
	call relocateSelf
	mov %r15, %rdi
	call __silica_rtld_bootstrap
	mov %rax, %r14 /* preserve entry_stack* */
	mov %rax, %rdi
	call interpreterMain
	mov %r14, %rdi /* pass entry_stack* to Scrt1.o:_start */
	jmp *%rax

.section .note.GNU-stack,"",%progbits
