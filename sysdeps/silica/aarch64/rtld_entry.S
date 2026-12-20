/* Dynamic linker entry (ld-silica.so) for aarch64-projectsilica-silica.
 * Entered by silica_proc with x0 = ProcessInfo*.
 */
.section .text
.global _start
.type _start, @function
_start:
	mov x29, #0
	mov x30, #0
	mov x9, sp
	and x9, x9, #-16
	mov sp, x9
	mov x19, x0 /* preserve ProcessInfo* across relocateSelf */
	bl relocateSelf
	mov x0, x19
	bl __silica_rtld_bootstrap
	mov x20, x0 /* preserve entry_stack* */
	bl interpreterMain
	mov x9, x0
	mov x0, x20 /* pass entry_stack* to Scrt1.o:_start */
	br x9

.section .note.GNU-stack,"",%progbits
