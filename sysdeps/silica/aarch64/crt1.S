.section .text
.global _start
.type _start, @function
_start:
	mov x29, #0
	mov x30, #0
	mov x9, sp
	and x9, x9, #-16
	mov sp, x9
	adrp x1, __silica_crt_enter_mlibc
	add x1, x1, :lo12:__silica_crt_enter_mlibc
	bl __silica_rt_start
	udf #0

.global __silica_crt_enter_mlibc
.type __silica_crt_enter_mlibc, @function
__silica_crt_enter_mlibc:
	adrp x1, main
	add x1, x1, :lo12:main
	b __mlibc_entry

.section .note.GNU-stack,"",%progbits
