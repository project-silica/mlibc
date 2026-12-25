.section .text
.global _start
.type _start, @function
_start:
	mov x29, #0
	mov x30, #0
	mov x9, sp
	and x9, x9, #-16
	mov sp, x9
	adrp x1, :got:main
	ldr x1, [x1, :got_lo12:main]
	bl __mlibc_entry
	udf #0

.global __silica_crt_enter_mlibc
.type __silica_crt_enter_mlibc, @function
__silica_crt_enter_mlibc:
	adrp x1, :got:main
	ldr x1, [x1, :got_lo12:main]
	b __mlibc_entry

.section .note.GNU-stack,"",%progbits
