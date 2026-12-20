/* Static PIE startup (rcrt1.o) for aarch64-projectsilica-silica.
 * Self-relocates R_AARCH64_RELATIVE (1027) entries from _DYNAMIC before
 * entering __silica_rt_start(ProcessInfo *info).
 */
.section .text
.weak _DYNAMIC
.hidden _DYNAMIC
.hidden __ehdr_start

.global _start
.type _start, @function
_start:
	mov x29, #0
	mov x30, #0
	mov x9, sp
	and x9, x9, #-16
	mov sp, x9
	mov x19, x0 /* preserve ProcessInfo* */

	adrp x20, __ehdr_start
	add x20, x20, :lo12:__ehdr_start /* load_bias */
	adrp x9, _DYNAMIC
	add x9, x9, :lo12:_DYNAMIC
	cbz x9, .Lreloc_done

	mov x10, #0 /* DT_RELA (7) */
	mov x11, #0 /* DT_RELASZ (8) */
.Ldyn_loop:
	ldr x12, [x9]
	cbz x12, .Ldyn_done
	cmp x12, #7
	b.ne .Lchk_relasz
	ldr x10, [x9, #8]
	b .Ldyn_next
.Lchk_relasz:
	cmp x12, #8
	b.ne .Ldyn_next
	ldr x11, [x9, #8]
.Ldyn_next:
	add x9, x9, #16
	b .Ldyn_loop

.Ldyn_done:
	cbz x10, .Lreloc_done
	cbz x11, .Lreloc_done
	add x10, x10, x20 /* rela_ptr */
	add x11, x10, x11 /* rela_end */
	mov w15, #1027    /* R_AARCH64_RELATIVE */
.Lrela_loop:
	cmp x10, x11
	b.hs .Lreloc_done
	ldr w12, [x10, #8]
	cmp w12, w15
	b.ne .Lrela_next
	ldr x13, [x10]
	ldr x14, [x10, #16]
	add x14, x14, x20
	str x14, [x20, x13]
.Lrela_next:
	add x10, x10, #24
	b .Lrela_loop

.Lreloc_done:
	mov x0, x19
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
