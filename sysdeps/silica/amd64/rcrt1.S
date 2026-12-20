/* Static PIE startup (rcrt1.o) for amd64-projectsilica-silica.
 * Self-relocates relative relocation entries from _DYNAMIC before entering
 * __silica_rt_start(ProcessInfo *info).
 */
.section .text
.weak _DYNAMIC
.hidden _DYNAMIC
.hidden __ehdr_start

.global _start
.type _start, @function
_start:
	xor %ebp, %ebp
	and $-16, %rsp
	/* Preserve ProcessInfo* in r15 across self-relocation. */
	mov %rdi, %r15

	/* Compute load_bias = &__ehdr_start (ET_DYN linked at 0). */
	lea __ehdr_start(%rip), %rbx
	lea _DYNAMIC(%rip), %r12
	test %r12, %r12
	jz .Lreloc_done

	xor %r13, %r13 /* DT_RELA (7) */
	xor %r14, %r14 /* DT_RELASZ (8) */
.Ldyn_loop:
	mov (%r12), %rax
	test %rax, %rax
	jz .Ldyn_done
	cmp $7, %rax
	jne .Lchk_relasz
	mov 8(%r12), %r13
	jmp .Ldyn_next
.Lchk_relasz:
	cmp $8, %rax
	jne .Ldyn_next
	mov 8(%r12), %r14
.Ldyn_next:
	add $16, %r12
	jmp .Ldyn_loop

.Ldyn_done:
	test %r13, %r13
	jz .Lreloc_done
	test %r14, %r14
	jz .Lreloc_done
	add %rbx, %r13 /* rela_ptr = bias + DT_RELA */
	lea (%r13, %r14), %r14 /* rela_end */
.Lrela_loop:
	cmp %r14, %r13
	jae .Lreloc_done
	mov 8(%r13), %eax /* r_info low 32 bits = type */
	cmp $8, %eax /* relative relocation */
	jne .Lrela_next
	mov (%r13), %rcx /* r_offset */
	mov 16(%r13), %rdx /* r_addend */
	add %rbx, %rdx
	mov %rdx, (%rbx, %rcx)
.Lrela_next:
	add $24, %r13
	jmp .Lrela_loop

.Lreloc_done:
	mov %r15, %rdi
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
