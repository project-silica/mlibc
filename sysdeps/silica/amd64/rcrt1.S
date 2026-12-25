.section .text
.weak _DYNAMIC
.hidden _DYNAMIC
.hidden __ehdr_start

.global _start
.type _start, @function
_start:
	xor %ebp, %ebp
	and $-16, %rsp
	mov %rdi, %r15

	lea __ehdr_start(%rip), %rbx
	lea _DYNAMIC(%rip), %r12
	test %r12, %r12
	jz .Lreloc_done

	xor %r13, %r13
	xor %r14, %r14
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
	add %rbx, %r13
	lea (%r13, %r14), %r14
.Lrela_loop:
	cmp %r14, %r13
	jae .Lreloc_done
	mov 8(%r13), %eax
	cmp $8, %eax
	jne .Lrela_next
	mov (%r13), %rcx
	mov 16(%r13), %rdx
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
	lea main(%rip), %rsi
	jmp __mlibc_entry

.section .note.GNU-stack,"",%progbits
