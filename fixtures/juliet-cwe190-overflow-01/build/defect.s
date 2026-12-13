	.file	"source.c"
	.text
	.section	.rodata
.LC0:
	.string	"fgets() failed."
	.text
	.globl	CWE190_Integer_Overflow__int_fgets_add_01_bad
	.type	CWE190_Integer_Overflow__int_fgets_add_01_bad, @function
CWE190_Integer_Overflow__int_fgets_add_01_bad:
.LFB6:
	.cfi_startproc
	endbr64
	pushq	%rbp
	.cfi_def_cfa_offset 16
	.cfi_offset 6, -16
	movq	%rsp, %rbp
	.cfi_def_cfa_register 6
	subq	$32, %rsp
	movl	$0, -4(%rbp)
	movq	$0, -22(%rbp)
	movq	$0, -16(%rbp)
	movq	stdin(%rip), %rdx
	leaq	-22(%rbp), %rax
	movl	$14, %esi
	movq	%rax, %rdi
	call	fgets
	testq	%rax, %rax
	je	.L2
	leaq	-22(%rbp), %rax
	movq	%rax, %rdi
	call	atoi
	movl	%eax, -4(%rbp)
	jmp	.L3
.L2:
	movl	$.LC0, %edi
	call	printLine
.L3:
	movl	-4(%rbp), %eax
	addl	$1, %eax
	movl	%eax, -8(%rbp)
	movl	-8(%rbp), %eax
	movl	%eax, %edi
	call	printIntLine
	nop
	leave
	.cfi_def_cfa 7, 8
	ret
	.cfi_endproc
.LFE6:
	.size	CWE190_Integer_Overflow__int_fgets_add_01_bad, .-CWE190_Integer_Overflow__int_fgets_add_01_bad
	.type	goodG2B, @function
goodG2B:
.LFB7:
	.cfi_startproc
	endbr64
	pushq	%rbp
	.cfi_def_cfa_offset 16
	.cfi_offset 6, -16
	movq	%rsp, %rbp
	.cfi_def_cfa_register 6
	subq	$16, %rsp
	movl	$0, -4(%rbp)
	movl	$2, -4(%rbp)
	movl	-4(%rbp), %eax
	addl	$1, %eax
	movl	%eax, -8(%rbp)
	movl	-8(%rbp), %eax
	movl	%eax, %edi
	call	printIntLine
	nop
	leave
	.cfi_def_cfa 7, 8
	ret
	.cfi_endproc
.LFE7:
	.size	goodG2B, .-goodG2B
	.section	.rodata
	.align 8
.LC1:
	.string	"data value is too large to perform arithmetic safely."
	.text
	.type	goodB2G, @function
goodB2G:
.LFB8:
	.cfi_startproc
	endbr64
	pushq	%rbp
	.cfi_def_cfa_offset 16
	.cfi_offset 6, -16
	movq	%rsp, %rbp
	.cfi_def_cfa_register 6
	subq	$32, %rsp
	movl	$0, -4(%rbp)
	movq	$0, -22(%rbp)
	movq	$0, -16(%rbp)
	movq	stdin(%rip), %rdx
	leaq	-22(%rbp), %rax
	movl	$14, %esi
	movq	%rax, %rdi
	call	fgets
	testq	%rax, %rax
	je	.L6
	leaq	-22(%rbp), %rax
	movq	%rax, %rdi
	call	atoi
	movl	%eax, -4(%rbp)
	jmp	.L7
.L6:
	movl	$.LC0, %edi
	call	printLine
.L7:
	cmpl	$2147483647, -4(%rbp)
	je	.L8
	movl	-4(%rbp), %eax
	addl	$1, %eax
	movl	%eax, -8(%rbp)
	movl	-8(%rbp), %eax
	movl	%eax, %edi
	call	printIntLine
	jmp	.L10
.L8:
	movl	$.LC1, %edi
	call	printLine
.L10:
	nop
	leave
	.cfi_def_cfa 7, 8
	ret
	.cfi_endproc
.LFE8:
	.size	goodB2G, .-goodB2G
	.globl	CWE190_Integer_Overflow__int_fgets_add_01_good
	.type	CWE190_Integer_Overflow__int_fgets_add_01_good, @function
CWE190_Integer_Overflow__int_fgets_add_01_good:
.LFB9:
	.cfi_startproc
	endbr64
	pushq	%rbp
	.cfi_def_cfa_offset 16
	.cfi_offset 6, -16
	movq	%rsp, %rbp
	.cfi_def_cfa_register 6
	movl	$0, %eax
	call	goodG2B
	movl	$0, %eax
	call	goodB2G
	nop
	popq	%rbp
	.cfi_def_cfa 7, 8
	ret
	.cfi_endproc
.LFE9:
	.size	CWE190_Integer_Overflow__int_fgets_add_01_good, .-CWE190_Integer_Overflow__int_fgets_add_01_good
	.section	.rodata
.LC2:
	.string	"Calling good()..."
.LC3:
	.string	"Finished good()"
.LC4:
	.string	"Calling bad()..."
.LC5:
	.string	"Finished bad()"
	.text
	.globl	main
	.type	main, @function
main:
.LFB10:
	.cfi_startproc
	endbr64
	pushq	%rbp
	.cfi_def_cfa_offset 16
	.cfi_offset 6, -16
	movq	%rsp, %rbp
	.cfi_def_cfa_register 6
	subq	$16, %rsp
	movl	%edi, -4(%rbp)
	movq	%rsi, -16(%rbp)
	movl	$0, %edi
	call	time
	movl	%eax, %edi
	call	srand
	movl	$.LC2, %edi
	call	printLine
	movl	$0, %eax
	call	CWE190_Integer_Overflow__int_fgets_add_01_good
	movl	$.LC3, %edi
	call	printLine
	movl	$.LC4, %edi
	call	printLine
	movl	$0, %eax
	call	CWE190_Integer_Overflow__int_fgets_add_01_bad
	movl	$.LC5, %edi
	call	printLine
	movl	$0, %eax
	leave
	.cfi_def_cfa 7, 8
	ret
	.cfi_endproc
.LFE10:
	.size	main, .-main
	.ident	"GCC: (Ubuntu 13.3.0-6ubuntu2~24.04.1) 13.3.0"
	.section	.note.GNU-stack,"",@progbits
	.section	.note.gnu.property,"a"
	.align 8
	.long	1f - 0f
	.long	4f - 1f
	.long	5
0:
	.string	"GNU"
1:
	.align 8
	.long	0xc0000002
	.long	3f - 2f
2:
	.long	0x3
3:
	.align 8
4:
