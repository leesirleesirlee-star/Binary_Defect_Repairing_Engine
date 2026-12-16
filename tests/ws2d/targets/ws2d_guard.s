    .section .text
    .globl _start
    .type _start, @function
_start:
    mov (%rsp), %rcx
    cmp $2, %rcx
    jl .Lvalid_arg
    mov 16(%rsp), %rdx
    movzbl (%rdx), %ecx
    cmpb $'b', %cl
    je .Linvalid_arg
.Lvalid_arg:
    lea .Lvalue(%rip), %rax
    jmp .Lsite
.Linvalid_arg:
    lea .Lzero(%rip), %rax
.Lsite:
    .globl ws2d_site
    .type ws2d_site, @function
ws2d_site:
    movq (%rax), %rax
    nop
    nop
    test %rax, %rax
    je .Lorig_accept
    xor %edi, %edi
    mov $60, %eax
    syscall
.Lorig_accept:
    xor %edi, %edi
    mov $60, %eax
    syscall
    .section .rodata
    .balign 8
.Lvalue:
    .quad 42
.Lzero:
    .quad 0
    .section .note.GNU-stack,"",@progbits
