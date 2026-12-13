; CWE-125 - buffer over-read, capacity 96 bytes, layout A.
;
; handle(argv[1]) maps three anonymous RW pages, makes the third page PROT_NONE
; as a guard page, and reads up to the frozen capacity from stdin into a buffer
; placed exactly at the end of the second page.  The read is not
; NUL-terminated, so puts reads past buf[capacity-1] into the guard page for
; stdin of the frozen capacity or longer.
; handle ignores argv[1]; main still requires argc == 2, so every case passes
; argv [''] and drives the defect through stdin.
; The repair primitive is dsl_site_guard: redirect the puts call below to a
; guard that scans for a NUL inside the capacity before the call.

handle:
    push rbp
    mov rbp, rsp
    push rbx
    push r12

    mov eax, 9
    xor edi, edi
    mov esi, 0x3000
    mov edx, 3
    mov r10d, 0x22
    mov r8, -1
    xor r9d, r9d
    syscall
    mov r12, rax
    mov eax, 10
    lea rdi, [r12+0x2000]
    mov esi, 0x1000
    xor edx, edx
    syscall
    xor eax, eax
    xor edi, edi
    lea rsi, [r12+0x1fa0]
    mov edx, 96
    syscall
    lea rdi, [r12+0x1fa0]
    call puts@plt
    xor eax, eax
    pop r12
    pop rbx
    leave
    ret
