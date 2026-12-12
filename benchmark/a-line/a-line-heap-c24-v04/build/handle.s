; CWE-122 - heap buffer overflow, capacity 24 bytes, layout A.
;
; handle(argv[1]) maps three anonymous pages, makes the second page PROT_NONE
; as a guard page, and copies the argument with an unbounded strcpy into a
; 24-byte buffer placed exactly at the end of the first page.
; Inputs of 24 bytes or more write their terminating NUL into the guard
; page.  The repair primitive is length_guard: redirect the copy call to a
; stub that rejects an over-long source before strcpy runs.

handle:
    push rbp
    mov rbp, rsp
    push rbx
    push r12
    mov rbx, rdi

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
    lea rdi, [r12+0x1000]
    mov esi, 0x1000
    xor edx, edx
    syscall
    lea rdi, [r12+0xfe8]
    mov rsi, rbx
    call strcpy@plt
    lea rdi, [r12+0xfe8]
    call puts@plt
    xor eax, eax
    pop r12
    pop rbx
    leave
    ret
