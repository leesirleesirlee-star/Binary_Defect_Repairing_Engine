; CWE-122 - heap buffer overflow.
;
; handle(argv[1]) maps three anonymous pages, makes the second page PROT_NONE as
; a guard page, and copies the argument into a 32-byte buffer placed exactly at
; the end of the first page.  A valid argument (0..31 bytes plus NUL) stays
; inside the page; a 32-byte argument writes its terminating NUL into the guard
; page and the process takes SIGSEGV.
;
; The repair primitive is length_guard: redirect the copy call below to a stub
; that rejects an over-long source before strcpy runs.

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
    lea rdi, [r12+0xfe0]
    mov rsi, rbx
    call strcpy@plt
    lea rdi, [r12+0xfe0]
    call puts@plt
    xor eax, eax
    pop r12
    pop rbx
    leave
    ret
