; CWE-125 - buffer over-read.
;
; handle(argv[1]) maps three anonymous RW pages, makes the third page PROT_NONE
; as a guard page, and reads up to 32 bytes from stdin into a buffer placed
; exactly at the end of the second page (base+0x1fe0..base+0x1fff).  The read
; is not NUL-terminated and the third page is PROT_NONE.
;
; puts scans the buffer for a terminator:
;   * stdin shorter than 32 bytes: the zero-filled page supplies a NUL inside
;     the buffer, so puts writes the input plus a LF and the process exits 0;
;   * stdin of 32 bytes or longer (the read keeps the first 32 bytes): no NUL
;     fits the buffer, so puts reads past buf[31] into the PROT_NONE guard page
;     and the process takes SIGSEGV.
;
; handle ignores argv[1]; main still requires argc == 2, so every case passes
; argv [""] and drives the defect through stdin.
;
; The repair primitive is dsl_site_guard: redirect the puts call below to a
; model-authored guard that scans for a NUL inside the 32-byte capacity before
; the call; falling off the end of the scan is the reject path.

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
    lea rsi, [r12+0x1fe0]
    mov edx, 32
    syscall
    lea rdi, [r12+0x1fe0]
    call puts@plt
    xor eax, eax
    pop r12
    pop rbx
    leave
    ret
