; CWE-476 - NULL pointer dereference.
;
; handle(argv[1]) copies the argument into a 32-byte stack buffer, but when the
; argument does not fit (byte 31 is not NUL) it deliberately selects a NULL
; destination.  strcpy then writes through NULL and the process takes SIGSEGV.
;
; Valid path (length 0..31): copy into the stack buffer and print it.
; Invalid path (length >= 32): NULL destination is passed to strcpy.
;
; The repair primitive is null_guard: redirect the call below to a stub that
; rejects a NULL destination before the copy.

handle:
    push rbp
    mov rbp, rsp
    xor eax, eax
    lea rdx, [rbp-0x20]
    cmp byte ptr [rdi+31], 0
    cmovne rdx, rax
    mov rsi, rdi
    mov rdi, rdx
    call strcpy@plt
    lea rdi, [rbp-0x20]
    call puts@plt
    xor eax, eax
    leave
    ret
