; CWE-476 - NULL pointer dereference, capacity 16 bytes, layout A.
;
; handle(argv[1]) copies the argument into a 16-byte stack buffer; the
; bounded scan decides the path: inputs shorter than 16 bytes copy into
; the stack buffer, inputs of the frozen capacity or longer deliberately
; select a NULL destination and strcpy writes through NULL.
; The repair primitive is null_guard: redirect the copy call to a stub that
; rejects a NULL destination before the copy.

handle:
    push rbp
    mov rbp, rsp
    sub rsp, 0x10
    xor ecx, ecx
.len_scan:
    cmp byte ptr [rdi+rcx], 0
    je .fits
    inc rcx
    cmp ecx, 16
    jb .len_scan
    xor edx, edx
    jmp .copy
.fits:
    lea rdx, [rbp-16]
.copy:
    mov rsi, rdi
    mov rdi, rdx
    call strcpy@plt
    lea rdi, [rbp-16]
    call puts@plt
    xor eax, eax
    leave
    ret
