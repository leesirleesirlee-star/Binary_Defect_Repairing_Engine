; CWE-476 - NULL pointer dereference, capacity 192 bytes, layout B.
;
; handle(argv[1]) copies the argument into a 192-byte stack buffer; the
; bounded scan decides the path: inputs shorter than 192 bytes copy into
; the stack buffer, inputs of the frozen capacity or longer deliberately
; select a NULL destination and strcpy writes through NULL.
; The repair primitive is null_guard: redirect the copy call to a stub that
; rejects a NULL destination before the copy.

handle:
    push rbp
    mov rbp, rsp
    sub rsp, 0xc0
    xor eax, eax
.len_scan:
    cmp byte ptr [rdi+rax], 0
    je .fits
    inc eax
    cmp eax, 192
    jb .len_scan
    xor edx, edx
    jmp .copy
.fits:
    mov rdx, rbp
    sub rdx, 192
.copy:
    mov rsi, rdi
    mov rdi, rdx
    call strcpy@plt
    mov rdi, rbp
    sub rdi, 192
    call puts@plt
    xor eax, eax
    leave
    ret
