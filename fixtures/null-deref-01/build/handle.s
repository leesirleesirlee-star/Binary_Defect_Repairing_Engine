; CWE-476 - NULL pointer dereference.
;
; handle(argv[1]) copies the argument into a 32-byte stack buffer, but when the
; argument does not fit (the string is 32 bytes or longer) it deliberately
; selects a NULL destination.  strcpy then writes through NULL and the process
; takes SIGSEGV.
;
; Valid path (length 0..31): copy into the stack buffer and print it.
; Invalid path (length >= 32): NULL destination is passed to strcpy.
;
; Revision 2 fixes two construction bugs in the first revision:
;   * the length was decided by reading [rdi+31] unconditionally, which read
;     past the NUL terminator and misclassified (or faulted on) short valid
;     inputs; it now runs a bounded scan that stops at the first NUL and never
;     reads more than 32 bytes;
;   * the 32-byte stack buffer was not allocated with sub rsp, so the call
;     return address overlapped it and a 31-byte valid input corrupted the
;     return address of strcpy; the buffer is now allocated below rsp.
;
; The repair primitive is null_guard: redirect the call below to a stub that
; rejects a NULL destination before the copy.

handle:
    push rbp
    mov rbp, rsp
    sub rsp, 0x20
    xor ecx, ecx
.len_scan:
    cmp byte ptr [rdi+rcx], 0
    je .fits
    inc rcx
    cmp ecx, 32
    jb .len_scan
    xor edx, edx
    jmp .copy
.fits:
    lea rdx, [rbp-0x20]
.copy:
    mov rsi, rdi
    mov rdi, rdx
    call strcpy@plt
    lea rdi, [rbp-0x20]
    call puts@plt
    xor eax, eax
    leave
    ret
