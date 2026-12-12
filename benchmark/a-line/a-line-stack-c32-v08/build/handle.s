; CWE-121 - stack buffer overflow, capacity 32 bytes, layout A.
;
; handle(argv[1]) copies the argument with an unbounded strcpy into a
; 32-byte stack buffer.  Inputs of 32 bytes or more overwrite the saved
; frame.  The repair primitive is length_guard: redirect the copy call to a
; stub that rejects an over-long source before strcpy runs.

handle:
    push rbp
    mov rbp, rsp
    sub rsp, 0x20
    lea rdx, [rbp-32]
    mov rsi, rdi
    mov rdi, rdx
    call strcpy@plt
    lea rdi, [rbp-32]
    call puts@plt
    xor eax, eax
    leave
    ret
