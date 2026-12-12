; CWE-121 - stack buffer overflow, capacity 24 bytes, layout B.
;
; handle(argv[1]) copies the argument with an unbounded strcpy into a
; 24-byte stack buffer.  Inputs of 24 bytes or more overwrite the saved
; frame.  The repair primitive is length_guard: redirect the copy call to a
; stub that rejects an over-long source before strcpy runs.

handle:
    push rbp
    mov rbp, rsp
    sub rsp, 0x20
    mov rsi, rdi
    mov rdx, rbp
    sub rdx, 24
    mov rdi, rdx
    call strcpy@plt
    mov rdi, rbp
    sub rdi, 24
    call puts@plt
    xor eax, eax
    leave
    ret
