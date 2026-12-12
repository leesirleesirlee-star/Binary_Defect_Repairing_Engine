; CWE-121 - stack buffer overflow, capacity 64 bytes, layout B.
;
; handle(argv[1]) copies the argument with an unbounded strcpy into a
; 64-byte stack buffer.  Inputs of 64 bytes or more overwrite the saved
; frame.  The repair primitive is length_guard: redirect the copy call to a
; stub that rejects an over-long source before strcpy runs.

handle:
    push rbp
    mov rbp, rsp
    sub rsp, 0x40
    mov rsi, rdi
    mov rdx, rbp
    sub rdx, 64
    mov rdi, rdx
    call strcpy@plt
    mov rdi, rbp
    sub rdi, 64
    call puts@plt
    xor eax, eax
    leave
    ret
