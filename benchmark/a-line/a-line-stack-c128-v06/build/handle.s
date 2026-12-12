; CWE-121 - stack buffer overflow, capacity 128 bytes, layout A.
;
; handle(argv[1]) copies the argument with an unbounded strcpy into a
; 128-byte stack buffer.  Inputs of 128 bytes or more overwrite the saved
; frame.  The repair primitive is length_guard: redirect the copy call to a
; stub that rejects an over-long source before strcpy runs.

handle:
    push rbp
    mov rbp, rsp
    sub rsp, 0x80
    lea rdx, [rbp-128]
    mov rsi, rdi
    mov rdi, rdx
    call strcpy@plt
    lea rdi, [rbp-128]
    call puts@plt
    xor eax, eax
    leave
    ret
