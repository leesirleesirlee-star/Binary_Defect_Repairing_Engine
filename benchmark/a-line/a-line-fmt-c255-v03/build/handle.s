; CWE-134 - uncontrolled format string, max valid input 255 bytes,
; layout B.
;
; handle(argv[1]) passes the argument straight to fprintf as the format string.
; The second variadic slot is deliberately set to 1, so a %s directive in the
; argument dereferences address 0x1 and the process takes SIGSEGV on any input
; that carries a conversion directive.
; The repair primitive is format_literalize: redirect the call below to a stub
; that prints the argument with a fixed %s format instead of interpreting it.

handle:
    push rbp
    mov rbp, rsp
    mov rax, rdi
    mov rdx, 1
    mov rsi, rax
    mov rdi, qword ptr [rip + stderr]
    xor eax, eax
    call fprintf@plt
    xor eax, eax
    leave
    ret
