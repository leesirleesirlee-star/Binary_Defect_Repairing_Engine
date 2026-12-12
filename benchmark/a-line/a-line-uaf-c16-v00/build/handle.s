; CWE-416 - use-after-free, capacity 16 bytes, layout A.
;
; handle(argv[1]) copies the argument into a mapped page, prints it, releases
; the page through release(), and then - when the argument is of the frozen
; capacity or longer - reads the released buffer again and prints it.
; The repair primitive is bypass_call: replace the 5-byte call to release()
; with five NOPs so the buffer stays mapped; the leaked page is recorded.

handle:
    push rbp
    mov rbp, rsp
    push rbx
    push r12
    mov rbx, rdi

    mov eax, 9
    xor edi, edi
    mov esi, 0x1000
    mov edx, 3
    mov r10d, 0x22
    mov r8, -1
    xor r9d, r9d
    syscall
    mov r12, rax
    lea rdi, [r12]
    mov rsi, rbx
    call strcpy@plt
    lea rdi, [r12]
    call puts@plt
    lea rdi, [r12]
    call release
    xor ecx, ecx
.len_scan:
    cmp byte ptr [rbx+rcx], 0
    je .Ldone
    inc rcx
    cmp ecx, 16
    jb .len_scan
    lea rdi, [r12]
    call puts@plt
.Ldone:
    xor eax, eax
    pop r12
    pop rbx
    leave
    ret

release:
    mov eax, 11
    mov esi, 0x1000
    syscall
    ret
