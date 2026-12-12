; CWE-416 - use-after-free, capacity 192 bytes, layout B.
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
    mov rdi, r12
    mov rsi, rbx
    call strcpy@plt
    mov rdi, r12
    call puts@plt
    mov rdi, r12
    call release
    xor edx, edx
.len_scan:
    cmp byte ptr [rbx+rdx], 0
    je .Ldone
    inc edx
    cmp edx, 192
    jb .len_scan
    mov rdi, r12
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
