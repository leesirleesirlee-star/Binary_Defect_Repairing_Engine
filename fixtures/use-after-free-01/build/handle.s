; CWE-416 - use-after-free.
;
; handle(argv[1]) copies the argument into a mapped page, prints it, releases
; the page through release(), and then - when the argument is 32 bytes or longer
; - reads the released buffer again to print the long form.  The second read
; touches an unmapped page and the process takes SIGSEGV.
;
; Revision 2 fixes a construction bug in the first revision: the long-input
; branch was decided by reading [rbx+31] unconditionally, which reads past the
; NUL terminator of short valid inputs and made the original crash (or take the
; long path) on valid cases.  The branch now runs a bounded scan that stops at
; the first NUL and never reads more than 32 bytes.
;
; The repair primitive is bypass_call: replace the 5-byte call to release() with
; five NOPs, so the buffer is never released before the second read.  The page
; is leaked; the process exits immediately, and that limitation is recorded.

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
    mov rdi, r12
    call puts@plt
    mov rdi, r12
    call release
    xor ecx, ecx
.len_scan:
    cmp byte ptr [rbx+rcx], 0
    je .Ldone
    inc rcx
    cmp ecx, 32
    jb .len_scan
    mov rdi, r12
    call puts@plt
.Ldone:
    xor eax, eax
    pop r12
    pop rbx
    leave
    ret

; release(rdi = buffer): unmap one page.  Not a libc free; the fixture keeps the
; skeleton's dynamic imports unchanged and uses a syscall.
release:
    mov eax, 11
    mov esi, 0x1000
    syscall
    ret
