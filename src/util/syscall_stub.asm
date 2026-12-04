; syscall_stub.asm — MASM x64
; Prototype C++ : NTSTATUS raw_syscall(DWORD ssn, HANDLE proc, PVOID* base,
;                 ULONG_PTR zero, PSIZE_T size, ULONG type, ULONG prot)
;
; Windows x64 ABI : RCX=ssn, RDX=proc, R8=base, R9=zero, [rsp+28h]=size, [rsp+30h]=type, [rsp+38h]=prot

EXTERN __imp_NtAllocateVirtualMemory:QWORD  ; pas utilisé directement

.CODE

raw_syscall PROC
    ; ssn arrive dans ECX (1er arg)
    mov     eax, ecx          ; SSN -> RAX
    mov     r10, rdx          ; proc  (Windows syscall convention: r10 = rcx)
    mov     rcx, rdx          ; proc  -> RCX (NtAllocate attend proc en RCX)
    mov     rdx, r8           ; base  -> RDX
    mov     r8,  r9           ; zero  -> R8
    ; size, type, prot déjà sur la stack par l'appelant à [rsp+28h], [rsp+30h], [rsp+38h]
    ; on les décale pour respecter l'ABI syscall (shadow space de 28h déjà réservé)
    mov     r9,  [rsp+28h]    ; size  -> R9
    mov     r10, [rsp+30h]    ; type  (5ème arg)
    push    r10
    mov     r10, [rsp+40h]    ; prot  (6ème arg, décalé du push)
    push    r10
    sub     rsp, 28h
    syscall
    add     rsp, 38h
    ret
raw_syscall ENDP

END