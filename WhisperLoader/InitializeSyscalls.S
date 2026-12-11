# Copyright 2026 MalDev Academy
# WhisperLoader - Licensed under the Apache License, Version 2.0 (the "License")
# https://github.com/Maldev-Academy/WhisperLoader
#
# GNU-as version of InitializeSyscalls.asm (MASM): the two routines the INITIALIZE_SYSCALL / INVOKE_SYSCALL
# macros call. Same Microsoft x64 ABI, assembled by the mingw-w64 cross build (Makefile).

    .intel_syntax noprefix

    .data
wSystemCallNumber:        .long   0
qSyscallInsAddress:       .quad   0

    .text

# VOID SetSSn(DWORD dwSSn, PVOID pSyscallInstAddress)   -> rcx, rdx
    .globl  SetSSn
    .func   SetSSn
SetSSn:
    mov     DWORD PTR [rip + wSystemCallNumber], ecx
    mov     QWORD PTR [rip + qSyscallInsAddress], rdx
    ret
    .endfunc

# NTSTATUS RunSyscall(...): rcx -> r10, eax = SSN, then jump to a 'syscall; ret' instruction inside ntdll
    .globl  RunSyscall
    .func   RunSyscall
RunSyscall:
    mov     r10, rcx
    mov     eax, DWORD PTR [rip + wSystemCallNumber]
    jmp     QWORD PTR [rip + qSyscallInsAddress]
    .endfunc

/* ELF hosts only: the note marks the object as non-exec-stack */
#ifdef __ELF__
    .section .note.GNU-stack,"",@progbits
#endif
