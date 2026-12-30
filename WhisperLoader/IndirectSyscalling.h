// Copyright 2026 MalDev Academy
// WhisperLoader - Licensed under the Apache License, Version 2.0 (the "License")
// https://github.com/Maldev-Academy/WhisperLoader

#ifndef INDIRECT_SYSCALLING_H
#define INDIRECT_SYSCALLING_H

#include <windows.h>

typedef struct _NT_SYSCALL
{
    DWORD dwSSn;                            // Syscall number
    PVOID pSyscallAddress;                  // Syscall address
    PVOID pSyscallInstAddress;              // Address of a 'syscall' instruction in ntdll.dll/win32u.dll

} NT_SYSCALL, * PNT_SYSCALL;

// ++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++

// Located in InitializeSyscalls.asm (MASM) and InitializeSyscalls.S (GAS)
extern VOID SetSSn(IN DWORD dwSSn, IN PVOID pSyscallInstAddress);
extern NTSTATUS RunSyscall();

// ++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++

//
// INITIALIZE_SYSCALL arms, INVOKE_SYSCALL calls a syscall through a 'syscall' instruction of ntdll. From the fifth
// argument on they travel on the stack, each in a whole 64-bit slot, and RunSyscall is declared without a
// parameter list: a bare integer (0, 7) is an int, and the upper half of its slot stays undefined. So every
// integer literal from the fifth argument on is cast to (ULONG_PTR).
//
#define INITIALIZE_SYSCALL(SyscallEntry)    (SetSSn((DWORD)SyscallEntry.dwSSn, (PVOID)SyscallEntry.pSyscallInstAddress))
#define INVOKE_SYSCALL(...)                 (RunSyscall(__VA_ARGS__))

// ++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++


#ifdef __cplusplus
extern "C" {
#endif

    BOOL InitializeIndirectSyscall(IN DWORD64 dwSyscallNameHash, OUT PNT_SYSCALL pInitializedSyscall);

#ifdef __cplusplus
}
#endif


#endif // !INDIRECT_SYSCALLING_H
