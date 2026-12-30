// Copyright 2026 WhisperLoader contributors
// WhisperLoader - Licensed under the Apache License, Version 2.0
// https://github.com/Maldev-Academy/WhisperLoader

#pragma once
#ifndef WL_RULES_H
#define WL_RULES_H

#include <windows.h>

// System information classes missing from Structures.h (system-defined classes, phnt layouts)
typedef struct _WL_SYSTEM_BASIC_INFORMATION
{
    ULONG           Reserved;
    ULONG           TimerResolution;
    ULONG           PageSize;
    ULONG           NumberOfPhysicalPages;
    ULONG           LowestPhysicalPageNumber;
    ULONG           HighestPhysicalPageNumber;
    ULONG           AllocationGranularity;
    ULONG_PTR       MinimumUserModeAddress;
    ULONG_PTR       MaximumUserModeAddress;
    ULONG_PTR       ActiveProcessorsAffinityMask;
    CCHAR           NumberOfProcessors;
} WL_SYSTEM_BASIC_INFORMATION, *PWL_SYSTEM_BASIC_INFORMATION;

typedef struct _WL_SYSTEM_TIMEOFDAY_INFORMATION
{
    LARGE_INTEGER   BootTime;
    LARGE_INTEGER   CurrentTime;
    LARGE_INTEGER   TimeZoneBias;
    ULONG           TimeZoneId;
    ULONG           Reserved;
    ULONGLONG       BootTimeBias;
    ULONGLONG       SleepTimeBias;
} WL_SYSTEM_TIMEOFDAY_INFORMATION, *PWL_SYSTEM_TIMEOFDAY_INFORMATION;

typedef struct _WL_SYSTEM_KERNEL_DEBUGGER_INFORMATION
{
    BOOLEAN         KernelDebuggerEnabled;
    BOOLEAN         KernelDebuggerNotPresent;
} WL_SYSTEM_KERNEL_DEBUGGER_INFORMATION, *PWL_SYSTEM_KERNEL_DEBUGGER_INFORMATION;

typedef struct _WL_FILE_FS_SIZE_INFORMATION                         // FileFsSizeInformation = 7
{
    LARGE_INTEGER   TotalAllocationUnits;
    LARGE_INTEGER   AvailableAllocationUnits;
    ULONG           SectorsPerAllocationUnit;
    ULONG           BytesPerSector;
} WL_FILE_FS_SIZE_INFORMATION, *PWL_FILE_FS_SIZE_INFORMATION;

typedef struct _WL_SYSTEM_FIRMWARE_TABLE_INFORMATION
{
    ULONG           ProviderSignature;
    ULONG           Action;
    ULONG           TableID;
    ULONG           TableBufferLength;
    UCHAR           TableBuffer[1];
} WL_SYSTEM_FIRMWARE_TABLE_INFORMATION, *PWL_SYSTEM_FIRMWARE_TABLE_INFORMATION;

#ifndef SYMBOLIC_LINK_QUERY
#define SYMBOLIC_LINK_QUERY             0x0001
#endif

#define WL_STATUS_PORT_NOT_SET          ((NTSTATUS)0xC0000353)   // STATUS_PORT_NOT_SET: the clean answer of ProcessDebugObjectHandle
#define WL_FIRMWARE_TABLE_GET           1           // SystemFirmwareTableInformation.Action
#define WL_FIRMWARE_PROVIDER_RSMB       0x52534D42  // 'RSMB' (SMBIOS tables)

// --unhook-ntdll (WlFreshText): the few NtCreateFile / NtCreateSection / NtMapViewOfSection values winnt.h
// does not define with these names
#define WL_SEC_IMAGE                    0x01000000
#define WL_SECTION_MAP_READ             0x0004
#define WL_FILE_DIRECTORY_FILE           0x0001
#define WL_FILE_NON_DIRECTORY_FILE       0x0040
#define WL_FILE_SYNCHRONOUS_IO_NONALERT  0x0020
#define WL_VIEW_SHARE                   1           // SECTION_INHERIT ViewShare
#define WL_SEC_TEXT_NAME                (ULONG)('.' | ('t' << 8) | ('e' << 16) | ('x' << 24))   // ".text", built not stored
#define WL_PAGE_SIZE                    0x1000      // x64 page size
#define WL_DUPLICATE_CLOSE_SOURCE       0x00000001  // DUPLICATE_CLOSE_SOURCE: NtDuplicateObject closes the source handle

// ==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==

#ifdef __cplusplus
extern "C" {
#endif

PVOID   WlAllocLocal(IN SIZE_T cb);                       // page-granular zeroed RW memory, NULL on failure
VOID    WlFreeLocal(IN PVOID p, IN SIZE_T cb);            // wipes cb bytes first, then releases
UINT32  WlRand32(VOID);                                   // RDRAND where the processor has it (TSC fallback)
ULONG   WlDelayMs(IN ULONG uMinMs, IN ULONG uMaxMs);      // uniform sleep, returns the ms requested
ULONG   WlSleepJitter(VOID);                              // --sleep-base: one sleep of base..1.5 * base (0 when off)
VOID    WlInitUnicodeString(OUT PUNICODE_STRING us, IN PCWSTR pwsz);
BOOL    WlQueryBasicInfo(OUT PWL_SYSTEM_BASIC_INFORMATION pInfo);
BOOL    RunNtQuerySystemInformation(OUT PVOID* pp, IN SYSTEM_INFORMATION_CLASS cls);
BOOL    WlHashInList(const UINT32 *pHashes, UINT32 uCount, UINT32 uHash);
BOOL    WlNtPathToDosPath(IN PCWSTR pwszPath, OUT PWSTR pwszDos, IN ULONG cchMax);   // "\Device\HarddiskVolumeN\rest" -> "<drive>:\rest"
PWSTR   WlImageBaseName(IN const UNICODE_STRING* pusImage, OUT PWSTR wzName, IN ULONG cchName);   // counted image name -> NUL-terminated file name
BOOL    WlFreshText(IN HMODULE hNtdll);                 // --unhook-ntdll: fresh-copy .text over the mapped ntdll, fail-closed
BOOL    WlGlobalRule(VOID);                               // the global rule: TRUE = run, FALSE = exit silently

#ifdef __cplusplus
}
#endif

#endif // !WL_RULES_H
