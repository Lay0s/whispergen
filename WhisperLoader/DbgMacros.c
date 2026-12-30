// Copyright 2026 MalDev Academy
// WhisperLoader - Licensed under the Apache License, Version 2.0
// https://github.com/Maldev-Academy/WhisperLoader

#define _CRT_SECURE_NO_WARNINGS // the log file is written with _snwprintf and _wopen, which MSVC refuses otherwise
#include "Common.h"            // the PEB process parameters locate the log file (DbgMacros.h comes with it)

#if WL_DEBUG
#include <stdio.h>
#include <stdlib.h>
#include <fcntl.h>
#include <io.h>
#include <sys/stat.h>
#include <wchar.h>

//
// Base of the module this code is linked into (the EXE, or the DLL however a host loaded it): the loader
// entry whose address range holds this function.
//
static HMODULE WlSelfModuleBase(VOID)
{
    PPEB        pPeb    = NtCurrentPeb();
    PLIST_ENTRY pLink   = NULL;
    ULONG_PTR   uSelf   = (ULONG_PTR)&WlSelfModuleBase;

    if (!pPeb || !pPeb->Ldr)
        return NULL;

    for (pLink = pPeb->Ldr->InLoadOrderModuleList.Flink; pLink != &pPeb->Ldr->InLoadOrderModuleList; pLink = pLink->Flink)
    {
        PLDR_DATA_TABLE_ENTRY   pEntry = CONTAINING_RECORD(pLink, LDR_DATA_TABLE_ENTRY, InLoadOrderLinks);
        ULONG_PTR               uBase  = (ULONG_PTR)pEntry->DllBase;

        if (uSelf >= uBase && uSelf < uBase + pEntry->SizeOfImage)
            return (HMODULE)uBase;
    }

    return NULL;
}

//
// Where the log lives: next to the loader's own image, whatever way it was loaded (EXE, rundll32, a host's
// LoadLibrary), independent of the working directory ("Run as administrator" starts in System32).
// FALSE: the caller falls back to the working directory, then to %TEMP%.
//
static BOOL WlDebugLogPath(OUT PWSTR pwszLog, IN ULONG cchLog)
{
    HMODULE hSelf             = WlSelfModuleBase();
    WCHAR   wzImage[MAX_PATH] = { 0 };
    PWSTR   pwszEnd           = NULL;

    if (!cchLog || !hSelf || !GetModuleInfoFromHandle(hSelf, NULL, wzImage))
        return FALSE;

    pwszEnd = wcsrchr(wzImage, L'\\');
    if (!pwszEnd)
        return FALSE;

    *pwszEnd = L'\0';

    (VOID)_snwprintf(pwszLog, (SIZE_T)cchLog, L"%s\\%s", wzImage, WL_DEBUG_LOG_W);
    pwszLog[cchLog - 1] = L'\0';
    return TRUE;
}

// Open the log for one appended line: next to the image, else the working directory, else %TEMP%; -1 when nowhere.
static INT WlOpenDebugLog(VOID)
{
    static WCHAR wszNextToImage[MAX_PATH] = { 0 };
    static BOOL  bLooked                  = FALSE;
    INT          fd                       = -1;

    if (!bLooked)
    {
        bLooked = TRUE;
        (VOID)WlDebugLogPath(wszNextToImage, ARRAYSIZE(wszNextToImage));
    }

    if (wszNextToImage[0])
        fd = _wopen(wszNextToImage, _O_WRONLY | _O_CREAT | _O_APPEND | _O_BINARY, _S_IREAD | _S_IWRITE);

    if (fd == -1)
        fd = _wopen(WL_DEBUG_LOG_W, _O_WRONLY | _O_CREAT | _O_APPEND | _O_BINARY, _S_IREAD | _S_IWRITE);

    if (fd == -1)
    {
#if defined(_MSC_VER)
#pragma warning(suppress: 4996)                           // _wgetenv: the CRT-only path to %TEMP%
#endif
        wchar_t *pwszTemp = _wgetenv(L"TEMP");

        if (pwszTemp && wcslen(pwszTemp) + 2 + wcslen(WL_DEBUG_LOG_W) < ARRAYSIZE(wszNextToImage))
        {
            (VOID)_snwprintf(wszNextToImage, ARRAYSIZE(wszNextToImage), L"%s\\%s", pwszTemp, WL_DEBUG_LOG_W);
            wszNextToImage[ARRAYSIZE(wszNextToImage) - 1] = L'\0';
            fd = _wopen(wszNextToImage, _O_WRONLY | _O_CREAT | _O_APPEND | _O_BINARY, _S_IREAD | _S_IWRITE);
        }
    }

    return fd;
}

VOID DbgWrite(LPCSTR pszFile, INT nLine, LPCSTR pszFmt, ...)
{
    CHAR        szBuffer[BUFFER_SIZE_2048]  = { 0 };
    va_list     VaArgs;
    INT         n                           = 0;

    va_start(VaArgs, pszFmt);
    n = vsnprintf(szBuffer, BUFFER_SIZE_2048 - 64, pszFmt, VaArgs);
    va_end(VaArgs);

    // msvcrt's vsnprintf reports a truncated message with -1 instead of the length that would have been needed:
    // keep what it wrote (at most the whole space) rather than drop the line
    if (n < 0 || n > BUFFER_SIZE_2048 - 64 - 1)
    {
        n = BUFFER_SIZE_2048 - 64 - 1;
        szBuffer[n] = '\0';
    }

    // Append file and line tag
    snprintf(szBuffer + n, BUFFER_SIZE_2048 - n, "     [%s:%d]\n", pszFile, nLine);

    OutputDebugStringA(szBuffer);

    // Debug builds also keep a log file, so the Grandparent / Writer / Flipper runs can be read without DebugView,
    // and echo every line to the console when the loader has one: --console builds, and --debug DLLs in a console host.
    fputs(szBuffer, stdout);
    fflush(stdout);
    {
        INT     fd = WlOpenDebugLog();

        if (fd != -1)
        {
            _write(fd, szBuffer, (UINT)strlen(szBuffer));
            _close(fd);
        }
    }
}

#else

VOID DbgWrite(LPCSTR pszFile, INT nLine, LPCSTR pszFmt, ...)
{
    (void)pszFile;
    (void)nLine;
    (void)pszFmt;
}

#endif
