// Copyright 2026 MalDev Academy
// WhisperLoader - Licensed under the Apache License, Version 2.0
// https://github.com/Maldev-Academy/WhisperLoader

#include "Common.h"            // the PEB process parameters locate the log file (DbgMacros.h comes with it)

#if defined(_DEBUG) || WL_DEBUG
#include <stdio.h>
#include <stdlib.h>
#include <fcntl.h>
#include <io.h>
#include <sys/stat.h>
#include <wchar.h>

// Copy a counted UTF-16 string into a NUL-terminated buffer; FALSE when it does not fit.
static BOOL WlCopyW(OUT PWSTR pwszDst, IN ULONG cchDst, IN PCWSTR pwszSrc, IN USHORT cchSrc)
{
    if (!cchDst || !pwszSrc || cchSrc >= cchDst)
        return FALSE;

    memcpy(pwszDst, pwszSrc, cchSrc * sizeof(WCHAR));
    pwszDst[cchSrc] = L'\0';
    return TRUE;
}

//
// Where the log lives: next to the loader's own image, independent of the working directory ("Run as
// administrator" starts in System32). The EXE takes its directory from ImagePathName; the DLL form takes the
// directory of the DLL named on the host's command line, anchored at the current directory when it is relative.
// FALSE: the caller falls back to the working directory, then to %TEMP%.
//
static BOOL WlDebugLogPath(OUT PWSTR pwszLog, IN ULONG cchLog)
{
    PRTL_USER_PROCESS_PARAMETERS  pParams           = NtCurrentPeb()->ProcessParameters;
    WCHAR                         wzImage[MAX_PATH] = { 0 };
    PWSTR                         pwszEnd           = NULL;

    if (!pParams || !cchLog)
        return FALSE;

#if WL_IS_DLL
    {
        // "<host>.exe" "<dir>\name.dll,Export" [argument]: the DLL is the token that ends in ".dll"
        PCWSTR  pwszCmd    = pParams->CommandLine.Buffer;
        USHORT  cchCmd     = pParams->CommandLine.Length / sizeof(WCHAR);
        USHORT  cch        = 0;
        USHORT  i          = 0;
        USHORT  cchStart   = 0;
        USHORT  cchDll     = 0;
        BOOL    bFound     = FALSE;
        BOOL    bAbsolute  = FALSE;

        for (i = 0; pwszCmd && i + 4 <= cchCmd; i++)
        {
            if ((pwszCmd[i] | 0x20) == L'.' && (pwszCmd[i + 1] | 0x20) == L'd' &&
                (pwszCmd[i + 2] | 0x20) == L'l' && (pwszCmd[i + 3] | 0x20) == L'l')
            {
                bFound = TRUE;
                break;
            }
        }

        if (!bFound)
            return FALSE;

        cchDll = (USHORT)(i + 4);
        for (cchStart = i; cchStart > 0 && pwszCmd[cchStart - 1] != L'"' && pwszCmd[cchStart - 1] != L' '; cchStart--);
        cchDll = (USHORT)(cchDll - cchStart);

        for (i = 0; i < cchDll; i++)
        {
            if (pwszCmd[cchStart + i] == L':')
            {
                bAbsolute = TRUE;
                break;
            }
        }

        // A relative DLL path means "relative to the current directory"
        if (!bAbsolute &&
            !WlCopyW(wzImage, ARRAYSIZE(wzImage), pParams->CurrentDirectory.DosPath.Buffer,
                     pParams->CurrentDirectory.DosPath.Length / sizeof(WCHAR)))
        {
            return FALSE;
        }

        cch = (USHORT)wcslen(wzImage);
        if (cch && cch + 1 + cchDll >= ARRAYSIZE(wzImage))
            return FALSE;

        if (cch)
            wzImage[cch++] = L'\\';

        if (!WlCopyW(wzImage + cch, (ULONG)(ARRAYSIZE(wzImage) - cch), pwszCmd + cchStart, cchDll))
            return FALSE;
    }
#else
    if (!WlCopyW(wzImage, ARRAYSIZE(wzImage), pParams->ImagePathName.Buffer, pParams->ImagePathName.Length / sizeof(WCHAR)))
        return FALSE;
#endif

    pwszEnd = wcsrchr(wzImage, L'\\');
    if (!pwszEnd)
        return FALSE;

    *pwszEnd = L'\0';

#if defined(_MSC_VER)
#pragma warning(suppress: 4996)                           // _snwprintf: CRT-only formatting
#endif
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
#if defined(_MSC_VER)
#pragma warning(suppress: 4996)                           // _snwprintf: CRT-only formatting
#endif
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

    // Formatting failed
    if (n < 0)
        return;

    // Message was truncated: clamp to what vsnprintf wrote (it returns the length that would have been needed)
    if (n > BUFFER_SIZE_2048 - 64 - 1)
        n = BUFFER_SIZE_2048 - 64 - 1;

    // Append file and line tag
    snprintf(szBuffer + n, BUFFER_SIZE_2048 - n, "     [%s:%d]\n", pszFile, nLine);

    OutputDebugStringA(szBuffer);

    // Debug builds also keep a log file, so the Grandparent / Writer / Flipper runs can be read without DebugView,
    // and echo every line to the console the loader was started from.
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
