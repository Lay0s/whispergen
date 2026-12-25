// Copyright 2026 MalDev Academy
// WhisperLoader - Licensed under the Apache License, Version 2.0 (the "License")
// https://github.com/Maldev-Academy/WhisperLoader

#pragma once
#ifndef DEBUG_MACROS_H
#define DEBUG_MACROS_H

#include <windows.h>
#include <string.h>
#include "Generated.h"      // WL_DEBUG

#ifndef BUFFER_SIZE_2048
#define BUFFER_SIZE_2048        2048
#endif
#ifndef WL_DEBUG_LOG
#define WL_DEBUG_LOG              "WhisperLoader.log"   // --debug builds append every DBG line to this file, next to the loader
#define WL_DEBUG_LOG_W            L"WhisperLoader.log"
#endif

#ifndef GET_FILENAMEA
#define GET_FILENAMEA(PATHA)   (strrchr((PATHA), '\\') ? strrchr((PATHA), '\\') + 1 : (PATHA))
#endif

// ==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==

#ifdef __cplusplus
extern "C" {
#endif

    // format(printf, 3, 4): the compiler type-checks every DBG() call against its format string. Only standard
    // C99 conversions belong in those strings (%ls, %llX): Visual Studio's %ws / %I64X are printed verbatim by
    // the mingw runtime, which shifts every later argument out of place.
#if defined(__GNUC__)
    VOID DbgWrite(LPCSTR pszFile, INT nLine, LPCSTR pszFmt, ...) __attribute__((format(printf, 3, 4)));
#else
    VOID DbgWrite(LPCSTR pszFile, INT nLine, LPCSTR pszFmt, ...);
#endif

#ifdef __cplusplus
}
#endif

// ==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==-==

// Debug output only when the project was generated with --debug: a build made without it logs nothing, whatever
// the compiler's own Debug configuration says
#if WL_DEBUG
#define DBG(fmt, ...)       DbgWrite(GET_FILENAMEA(__FILE__), __LINE__, fmt, ##__VA_ARGS__)
#else
#define DBG(fmt, ...)       ((void)0)
#endif


#endif // !DEBUG_MACROS_H
