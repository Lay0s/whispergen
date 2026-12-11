// Copyright 2026 MalDev Academy
// WhisperLoader - Licensed under the Apache License, Version 2.0 (the "License")
// https://github.com/Maldev-Academy/WhisperLoader

#include "Common.h"

//
// API hashing with a per-build algorithm (WL_HASH_ALG in Generated.h: CRC32b, DJB2 or FNV-1a, implemented in
// WlCrypto.c) and a per-build seed (WL_HASH_SEED) XORed into every value:
//
//   HashStringA / HashIStringA    export names as ANSI bytes (used by GetProcAddressH)
//   HashStringW / HashIStringW    module and image names as UTF-16 code units (GetModuleHandleH, selection rules)
//
// The case-insensitive variants fold ASCII 'A'-'Z' to lowercase before mixing.
//

UINT32 HashStringA(IN PCHAR pszString)
{
    UINT32  uHash   = WlHashInit(WL_HASH_ALG);
    SIZE_T  cbIndex = 0,
            cbLength = strlen(pszString);

    while (cbIndex != cbLength)
        uHash = WlHashUpdate(WL_HASH_ALG, uHash, (UINT32)(UCHAR)pszString[cbIndex++]);

    return WlHashFinal(WL_HASH_ALG, uHash, WL_HASH_SEED);
}


UINT32 HashIStringA(IN PCHAR pszString)
{
    UINT32  uHash   = WlHashInit(WL_HASH_ALG);
    SIZE_T  cbIndex = 0,
            cbLength = strlen(pszString);
    UCHAR   uChar   = 0;

    while (cbIndex != cbLength)
    {
        uChar = (UCHAR)pszString[cbIndex++];
        if (uChar >= 'A' && uChar <= 'Z')
            uChar += 0x20;
        uHash = WlHashUpdate(WL_HASH_ALG, uHash, uChar);
    }

    return WlHashFinal(WL_HASH_ALG, uHash, WL_HASH_SEED);
}


UINT32 HashStringW(IN PWCHAR pwszString)
{
    UINT32  uHash   = WlHashInit(WL_HASH_ALG);
    SIZE_T  cbIndex = 0,
            cbLength = wcslen(pwszString);

    while (cbIndex != cbLength)
        uHash = WlHashUpdate(WL_HASH_ALG, uHash, (UINT32)pwszString[cbIndex++]);

    return WlHashFinal(WL_HASH_ALG, uHash, WL_HASH_SEED);
}


UINT32 HashIStringW(IN PWCHAR pwszString)
{
    UINT32  uHash   = WlHashInit(WL_HASH_ALG);
    SIZE_T  cbIndex = 0,
            cbLength = wcslen(pwszString);
    WCHAR   wChar   = 0;

    while (cbIndex != cbLength)
    {
        wChar = pwszString[cbIndex++];
        if (wChar >= L'A' && wChar <= L'Z')
            wChar += 0x20;
        uHash = WlHashUpdate(WL_HASH_ALG, uHash, (UINT32)wChar);
    }

    return WlHashFinal(WL_HASH_ALG, uHash, WL_HASH_SEED);
}
