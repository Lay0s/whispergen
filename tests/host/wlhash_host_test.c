// Copyright 2026 WhisperLoader contributors
// WhisperLoader - Licensed under the Apache License, Version 2.0
// https://github.com/Maldev-Academy/WhisperLoader

//
// Host (Linux / gcc) parity check for the API / name hashing in WhisperLoader/WlCrypto.c and for the string blobs a
// fresh whispergen build emitted (wl_hash_data.h, written by tests/test_whispergen.py): every algorithm must
// reproduce the generator's value for every API / module / tool name of the build. Prints
// "OK <algorithms> algorithms x <names> names" and exits non-zero on any failure.
//

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "WlCrypto.c"
#include "wl_hash_data.h"

static int g_Failures = 0;

static void Check(int bOk, const char *pszWhat)
{
    if (!bOk) g_Failures++;
    printf("[%s] %s\n", bOk ? "ok" : "FAIL", pszWhat);
}

static uint32_t HashAscii(uint32_t alg, const char *psz, uint32_t seed)
{
    uint16_t units[64];
    size_t   n = strlen(psz), i;

    for (i = 0; i < n; i++) units[i] = (uint8_t)psz[i];
    return WlHashUnits(alg, units, n, 0, seed);
}

int main(void)
{
    static const uint16_t upper[] = { 'N', 'T', 'C', 'L', 'O', 'S', 'E' };
    static const uint16_t lower[] = { 'n', 't', 'c', 'l', 'o', 's', 'e' };
    static const uint16_t uni[]   = { 0x00DC, 0x00FC };

    /* Published vectors (Bob Jenkins' one-at-a-time, djb2, RFC 9923 FNV-1a, CRC-32 check value) */
    Check(HashAscii(WL_HASH_JENKINS, "The quick brown fox jumps over the lazy dog", 0) == 0x519E91F5u, "jenkins one-at-a-time 'fox'");
    Check(HashAscii(WL_HASH_JENKINS, "a", 0) == 0xCA2E9442u && HashAscii(WL_HASH_JENKINS, "", 0) == 0, "jenkins 'a' / empty");
    Check(HashAscii(WL_HASH_DJB2, "hello", 0) == 261238937u && HashAscii(WL_HASH_DJB2, "", 0) == 5381u, "djb2 'hello' / empty");
    Check(HashAscii(WL_HASH_FNV1A, "", 0) == 0x811C9DC5u && HashAscii(WL_HASH_FNV1A, "a", 0) == 0xE40C292Cu &&
          HashAscii(WL_HASH_FNV1A, "foobar", 0) == 0xBF9CF968u, "fnv1a '' / 'a' / 'foobar' (RFC 9923)");
    Check(HashAscii(WL_HASH_CRC32B, "123456789", 0) == 0xCBF43926u, "crc32 check value");
    Check(HashAscii(WL_HASH_CRC32B, "NtClose", 0x10203040u) == (HashAscii(WL_HASH_CRC32B, "NtClose", 0) ^ 0x10203040u), "seed is XORed in last");
    Check(WlHashUnits(WL_HASH_DJB2, upper, 7, 1, 0) == WlHashUnits(WL_HASH_DJB2, lower, 7, 1, 0), "fold lowercases A-Z");
    Check(WlHashUnits(WL_HASH_DJB2, uni, 2, 1, 0) == WlHashUnits(WL_HASH_DJB2, uni, 2, 0, 0), "fold leaves non-ASCII alone");

    /* the generated build: C and Python agree for every algorithm and name */
    {
        uint32_t a;
        size_t   i;
        int      bAll = 1;

        for (a = 0; a < WL_T_ALGS; a++)
        {
            for (i = 0; i < WL_T_NAMES; i++)
            {
                const uint16_t *p = WL_T_UNITS + WL_T_OFFSETS[i];
                size_t          n = WL_T_OFFSETS[i + 1] - WL_T_OFFSETS[i];
                uint32_t        h = WlHashUnits(WL_T_IDS[a], p, n, WL_T_FOLD[i], 0);

                if (h != WL_T_EXPECTED[a][i])
                {
                    bAll = 0;
                    printf("       alg %lu name %lu: got %08lX expected %08lX\n", (unsigned long)a, (unsigned long)i,
                           (unsigned long)h, (unsigned long)WL_T_EXPECTED[a][i]);
                }
            }
        }
        Check(bAll, "WlHashUnits == generator for every algorithm x name");
    }

    /* hypervisor vendor strings are compared through CRC-32 of the 12 CPUID bytes */
    Check(WlCrc32b((const uint8_t *)"KVMKVMKVM\0\0\0", 12) == 0x908B7DE0u && WL_T_HV[0] == 0x908B7DE0u, "KVMKVMKVM vendor hash");
    Check(WlCrc32b((const uint8_t *)"VMwareVMware", 12) == 0x38A15341u && WL_T_HV[1] == 0x38A15341u, "VMwareVMware vendor hash");
    Check(WlCrc32b((const uint8_t *)"VBoxVBoxVBox", 12) == 0x1C3EA8BBu && WL_T_HV[2] == 0x1C3EA8BBu, "VBoxVBoxVBox vendor hash");
    Check(WlCrc32b((const uint8_t *)"XenVMMXenVMM", 12) == 0x767EB3ADu && WL_T_HV[3] == 0x767EB3ADu, "XenVMMXenVMM vendor hash");
    {
        int bAll = 1;

        for (size_t i = 0; i < sizeof(WL_T_HV) / sizeof(WL_T_HV[0]); i++)
            bAll &= (WlCrc32b(WL_T_HVSTR + 12 * i, 12) == WL_T_HV[i]);
        Check(bAll, "every WL_HV_VENDOR_HASHES entry is the CRC of its 12-byte string");
    }

    /* the masked VM vendor blob decodes to the NUL separated list */
    {
        uint8_t out[sizeof(WL_T_BLOB)];

        WlXorMask(out, WL_T_BLOB, sizeof(out), WL_T_MASK);
        Check(sizeof(WL_T_BLOB) == sizeof(WL_T_PLAIN) - 1 && memcmp(out, WL_T_PLAIN, sizeof(out)) == 0,
              "g_WlVmVendors ^ WL_STR_MASK == vendor list");
        Check(WlContainsI(out, sizeof(out), (const uint8_t *)"virtualbox", 10) == 1, "WlContainsI over the decoded list");
    }

    if (g_Failures)
    {
        printf("FAILED: %d check(s)\n", g_Failures);
        return 1;
    }
    printf("OK %d algorithms x %d names\n", WL_T_ALGS, WL_T_NAMES);
    return 0;
}
