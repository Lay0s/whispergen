// Copyright 2026 WhisperLoader contributors
// WhisperLoader - Licensed under the Apache License, Version 2.0
// https://github.com/Maldev-Academy/WhisperLoader

//
// Host (Linux / gcc) self-check for WhisperLoader/WlCrypto.c: FIPS-197 / SP 800-38A / FIPS 180-4 known answers,
// helper round-trips and a decrypt of the arrays a fresh whispergen build emitted (wl_test_data.h, written by
// tests/test_whispergen.py). Prints "OK <sha256 of the decrypted payload>" and exits non-zero on any failure.
//

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "WlCrypto.c"
#include "wl_test_data.h"

static int g_Failures = 0;

static void Unhex(const char *pszHex, uint8_t *pOut, size_t n)
{
    for (size_t i = 0; i < n; i++) (void)sscanf(pszHex + 2 * i, "%2hhx", &pOut[i]);
}

static void ToHex(const uint8_t *p, size_t n, char *pszOut)
{
    for (size_t i = 0; i < n; i++) sprintf(pszOut + 2 * i, "%02x", p[i]);
    pszOut[2 * n] = '\0';
}

static void Check(int bOk, const char *pszWhat)
{
    if (!bOk) g_Failures++;
    printf("[%s] %s\n", bOk ? "ok" : "FAIL", pszWhat);
}

static void CheckHex(const uint8_t *p, size_t n, const char *pszExpected, const char *pszWhat)
{
    char szHex[2 * n + 1];

    ToHex(p, n, szHex);
    Check(strcmp(szHex, pszExpected) == 0, pszWhat);
    if (strcmp(szHex, pszExpected) != 0) printf("       got %s expected %s\n", szHex, pszExpected);
}

int main(void)
{
    uint8_t key[32], iv[16], blk[16], pt[32], out[64], sha[32], buf[64];

    /* AES-256 single block, FIPS-197 C.3 (CBC with a zero IV on one block) */
    Unhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", key, 32);
    memset(iv, 0, 16);
    Unhex("00112233445566778899aabbccddeeff", blk, 16);
    Check(WlAes256CbcEncrypt(out, blk, 16, key, iv) == 1, "AES-256-CBC encrypt accepts one block");
    CheckHex(out, 16, "8ea2b7ca516745bfeafc49904b496089", "AES-256 block KAT (FIPS-197 C.3)");
    (void)WlAes256CbcDecrypt(out, out, 16, key, iv);
    CheckHex(out, 16, "00112233445566778899aabbccddeeff", "AES-256-CBC in-place decrypt round-trip");

    /* AES-256-CBC, SP 800-38A F.2.5 (two blocks) */
    Unhex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4", key, 32);
    Unhex("000102030405060708090a0b0c0d0e0f", iv, 16);
    Unhex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51", pt, 32);
    (void)WlAes256CbcEncrypt(out, pt, 32, key, iv);
    CheckHex(out, 32, "f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d", "AES-256-CBC KAT (SP 800-38A F.2.5)");
    (void)WlAes256CbcDecrypt(out, out, 32, key, iv);
    Check(memcmp(out, pt, 32) == 0, "AES-256-CBC decrypt round-trip");
    Check(WlAes256CbcEncrypt(out, pt, 15, key, iv) == 0 && WlAes256CbcDecrypt(out, pt, 0, key, iv) == 0, "CBC rejects non-block lengths");

    /* SHA-256, FIPS 180-4 */
    WlSha256(sha, (const uint8_t *)"abc", 3, NULL, 0);
    CheckHex(sha, 32, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", "SHA-256(abc)");
    WlSha256(sha, NULL, 0, NULL, 0);
    CheckHex(sha, 32, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "SHA-256(empty)");
    WlSha256(sha, (const uint8_t *)"a", 1, (const uint8_t *)"bc", 2);
    CheckHex(sha, 32, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", "SHA-256 two-part == one-part");
    {
        uint8_t big[1000];
        memset(big, 'a', sizeof(big));
        WlSha256(sha, big, 600, big + 600, 400);
        CheckHex(sha, 32, "41edece42d63e8d9bf515a9ba6932e1c20cbc9f5a5d134645adb5db1b9737ea3", "SHA-256 multi-block two-part (1000 x 'a')");
    }

    /* CRC-32/ISO-HDLC */
    Check(WlCrc32b((const uint8_t *)"123456789", 9) == 0xCBF43926u, "WlCrc32b check value");

    /* masking */
    for (int i = 0; i < 32; i++) { key[i] = (uint8_t)(i * 3); iv[i & 15] = (uint8_t)(i * 7); }
    memcpy(buf, key, 32);
    for (int i = 0; i < 16; i++) buf[16 + i] = iv[i] ^ 0x5A;
    WlUnmask(out, key, buf);
    for (int i = 0; i < 32; i++) buf[i] = (uint8_t)(key[i] ^ buf[i]);
    Check(memcmp(out, buf, 32) == 0, "WlUnmask xor");

    /* ASCII / hex helpers */
    {
        static const uint8_t hay[] = "This is a VMware, Inc. box";
        uint16_t w[16] = { '0', 'A', 'f', 'F', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'B', 'c' };
        uint16_t enc[16];
        uint8_t  d[8];
        char     a[64];

        Check(WlContainsI(hay, sizeof(hay) - 1, (const uint8_t *)"vmware", 6) == 1, "WlContainsI finds case-insensitively");
        Check(WlContainsI(hay, 5, (const uint8_t *)"vmware", 6) == 0 && WlContainsI(hay, sizeof(hay) - 1, (const uint8_t *)"xen", 3) == 0, "WlContainsI misses");
        Check(WlHexDecode(d, sizeof(d), w, 16) == 8, "WlHexDecode length");
        CheckHex(d, 8, "0aff123456789abc", "WlHexDecode value");
        Check(WlHexDecodeA(d, sizeof(d), "deadBEEF01234567", 16) == 8, "WlHexDecodeA length");
        CheckHex(d, 8, "deadbeef01234567", "WlHexDecodeA value");
        Check(WlHexDecode(d, 8, w, 15) == -1 && WlHexDecode(d, 3, w, 16) == -1 && WlHexDecodeA(d, 8, "0g", 2) == -1, "hex decode rejects odd / overflow / non-hex");
        WlHexEncode(enc, d, 8);
        for (int i = 0; i < 16; i++) a[i] = (char)enc[i];
        a[16] = '\0';
        Check(strcmp(a, "deadbeef01234567") == 0, "WlHexEncode round-trip");
        {
            static const uint16_t wszPrefix[] = { '\\', '?', '?', '\\', 'p', 'i', 'p', 'e', '\\' };
            uint16_t  pipe[32];
            uint16_t *p = pipe + 9;

            memcpy(pipe, wszPrefix, sizeof(wszPrefix));
            WlHexAppendU32(&p, 0xDEADBEEF);
            WlHexAppendU32(&p, 0x01234567);
            *p = 0;
            for (int i = 0; i < 25; i++) a[i] = (char)pipe[i];
            a[25] = '\0';
            Check(strcmp(a, "\\??\\pipe\\deadbeef01234567") == 0, "WlHexAppendU32");
        }
    }

    /* WlBaseName16: the file name of a counted, NUL-free UTF-16 path */
    {
        static const uint16_t wszPlain[] = { 's', 'i', 'h', 'o', 's', 't', '.', 'e', 'x', 'e' };
        static const uint16_t wszPath[] = { '\\', 'D', 'e', 'v', 'i', 'c', 'e', '\\', 'H', 'a', 'r', 'd', 'd', 'i', 's', 'k', 'V', 'o', 'l', 'u', 'm', 'e', '3',
                                            '\\', 'e', 'x', 'p', 'l', 'o', 'r', 'e', 'r', '.', 'e', 'x', 'e' };
        static const uint16_t wszTrail[] = { 'a', 'b', '\\' };
        uint16_t wszOut[16];

        Check(WlBaseName16(wszPlain, 10, wszOut, 16) == 10 && memcmp(wszOut, wszPlain, 10 * sizeof(uint16_t)) == 0 && wszOut[10] == 0,
              "WlBaseName16: a name without a separator is the whole name");
        Check(WlBaseName16(wszPath, sizeof(wszPath) / sizeof(wszPath[0]), wszOut, 16) == 12 &&
                  memcmp(wszOut, wszPath + sizeof(wszPath) / sizeof(wszPath[0]) - 12, 12 * sizeof(uint16_t)) == 0 && wszOut[12] == 0,
              "WlBaseName16: the part after the last separator");
        Check(WlBaseName16(wszTrail, 3, wszOut, 16) == 0, "WlBaseName16: a trailing separator leaves no name");
        Check(WlBaseName16(wszPlain, 10, wszOut, 10) == 0, "WlBaseName16: no room for the terminator");
        Check(WlBaseName16(wszPlain, 10, wszOut, 11) == 10, "WlBaseName16: exactly fitting");
        Check(WlBaseName16(NULL, 10, wszOut, 16) == 0 && WlBaseName16(wszPlain, 0, wszOut, 16) == 0, "WlBaseName16: nothing given");
    }

    /* the generated build: decrypt, checksum, digest */
    {
        uint8_t *pPlain = (uint8_t *)malloc(sizeof(WL_T_ENC));
        char    szSha[65];

        Check(pPlain != NULL, "malloc");
        (void)WlAes256CbcDecrypt(pPlain, WL_T_ENC, sizeof(WL_T_ENC), WL_T_KEY, WL_T_IV);
        Check(WlCrc32b(pPlain, WL_T_LEN) == WL_T_CRC, "generated payload CRC32b");
        WlSha256(sha, pPlain, WL_T_LEN, NULL, 0);
        ToHex(sha, 32, szSha);
        Check(strcmp(szSha, WL_T_SHA256) == 0, "generated payload SHA-256");
        WlSecureZero(pPlain, sizeof(WL_T_ENC));
        int bZero = 1;
        for (size_t i = 0; i < sizeof(WL_T_ENC); i++) bZero &= (pPlain[i] == 0);
        Check(bZero, "WlSecureZero");
        free(pPlain);
    }

    if (g_Failures)
    {
        printf("FAILED: %d check(s)\n", g_Failures);
        return 1;
    }

    {
        /* digest of the generated payload, recomputed here so it can be reported outside the block above */
        char szSha[65];

        ToHex(sha, 32, szSha);
        printf("OK %s\n", szSha);
    }
    return 0;
}
