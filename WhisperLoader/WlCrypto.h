// Copyright 2026 WhisperLoader contributors
// WhisperLoader - Licensed under the Apache License, Version 2.0
// https://github.com/Maldev-Academy/WhisperLoader

#pragma once
#ifndef WL_CRYPTO_H
#define WL_CRYPTO_H

// Portable (no Windows headers) crypto helpers shared by the loader and the host self-test.

#include <stdint.h>
#include <stddef.h>

void     WlSecureZero(void *p, size_t n);                 // volatile byte loop, cannot be optimised away
void     WlAesInit(void);                                 // builds S-box / inverse S-box / Rcon at runtime (no tables in the binary); idempotent
int      WlAes256CbcEncrypt(uint8_t *dst, const uint8_t *src, size_t cb, const uint8_t key[32], const uint8_t iv[16]);   // 0 iff cb == 0 || cb % 16; dst may == src
int      WlAes256CbcDecrypt(uint8_t *dst, const uint8_t *src, size_t cb, const uint8_t key[32], const uint8_t iv[16]);   // dst may == src
void     WlSha256(uint8_t out[32], const uint8_t *a, size_t na, const uint8_t *b, size_t nb);  // SHA-256 of a || b (b may be NULL)
uint32_t WlCrc32b(const uint8_t *p, size_t n);            // CRC-32/ISO-HDLC, unseeded
size_t   WlBaseName16(const uint16_t *src, size_t cchSrc, uint16_t *dst, size_t cchDst);   // UTF-16 file name of a counted, NUL-free path; 0 = none or no room
// API / name hashing: alg = WL_HASH_CRC32B (1) | WL_HASH_DJB2 (2) | WL_HASH_FNV1A (3) | WL_HASH_JENKINS (4); seed XORed into the result
enum { WL_HASH_CRC32B = 1, WL_HASH_DJB2 = 2, WL_HASH_FNV1A = 3, WL_HASH_JENKINS = 4 };
uint32_t WlHashInit(uint32_t alg);
uint32_t WlHashUpdate(uint32_t alg, uint32_t h, uint32_t unit);
uint32_t WlHashFinal(uint32_t alg, uint32_t h, uint32_t seed);
uint32_t WlHashUnits(uint32_t alg, const uint16_t *units, size_t n, int fold, uint32_t seed);
void     WlUnmask(uint8_t out[32], const uint8_t *shares, const uint8_t *masks);   // out[i] = shares[i] ^ masks[i]
void     WlXorMask(uint8_t *dst, const uint8_t *src, size_t n, uint8_t m);       // dst[i] = src[i] ^ m (generated string blobs)
int      WlContainsI(const uint8_t *hay, size_t nh, const uint8_t *needle, size_t nn);  // ASCII case-insensitive substring, 1 = found
int      WlHexDecode(uint8_t *dst, size_t cbdst, const uint16_t *hex, size_t cch);        // UTF-16 hex chars -> bytes, -1 on bad input
int      WlHexDecodeA(uint8_t *dst, size_t cbdst, const char *hex, size_t cch);           // same for an ASCII string
void     WlHexEncode(uint16_t *dst, const uint8_t *src, size_t n);                        // lowercase, one uint16_t per char, no NUL
void     WlHexAppendU32(uint16_t **pp, uint32_t v);                                       // 8 lowercase hex chars, advances *pp

#endif // !WL_CRYPTO_H
