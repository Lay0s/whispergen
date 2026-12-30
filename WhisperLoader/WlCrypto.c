// Copyright 2026 WhisperLoader contributors
// WhisperLoader - Licensed under the Apache License, Version 2.0
// https://github.com/Maldev-Academy/WhisperLoader

#include "WlCrypto.h"
#include <string.h>

// =====================================================================================================================
// Secure zero

void WlSecureZero(void *p, size_t n)
{
    volatile uint8_t *b = (volatile uint8_t *)p;
    while (n--) *b++ = 0;
}

void WlUnmask(uint8_t out[32], const uint8_t *shares, const uint8_t *masks)
{
    // The volatile read stops /GL + LTCG from folding shares ^ masks at compile time (that would embed the key in clear)
    size_t i;
    for (i = 0; i < 32; i++)
        out[i] = shares[i] ^ *(const volatile uint8_t *)&masks[i];
}

void WlXorMask(uint8_t *dst, const uint8_t *src, size_t n, uint8_t m)
{
    size_t i;
    for (i = 0; i < n; i++)
        dst[i] = src[i] ^ m;
}

// =====================================================================================================================
// AES-256 (FIPS-197). S-box, inverse S-box and Rcon are derived at runtime so no table lands in the binary.

static uint8_t g_Sbox[256], g_InvSbox[256], g_Rcon[11];
static int     g_AesReady;

static uint8_t WlXtime(uint8_t x)
{
    return (uint8_t)((x << 1) ^ ((x >> 7) * 0x1B));
}

static uint8_t WlGfMul(uint8_t a, uint8_t b)
{
    uint8_t p = 0;
    while (b)
    {
        if (b & 1) p ^= a;
        a = WlXtime(a);
        b >>= 1;
    }
    return p;
}

static uint8_t WlRotl8(uint8_t x, int n)
{
    return (uint8_t)((x << n) | (x >> (8 - n)));
}

void WlAesInit(void)
{
    int x, y, i;

    if (g_AesReady) return;

    g_Sbox[0]     = 0x63;
    g_InvSbox[0x63] = 0;

    // s = inv ^ rotl(inv,1) ^ rotl(inv,2) ^ rotl(inv,3) ^ rotl(inv,4) ^ 0x63, inv found by brute-force GF(2^8) inverse
    for (x = 1; x < 256; x++)
    {
        uint8_t inv = 0, s;

        for (y = 1; y < 256; y++)
        {
            if (WlGfMul((uint8_t)x, (uint8_t)y) == 1) { inv = (uint8_t)y; break; }
        }

        s = (uint8_t)(inv ^ WlRotl8(inv, 1) ^ WlRotl8(inv, 2) ^ WlRotl8(inv, 3) ^ WlRotl8(inv, 4) ^ 0x63);
        g_Sbox[x]     = s;
        g_InvSbox[s]  = (uint8_t)x;
    }

    g_Rcon[0] = 0x00;
    g_Rcon[1] = 0x01;
    for (i = 2; i < 11; i++) g_Rcon[i] = WlXtime(g_Rcon[i - 1]);

    g_AesReady = 1;
}

// Key expansion, Nk = 8, Nr = 14 -> 60 words stored as 240 bytes (word byte 0 first)
static void WlExpandKey(const uint8_t key[32], uint8_t rk[240])
{
    int i, j;

    memcpy(rk, key, 32);

    for (i = 8; i < 60; i++)
    {
        uint8_t t[4], tmp;

        memcpy(t, rk + (i - 1) * 4, 4);

        if (i % 8 == 0)
        {
            tmp = t[0];
            t[0] = (uint8_t)(g_Sbox[t[1]] ^ g_Rcon[i / 8]);
            t[1] = g_Sbox[t[2]];
            t[2] = g_Sbox[t[3]];
            t[3] = g_Sbox[tmp];
        }
        else if (i % 8 == 4)
        {
            for (j = 0; j < 4; j++) t[j] = g_Sbox[t[j]];
        }

        for (j = 0; j < 4; j++) rk[i * 4 + j] = rk[(i - 8) * 4 + j] ^ t[j];
        WlSecureZero(t, sizeof t);                           // a word of key material
    }
}

// State is column-major: s[row + 4 * col]
static void WlEncryptBlock(uint8_t s[16], const uint8_t rk[240])
{
    int r, c, i;

    for (i = 0; i < 16; i++) s[i] ^= rk[i];

    for (r = 1; r <= 14; r++)
    {
        uint8_t t[16];

        for (i = 0; i < 16; i++) s[i] = g_Sbox[s[i]];

        // ShiftRows: row i rotates left by i
        for (c = 0; c < 4; c++)
            for (i = 0; i < 4; i++)
                t[i + 4 * c] = s[i + 4 * ((c + i) & 3)];

        if (r != 14)
        {
            // MixColumns
            for (c = 0; c < 4; c++)
            {
                uint8_t a0 = t[4 * c], a1 = t[4 * c + 1], a2 = t[4 * c + 2], a3 = t[4 * c + 3];

                t[4 * c]     = (uint8_t)(WlXtime(a0) ^ (WlXtime(a1) ^ a1) ^ a2 ^ a3);
                t[4 * c + 1] = (uint8_t)(a0 ^ WlXtime(a1) ^ (WlXtime(a2) ^ a2) ^ a3);
                t[4 * c + 2] = (uint8_t)(a0 ^ a1 ^ WlXtime(a2) ^ (WlXtime(a3) ^ a3));
                t[4 * c + 3] = (uint8_t)((WlXtime(a0) ^ a0) ^ a1 ^ a2 ^ WlXtime(a3));
            }
        }

        for (i = 0; i < 16; i++) s[i] = t[i] ^ rk[16 * r + i];
    }
}

static void WlDecryptBlock(uint8_t s[16], const uint8_t rk[240])
{
    int r, c, i;

    for (i = 0; i < 16; i++) s[i] ^= rk[14 * 16 + i];

    for (r = 13; r >= 0; r--)
    {
        uint8_t t[16];

        // InvShiftRows: row i rotates right by i
        for (c = 0; c < 4; c++)
            for (i = 0; i < 4; i++)
                t[i + 4 * c] = s[i + 4 * ((c - i + 4) & 3)];

        for (i = 0; i < 16; i++) t[i] = g_InvSbox[t[i]];
        for (i = 0; i < 16; i++) t[i] ^= rk[16 * r + i];

        if (r != 0)
        {
            // InvMixColumns
            for (c = 0; c < 4; c++)
            {
                uint8_t a0 = t[4 * c], a1 = t[4 * c + 1], a2 = t[4 * c + 2], a3 = t[4 * c + 3];

                t[4 * c]     = (uint8_t)(WlGfMul(a0, 14) ^ WlGfMul(a1, 11) ^ WlGfMul(a2, 13) ^ WlGfMul(a3, 9));
                t[4 * c + 1] = (uint8_t)(WlGfMul(a0, 9)  ^ WlGfMul(a1, 14) ^ WlGfMul(a2, 11) ^ WlGfMul(a3, 13));
                t[4 * c + 2] = (uint8_t)(WlGfMul(a0, 13) ^ WlGfMul(a1, 9)  ^ WlGfMul(a2, 14) ^ WlGfMul(a3, 11));
                t[4 * c + 3] = (uint8_t)(WlGfMul(a0, 11) ^ WlGfMul(a1, 13) ^ WlGfMul(a2, 9)  ^ WlGfMul(a3, 14));
            }
        }

        memcpy(s, t, 16);
    }
}

int WlAes256CbcEncrypt(uint8_t *dst, const uint8_t *src, size_t cb, const uint8_t key[32], const uint8_t iv[16])
{
    uint8_t rk[240], prev[16], out[16];
    size_t  i, j;

    if (cb == 0 || (cb & 15)) return 0;
    if (!g_AesReady) WlAesInit();

    WlExpandKey(key, rk);
    memcpy(prev, iv, 16);

    for (i = 0; i < cb; i += 16)
    {
        for (j = 0; j < 16; j++) out[j] = src[i + j] ^ prev[j];
        WlEncryptBlock(out, rk);
        memcpy(prev, out, 16);
        memcpy(dst + i, out, 16);
    }

    WlSecureZero(rk, sizeof(rk));
    return 1;
}

int WlAes256CbcDecrypt(uint8_t *dst, const uint8_t *src, size_t cb, const uint8_t key[32], const uint8_t iv[16])
{
    uint8_t rk[240], prev[16], cur[16];
    size_t  i, j;

    if (cb == 0 || (cb & 15)) return 0;
    if (!g_AesReady) WlAesInit();

    WlExpandKey(key, rk);
    memcpy(prev, iv, 16);

    for (i = 0; i < cb; i += 16)
    {
        memcpy(cur, src + i, 16);              // keep the cipher block (dst may alias src)
        memcpy(dst + i, cur, 16);
        WlDecryptBlock(dst + i, rk);
        for (j = 0; j < 16; j++) dst[i + j] ^= prev[j];
        memcpy(prev, cur, 16);
    }

    WlSecureZero(rk, sizeof(rk));
    return 1;
}

// =====================================================================================================================
// SHA-256 (FIPS 180-4). The round constants are the only literal table in this file.

static const uint32_t g_K[64] =
{
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

static uint32_t WlRor(uint32_t x, int n)
{
    return (x >> n) | (x << (32 - n));
}

typedef struct _WL_SHA256
{
    uint32_t h[8];
    uint8_t  buf[64];
    size_t   len;
    uint64_t total;
} WL_SHA256;

// The part of a counted UTF-16 path after the last separator, NUL terminated in dst: the whole string when it
// has none. Returns its length, 0 when there is none (empty, or a trailing separator) or it does not fit.
size_t WlBaseName16(const uint16_t *src, size_t cchSrc, uint16_t *dst, size_t cchDst)
{
    size_t u, cchBase;

    if (!src || !dst || !cchSrc || !cchDst)
        return 0;

    for (u = cchSrc; u > 0 && src[u - 1] != 0x5C; u--);    // 0x5C = '\\'
    cchBase = cchSrc - u;

    if (!cchBase || cchBase >= cchDst)
        return 0;

    memcpy(dst, src + u, cchBase * sizeof(*dst));
    dst[cchBase] = 0;
    return cchBase;
}

static void WlSha256Block(WL_SHA256 *c, const uint8_t *p)
{
    uint32_t w[64], a, b, cc, d, e, f, g, hh, t1, t2;
    int      i;

    for (i = 0; i < 16; i++)
        w[i] = ((uint32_t)p[4 * i] << 24) | ((uint32_t)p[4 * i + 1] << 16) | ((uint32_t)p[4 * i + 2] << 8) | p[4 * i + 3];
    for (; i < 64; i++)
    {
        uint32_t s0 = WlRor(w[i - 15], 7) ^ WlRor(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = WlRor(w[i - 2], 17) ^ WlRor(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    a = c->h[0]; b = c->h[1]; cc = c->h[2]; d = c->h[3]; e = c->h[4]; f = c->h[5]; g = c->h[6]; hh = c->h[7];

    for (i = 0; i < 64; i++)
    {
        uint32_t S1 = WlRor(e, 6) ^ WlRor(e, 11) ^ WlRor(e, 25);
        uint32_t ch = (e & f) ^ (~e & g);
        uint32_t S0 = WlRor(a, 2) ^ WlRor(a, 13) ^ WlRor(a, 22);
        uint32_t mj = (a & b) ^ (a & cc) ^ (b & cc);

        t1 = hh + S1 + ch + g_K[i] + w[i];
        t2 = S0 + mj;
        hh = g; g = f; f = e; e = d + t1; d = cc; cc = b; b = a; a = t1 + t2;
    }

    c->h[0] += a; c->h[1] += b; c->h[2] += cc; c->h[3] += d;
    c->h[4] += e; c->h[5] += f; c->h[6] += g; c->h[7] += hh;
    WlSecureZero(w, sizeof w);                               // the first 16 words are the hashed input: key material
}

static void WlSha256Update(WL_SHA256 *c, const uint8_t *p, size_t n)
{
    c->total += n;
    while (n)
    {
        size_t take = 64 - c->len < n ? 64 - c->len : n;

        memcpy(c->buf + c->len, p, take);
        c->len += take;
        p      += take;
        n      -= take;
        if (c->len == 64) { WlSha256Block(c, c->buf); c->len = 0; }
    }
}

static void WlSha256Final(WL_SHA256 *c, uint8_t out[32])
{
    uint64_t bits = c->total * 8;
    uint8_t  pad  = 0x80;
    int      i;

    WlSha256Update(c, &pad, 1);
    pad = 0;
    while (c->len != 56) WlSha256Update(c, &pad, 1);
    for (i = 7; i >= 0; i--) { pad = (uint8_t)(bits >> (8 * i)); WlSha256Update(c, &pad, 1); }

    for (i = 0; i < 8; i++)
    {
        out[4 * i]     = (uint8_t)(c->h[i] >> 24);
        out[4 * i + 1] = (uint8_t)(c->h[i] >> 16);
        out[4 * i + 2] = (uint8_t)(c->h[i] >> 8);
        out[4 * i + 3] = (uint8_t)(c->h[i]);
    }
}

void WlSha256(uint8_t out[32], const uint8_t *a, size_t na, const uint8_t *b, size_t nb)
{
    WL_SHA256 c;

    c.h[0] = 0x6a09e667; c.h[1] = 0xbb67ae85; c.h[2] = 0x3c6ef372; c.h[3] = 0xa54ff53a;
    c.h[4] = 0x510e527f; c.h[5] = 0x9b05688c; c.h[6] = 0x1f83d9ab; c.h[7] = 0x5be0cd19;
    c.len = 0;
    c.total = 0;

    if (na) WlSha256Update(&c, a, na);
    if (b && nb) WlSha256Update(&c, b, nb);
    WlSha256Final(&c, out);
    WlSecureZero(&c, sizeof(c));
}

// =====================================================================================================================
// API / name hashing. The algorithm is a per-build choice (WL_HASH_ALG = WL_HASH_CRC32B | WL_HASH_DJB2 | WL_HASH_FNV1A |
// WL_HASH_JENKINS) and WL_HASH_SEED is XORed into the final value, so the same name hashes differently in every build.

uint32_t WlHashInit(uint32_t alg)
{
    if (alg == WL_HASH_DJB2) return 5381;
    if (alg == WL_HASH_FNV1A) return 2166136261u;
    if (alg == WL_HASH_JENKINS) return 0;
    return 0xFFFFFFFF;
}

uint32_t WlHashUpdate(uint32_t alg, uint32_t h, uint32_t unit)
{
    int i;

    if (alg == WL_HASH_DJB2) return h * 33u + unit;
    if (alg == WL_HASH_FNV1A) return (h ^ unit) * 16777619u;
    if (alg == WL_HASH_JENKINS)                                     // one-at-a-time mixing step
    {
        h += unit;
        h += h << 10;
        return h ^ (h >> 6);
    }

    h ^= unit;
    for (i = 0; i < 8; i++)
        h = (h >> 1) ^ (0xEDB88320 & (0 - (h & 1)));
    return h;
}

uint32_t WlHashFinal(uint32_t alg, uint32_t h, uint32_t seed)
{
    if (alg == WL_HASH_JENKINS)                                     // one-at-a-time final avalanche
    {
        h += h << 3;
        h ^= h >> 11;
        h += h << 15;
        return h ^ seed;
    }
    return (alg == WL_HASH_CRC32B ? ~h : h) ^ seed;
}


// Hash n UTF-16 code units (or bytes, one per unit); fold lowercases ASCII 'A'-'Z' first (case-insensitive lookups)
uint32_t WlHashUnits(uint32_t alg, const uint16_t *units, size_t n, int fold, uint32_t seed)
{
    uint32_t h = WlHashInit(alg);
    size_t   i;

    for (i = 0; i < n; i++)
    {
        uint32_t u = units[i];

        if (fold && u >= 'A' && u <= 'Z') u += 0x20;
        h = WlHashUpdate(alg, h, u);
    }

    return WlHashFinal(alg, h, seed);
}

// =====================================================================================================================
// CRC-32/ISO-HDLC over raw bytes (payload checksum; matches Crc32bHasher.crc32b)

uint32_t WlCrc32b(const uint8_t *p, size_t n)
{
    uint32_t h = 0xFFFFFFFF;
    size_t   i;
    int      j;

    for (i = 0; i < n; i++)
    {
        h ^= p[i];
        for (j = 0; j < 8; j++)
            h = (h >> 1) ^ (0xEDB88320 & (0 - (h & 1)));
    }

    return ~h;
}

// =====================================================================================================================
// ASCII / hex helpers

static uint8_t WlLower(uint8_t c)
{
    return (c >= 'A' && c <= 'Z') ? (uint8_t)(c + 0x20) : c;
}

int WlContainsI(const uint8_t *hay, size_t nh, const uint8_t *needle, size_t nn)
{
    size_t i, j;

    if (nn == 0) return 1;
    if (nn > nh) return 0;

    for (i = 0; i + nn <= nh; i++)
    {
        for (j = 0; j < nn && WlLower(hay[i + j]) == WlLower(needle[j]); j++);
        if (j == nn) return 1;
    }

    return 0;
}

static int WlHexVal(uint16_t c)
{
    if (c >= '0' && c <= '9') return (int)(c - '0');
    if (c >= 'a' && c <= 'f') return (int)(c - 'a') + 10;
    if (c >= 'A' && c <= 'F') return (int)(c - 'A') + 10;
    return -1;
}

int WlHexDecode(uint8_t *dst, size_t cbdst, const uint16_t *hex, size_t cch)
{
    size_t i;

    if (cch & 1) return -1;
    if (cch / 2 > cbdst) return -1;

    for (i = 0; i < cch; i += 2)
    {
        int hi = WlHexVal(hex[i]), lo = WlHexVal(hex[i + 1]);

        if (hi < 0 || lo < 0) return -1;
        dst[i / 2] = (uint8_t)((hi << 4) | lo);
    }

    return (int)(cch / 2);
}

int WlHexDecodeA(uint8_t *dst, size_t cbdst, const char *hex, size_t cch)
{
    size_t i;

    if (cch & 1) return -1;
    if (cch / 2 > cbdst) return -1;

    for (i = 0; i < cch; i += 2)
    {
        int hi = WlHexVal((uint16_t)(unsigned char)hex[i]), lo = WlHexVal((uint16_t)(unsigned char)hex[i + 1]);

        if (hi < 0 || lo < 0) return -1;
        dst[i / 2] = (uint8_t)((hi << 4) | lo);
    }

    return (int)(cch / 2);
}

void WlHexEncode(uint16_t *dst, const uint8_t *src, size_t n)
{
    static const char szDigits[] = "0123456789abcdef";
    size_t i;

    for (i = 0; i < n; i++)
    {
        dst[2 * i]     = (uint16_t)szDigits[src[i] >> 4];
        dst[2 * i + 1] = (uint16_t)szDigits[src[i] & 0x0F];
    }
}

void WlHexAppendU32(uint16_t **pp, uint32_t v)
{
    uint8_t b[4] = { (uint8_t)(v >> 24), (uint8_t)(v >> 16), (uint8_t)(v >> 8), (uint8_t)v };

    WlHexEncode(*pp, b, 4);
    *pp += 8;
}

// =====================================================================================================================
// mingw-w64 CRT: the runtime pseudo-relocation fix-up (libmingw32 pseudo-reloc.o) is the CRT's only VirtualProtect
// user. A single-module loader carries no pseudo relocations, so an empty body here keeps that import out of the
// import table (MSVC builds do not have the symbol at all).

#if defined(__GNUC__) && defined(_WIN32)
void _pei386_runtime_relocator(void);
void _pei386_runtime_relocator(void) {}
#endif
