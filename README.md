# whispergen

```text
██╗    ██╗██╗  ██╗██╗███████╗██████╗ ███████╗██████╗     ██████╗ ███████╗███╗   ██╗
██║    ██║██║  ██║██║██╔════╝██╔══██╗██╔════╝██╔══██╗   ██╔════╝ ██╔════╝████╗  ██║
██║ █╗ ██║███████║██║███████╗██████╔╝█████╗  ██████╔╝   ██║  ███╗█████╗  ██╔██╗ ██║
██║███╗██║██╔══██║██║╚════██║██╔═══╝ ██╔══╝  ██╔══██╗   ██║   ██║██╔══╝  ██║╚██╗██║
╚███╔███╔╝██║  ██║██║███████║██║     ███████╗██║  ██║   ╚██████╔╝███████╗██║ ╚████║
 ╚══╝╚══╝ ╚═╝  ╚═╝╚═╝╚══════╝╚═╝     ╚══════╝╚═╝  ╚═╝    ╚═════╝ ╚══════╝╚═╝  ╚═══╝
```

`whispergen` builds Windows x64 shellcode loaders. You hand it a shellcode file and choose the loader's properties on the command line; it writes a complete, buildable loader project, a DLL or an EXE, with those choices already built in, so each build can be made to look and behave differently.

The loader started from Maldev Academy's open-source [WhisperLoader](https://github.com/Maldev-Academy/WhisperLoader) and was reworked from there; the thread-pool technique at its core is theirs. See [License and credits](#license-and-credits).

**The only shellcode in this repository is the example in `examples/`,** a small payload that opens the Windows Calculator. To embed your own, pass the file with `--shellcode`. A build made without `--shellcode` embeds a one-byte `ret` placeholder that does nothing.

For authorised security testing and research only.

## Quick start

```text
python3 tools/whispergen.py --selftest                                   # 1. check the tool
python3 tools/whispergen.py --shellcode examples/calc.bin --out dist/calc --exe --debug --interactive --seed 42   # 2. generate
make -C dist/calc                                                        # 3. build it
```

On Windows, step 3 is one of these:

```text
msbuild dist\calc\WhisperLoader.sln /p:Configuration=Release /p:Platform=x64
```

from a Visual Studio developer command prompt, where `msbuild` is on the path. Or open `dist\calc\WhisperLoader.sln` in Visual Studio and build the `Release` / `x64` configuration. Either way the program then is `dist\calc\x64\Release\WhisperLoader.exe`.

4. Copy `dist/calc/WhisperLoader.exe` to a Windows machine and start it. The Calculator opens after a moment. A console window flashes a few times, and `WhisperLoader.log` appears next to the EXE.

**Requirements**

- Python 3.9 or newer. The tool uses only the standard library. On Windows its command is `python` or `py`; the commands below say `python3`.
- To build on Linux: the mingw-w64 cross compiler and `make` (`sudo dnf install mingw64-gcc` on Fedora, `sudo apt install gcc-mingw-w64-x86-64` on Debian or Ubuntu).
- To build on Windows: Visual Studio 2022 or newer with the "Desktop development with C++" workload, MASM included. The generated project uses the toolset of the Visual Studio in use.
- To run: 64-bit Windows 10 or 11.

**What the quick start uses**

- `examples/calc.bin`: the example payload. `--shellcode` takes any shellcode `.bin` in its place.
- `--exe`: a console program (`WhisperLoader.exe`) instead of the default DLL. A console window appears whether or not the build logs.
- `--debug`: the loader logs what it does, to `WhisperLoader.log` next to its own file, to a debugger such as DebugView, and to the console. Without `--debug` none of that is built in: no log file, no console text, nothing for a debugger.
- `--interactive`: only desktop programs of the signed-in user are chosen as the target, so the Calculator opens on the visible desktop.
- `--seed 42`: the same build every time. Omit it for a fresh one each run.

## Checking that it works

Go through this once before you rely on a build. All of it was run on Windows 11 build 26300.

1. The tool checks itself. The last line must be `[+] selftest PASS`.

   ```text
   python3 tools/whispergen.py --selftest
   ```

2. Its tests pass. The last line must start with `OK`. Checks that need a compiler are skipped when none is installed.

   ```text
   python3 tests/test_whispergen.py
   ```

3. The quick start above builds without an error message.

4. The program does its job. Double-click `WhisperLoader.exe` on a machine with 64-bit Windows 10 or 11 where a user is logged on. A console window flashes a few times, the Calculator opens after a few seconds, and `WhisperLoader.log` appears next to the EXE. In the log the three roles appear (`[+] Role: Grandparent`, `[+] Role: Writer`, `[+] Role: Flipper`), the last line is `[+] Flipper: Bye!`, and no line starts with `[!]`.

   The program is unsigned, so Windows may first show "Windows protected your PC": choose "More info", then "Run anyway".

5. The DLL form does the same. Generate it without `--exe`, then load it from a command prompt:

   ```text
   rundll32.exe "dist\calc\WhisperLoader.dll",Execute
   ```

6. With `--preset hardened` the same happens more slowly: each step waits a few seconds, so the Calculator takes about 20 seconds.

## What you get

One generation writes a project directory (`dist/<name>` unless you pass `-o`):

| File | Content |
|---|---|
| `WhisperLoader/Generated.h`, `WhisperLoader/Generated.c` | Every choice of the build: hashes, key material, the encrypted payload, switches |
| `Makefile` | Cross-build recipe for mingw-w64 |
| `README.generated.md` | The exact command, seed, key and settings of this build |
| `WhisperLoader.sln`, `WhisperLoader/` | The loader sources and the Visual Studio project |

The same command with the same `--seed` produces byte-identical files. Without `--seed`, every build gets fresh key material. A crypto self-test (AES test vectors and hash cross-checks) runs before every generation.

## How the loader works

The loader runs as three short-lived processes, each with one job:

```mermaid
flowchart LR
    G["Grandparent<br/>finds a target process"] -->|"encrypted message<br/>+ inherited handles"| W["Writer<br/>places the payload"]
    W -->|"same hand-off"| F["Flipper<br/>triggers execution"]
    G -.-> T["target process"]
    W -.-> T
    F -.-> T
```

1. **Grandparent** looks for a suitable running process: one with an idle thread-pool worker.
2. **Writer** places the payload into that process. The payload travels there as a thread's *name* (Thread Name-Calling), so the loader needs no `NtWriteVirtualMemory` and no write access to the process.
3. **Flipper** switches the payload's memory from read-write to read-execute and wakes the thread pool so the payload runs. The thread's original callback is restored first, so the process carries on normally.

By default the payload is AES-256-CBC encrypted inside the binary and decrypted only in the Writer. The loader finds API functions by hash and reaches the kernel through its own syscall stubs, so the binary imports nothing beyond the C runtime.

The two underlying techniques are described in the upstream projects: [WhisperHijack](https://github.com/Maldev-Academy/WhisperHijack) and [TpDirectCallbackHijack](https://github.com/Maldev-Academy/TpDirectCallbackHijack).

## Options

`python3 tools/whispergen.py --help` lists every flag with its default.

### Payload and output

| Flag | Effect |
|---|---|
| `--shellcode FILE` | Shellcode `.bin` to embed. Omitted: a one-byte `ret` placeholder |
| `--exe` | Build a console EXE instead of a DLL |
| `--exports NAMES` | DLL export names, comma-separated. Each one runs the loader once (default `Execute`) |
| `--no-encrypt` | Embed the shellcode as raw bytes instead of AES-256-CBC |
| `-o DIR` | Output directory (default `dist/<name>`) |
| `--in-place` | Write into this repository instead of a project copy |
| `--build` | Also build, and scrub the PE (Rich header, timestamps, Debug directory) unless `--no-clean-pe` is given |
| `--cc CC` | Compiler for `--build` on Linux (default `x86_64-w64-mingw32-gcc`) |
| `--pe FILE` | Only scrub an already-built PE file |
| `--exe-name NAME` | Output file name (default `WhisperLoader`) |

### Behaviour: when, where and how fast

| Flag | Effect |
|---|---|
| `--target LIST`, `--exclude LIST` | Image names to inject into, or never to inject into. A list needs `--no-context-key` |
| `--interactive` | Only desktop programs of the signed-in user: same session, no app container, medium integrity |
| `--no-context-key` | Do not bind the payload key to the single `--target` name |
| `--sleep-base MS` | Jittered sleeps before discovery, every 16 chunks and before the switch to read-execute |
| `--sleep SEC[-SEC]` | Delay at start. A clock that barely moved aborts the run |
| `--chunk-delay MS[-MS]`, `--flip-delay MS[-MS]` | Extra pauses between chunks, and before the switch to read-execute |
| `--killdate DATE`, `--notbefore DATE` | Date window in `YYYY-MM-DD` |
| `--os-build MIN[-MAX]` | Run only on these Windows build numbers |
| `--timeout MS` | How long to wait for each chunk (default 5000) |
| `--no-harden` | Start the child processes without the hardened mitigation policy |
| `--no-addr-random`, `--no-page-order`, `--no-chunk-random` | Switch off the per-build randomness of allocation address, page commit order and chunk sizes |
| `--autostart` | DLL only: start from `DllMain` when loaded by any host other than `rundll32.exe` |

### Heuristic: exit instead of running

| Flag | Effect |
|---|---|
| `--anti-vm` | Exit on a VM: CPUID hypervisor bit, hypervisor vendor string, VM vendor strings in the SMBIOS tables |
| `--anti-parent`, `--parent LIST` | Exit unless one of these programs started the loader (default `explorer.exe`) |
| `--anti-sandbox` | Exit when a debugger is attached, when a known analysis tool is running, or when a `--min-*` floor is not met |
| `--min-uptime`, `--min-cpus`, `--min-ram-gb`, `--min-disk-gb`, `--min-procs` | Floors for `--anti-sandbox`: 10 minutes, 2 CPUs, 4 GB, 60 GB, 25 processes by default |
| `--unhook-ntdll` | Load a fresh copy of `ntdll.dll` from disk and restore its code before resolving anything |

### Static: what the binary looks like

| Flag | Effect |
|---|---|
| `--seed N` | Make the whole build reproducible |
| `--key HEX64` | The 32-byte payload key. Default: derived from `--seed`, else random |
| `--hash-algo crc32\|djb2\|fnv1a\|jenkins\|random`, `--hash-seed HEX8` | How API and module names are hashed |
| `--rename` | Rename every internal symbol per build (not with `--in-place`) |
| `--debug` | Build with logging. Without it the loader logs nothing: no file, no console text, nothing for a debugger |
| `--no-stub-mutate`, `--no-wipe-headers` | Keep the fixed restore-stub layout, or the loader's own PE headers in memory |

## Presets

| | `--preset baseline` | `--preset hardened` |
|---|---|---|
| Purpose | Plain reference build | Every option on |
| Payload | Raw bytes | AES-256-CBC |
| Key, hash seed, hash algorithm | Zero, zero, crc32 | Random |
| Randomness (stub, addresses, page order, chunks) | Off | On |
| Checks | None | `--anti-parent --anti-sandbox --unhook-ntdll` |
| Delays | None | `--sleep-base 3000 --sleep 3-8` |
| Symbol renaming | Off | On |

A flag you pass yourself always wins over the preset. `--anti-vm` is off in both, because the hypervisor bit is also set on physical machines that expose Hyper-V (VBS, WSL2, Windows Sandbox).

## Repository layout

| Path | Content |
|---|---|
| `tools/whispergen.py` | The generator |
| `WhisperLoader/` | The loader sources. `Generated.h` and `Generated.c` in it are written by the generator |
| `tests/` | Unit tests for the generator and for the C crypto and hashing code |
| `examples/` | The example payload: `CalcShellcode.asm` and the assembled `calc.bin` |
| `Makefile`, `README.generated.md` | Build recipe and record for this repository's own default build |
| `WhisperLoader.sln` | Visual Studio solution |

`make` at the repository root builds the committed default: an EXE with the placeholder payload. `README.generated.md` records the command that produced it.

## Tests

```text
python3 tests/test_whispergen.py
```

The tests cover the crypto self-test, the generated files (payload round trip, hashes for every algorithm, stub layout), the command line and its error messages, both output formats, symbol renaming and the PE scrub. They also compile the C crypto and hashing code on the host and compare it with the generator; those checks need `gcc` and are skipped when it is missing. The example payload is assembled from its source and compared with the committed `.bin`; with the `unicorn` package installed it is emulated as well.

## Windows versions and limitations

- Tested on Windows: builds made by the steps above, with mingw-w64 GCC 16 and with Visual Studio 2026, with the example payload, run in the logged-on session end to end on Windows 11 build 26300: the EXE form, the DLL form loaded by `rundll32.exe`, `--preset hardened`, and the EXE form with `--anti-parent --anti-sandbox --unhook-ntdll`.
- Also run there: a build without `--shellcode` (its three roles run and nothing opens), and the generator itself under Python 3.9 and 3.12, which wrote the same project as on Linux.
- The thread-pool structure offsets come from upstream, which verified them on Windows 10 1607 up to Windows 11 24H2 and an Insider build (see the upstream README for the list).
- The payload's memory is read-execute while it runs. Shellcode that writes into its own code faults; there is no RWX fallback.
- A new Windows build can change the internal structures declared in `InternalStructures.h`.
- 64-bit only.

## License and credits

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

The loader in this repository began as WhisperLoader. Added and changed here: the generator, the encryption and hashing code, the environment checks and delays, the read-execute payload memory, the EXE form, and the options a build is configured with.

WhisperLoader and its two underlying projects are by Maldev Academy: [WhisperHijack](https://github.com/Maldev-Academy/WhisperHijack) and [TpDirectCallbackHijack](https://github.com/Maldev-Academy/TpDirectCallbackHijack). The techniques were introduced by hasherezade ([Thread Name-Calling](https://research.checkpoint.com/2024/thread-name-calling-using-thread-name-for-offense/), Check Point Research) and Alon Leviev ([Pool Party](https://www.safebreach.com/blog/process-injection-using-windows-thread-pools/), SafeBreach Labs).
