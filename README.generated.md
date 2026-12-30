# Generated WhisperLoader project

Written by `tools/whispergen.py`: most values below are baked into `WhisperLoader/Generated.h` / `Generated.c`.
The same command with the same `--seed` reproduces byte-identical files (into an empty directory: remove the old `-o DIR` first); an EXE project generated before the windowless default needs `--console` added to its recorded command.

```
python3 tools/whispergen.py --in-place --exe --seed 1 --key 0000000000000000000000000000000000000000000000000000000000000000
```

| setting | value |
|---|---|
| format | exe (WhisperLoader.exe), windowless |
| seed | 0x0000000000000001 |
| key (hex) | 0000000000000000000000000000000000000000000000000000000000000000 |
| hash algorithm / seed | crc32 / 0x2265B1F5 |
| payload encryption | AES-256-CBC |
| payload | 1-byte placeholder (ret), no --shellcode given |
| build switches | SPAWN_HARDENED_CHILDREN=1  TNC_WAIT_TIMEOUT_MS=5000  WL_DEBUG=0 |
| helper modules | none |
| expected parents | explorer.exe |
| delays (ms) | sleep=0-0  sleep-base=0  chunk-delay=0-0  flip-delay=0-0 |
| target / exclude | any / none   context-keyed=0  interactive=0 |
| floors | uptime>=10min cpus>=2 ram>=4GiB disk>=60GiB procs>=25 |
| randomisation | candidates=on page-order=on chunks=on stub-mutate=on wipe-headers=on |
| symbol rename | off |

## Build

```
make -C <this directory>            # Linux + mingw64-gcc   (output: WhisperLoader.exe)
msbuild WhisperLoader.sln /p:Configuration=Release /p:Platform=x64    # Windows + Visual Studio
```

The mingw-w64 CRT imports a few helper routines of its own (`__ms_vsnprintf` and friends); they are a
known, accepted footprint of the toolchain, not of the loader.
