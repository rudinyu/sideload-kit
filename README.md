# sideload-kit

Static-analysis + minimal-emulation toolkit for **DLL side-loading chains**
(signed host EXE → trojanized/fake DLL → encrypted payload container).
Nothing is ever executed natively: samples are parsed with `pefile`, disassembled
with `capstone`, and only the *decryption / unpacking* routines are run inside
`unicorn` with every API served by Python. An unhandled API stops emulation.

Built from two real cases (Dec 2026):
* **TenioDL chain** — valid-signed Tencent `TenioDL.exe` + tampered `TenioDL_core.dll`
  (FNV-1a API hashing, modified ChaCha, PoolParty injection) + `zymophore.db` → Gh0st "BlueBerry" RAT.
* **Rainmeter chain** — valid-signed Rainmeter `SkinInstaller.exe` + `rustdll.dll`-template DLL
  (ordinal 8) + `Rainmeter.bin` (ror13 stub + Huffman) → inner DLL with ChaCha20 config (WSS C2).

## Install
```
pip install -r requirements.txt       # pefile capstone unicorn ; openssl CLI optional (cert subjects)
```
Always run with `python3 -I` and keep samples in their own directory.

## Layout
```
slk-cli.py            launcher (python3 -I slk-cli.py <cmd> ...)
slk/pe_load.py        M0  PEImage: files AND memory-dumped images (mapped=True, base=)
slk/disasm.py         M0  capstone helpers: xrefs_to(), split_functions(), rip_target()
slk/triage.py         M1  classify host / side-load DLL / container, flags
slk/authenticode.py   M2  Authenticode hash recompute vs. declared digest (valid / tampered / unsigned)
slk/apihash.py        M3  pluggable hash algos (fnv1a_lower, ror13, djb2, crc32...), seed/cmp scanner
slk/strings_x.py      M4  single-byte XOR brute force; per-function Unicorn stack-string recovery
slk/crypto_id.py      M5  constants + rotate statistics → "ChaCha variant 16/11/8/5" style hints
slk/emu.py            M6  Emu: run_function()/run_until(), built-in handlers, hash-based resolver hook
slk/carve.py          M7  entropy, embedded-PE carving, plaintext scoring
slk/report.py             markdown tables + IOC CSV
families/teniodl_db.py    zymophore.db container: header XOR 0xAA, 4 blobs, ChaCha-variant, ctr=index+1
families/rainmeter_bin.py Rainmeter.bin: emulate ror13 stub → dump inner DLL → emulate config decrypt → parse
data/api_names.txt        export-name dictionary for hash resolution (extend freely; Zw twins auto-added)
```

## Workflow (what the modules give you, in order)
```
python3 -I slk-cli.py triage  samples/case1/            # who is host, who is loader, who is container
python3 -I slk-cli.py sig     samples/case1/x.dll        # 'hash-mismatch' = patched after signing
python3 -I slk-cli.py apihash samples/case1/x.dll        # mov/cmp seed pairs → API names
python3 -I slk-cli.py crypto  samples/case1/x.dll        # FNV prime? ChaCha rotations standard or custom?
python3 -I slk-cli.py xrefs   samples/case1/x.dll 0x180041ebf
python3 -I families/teniodl_db.py samples/case1/payload.db -o out/case1
python3 -I slk-cli.py carve   out/case1/blob3.bin        # embedded PE?
python3 -I slk-cli.py strings out/case1/blob3_pe_4841.pe_ --emu   # XOR tables + stack strings (C2, keys, CLSIDs)
python3 -I families/rainmeter_bin.py samples/case2/Rainmeter.bin -o out/case2
```
For a dump from memory: add `--mapped --base 0x180000000` to `apihash/strings/crypto/xrefs`.

## Writing a new family driver
1. `triage` + `sig` tell you which file to open and which export the host calls.
2. Disassemble that export; `crypto` + `apihash` turn the loader into an API call list.
3. Find the file read → decrypt → `VirtualProtect` chain; identify the cipher by its
   constants/rotations (M5) and the container header by the code right after `ReadFile`.
4. Either re-implement the cipher (fast, deterministic — see `teniodl_db.py`) or, if it is
   big/unknown, let the sample decrypt itself under `Emu.run_function()` with handlers only
   for the handful of imports it touches (see `rainmeter_bin.decrypt_config`).
5. Carve the result, repeat from step 1 on the next stage.

Rules of thumb that kept this safe: never run an entry point or DllMain; stop on any
unhandled API; give every finding an RVA so someone else can check it.

## Known limits
* x64 only in the emulator (x86 would need a small calling-convention layer).
* `strings --emu` is per-function and skips calls, so strings assembled across calls are missed.
* `find_resolver()` in the Rainmeter driver assumes a ror13 stub in the first 4 KB; other stubs need an offset.
