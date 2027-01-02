# sideload-kit

Static-analysis + minimal-emulation toolkit for Windows malware samples. Strongest on **DLL side-loading chains**
(signed host EXE → trojanized/fake DLL → encrypted payload container); it also reads the files that deliver them:
scripts, shortcuts, archives, installers, Office and OneNote documents, PDFs.
Nothing is ever executed natively: samples are parsed with `pefile`, disassembled
with `capstone`, and only the *decryption / unpacking* routines are run inside
`unicorn` with every API served by Python. An unhandled API stops emulation.

**How to use it: [English](docs/how-to-use.md) | [繁體中文](docs/how-to-use.zh-TW.md)**

Built from two real cases (Dec 2026):
* **TenioDL chain** — valid-signed Tencent `TenioDL.exe` + tampered `TenioDL_core.dll`
  (FNV-1a API hashing, modified ChaCha, PoolParty injection) + `zymophore.db` → Gh0st "BlueBerry" RAT.
* **Rainmeter chain** — valid-signed Rainmeter `SkinInstaller.exe` + `rustdll.dll`-template DLL
  (ordinal 8) + `Rainmeter.bin` (ror13 stub + Huffman) → inner DLL with ChaCha20 config (WSS C2).

## Install
### One click
Windows, in PowerShell (downloads the portable zip of the latest release: Python is inside, nothing else is needed):
```powershell
irm https://raw.githubusercontent.com/rudinyu/sideload-kit/master/install.ps1 | iex
```
macOS or Linux (installs [uv](https://docs.astral.sh/uv/) if missing, then `slk` in its own environment):
```bash
curl -LsSf https://raw.githubusercontent.com/rudinyu/sideload-kit/master/install.sh | sh
```
Both put `slk` on your PATH and install the [agent guide](#use-it-from-any-ai-agent); open a new terminal afterwards.
Read the script first if you prefer: [install.ps1](install.ps1), [install.sh](install.sh).

### Windows without any installer
Download `slk-portable-win64-<version>.zip` from [Releases](https://github.com/rudinyu/sideload-kit/releases), unzip it
anywhere and run `slk.cmd`. It carries its own Python (the embeddable build from python.org) and the three packages;
it ignores other Python installations on the machine. `tools/build_portable.py` builds it, and the
`portable-windows` workflow builds, runs and attaches it to every `v*` release.

### With uv
Needs Python 3.11+ on Windows (x64), macOS or Linux. This puts a `slk` command on your PATH, in its own environment:
```
uv tool install git+https://github.com/rudinyu/sideload-kit      # or: pipx install git+https://...
uv tool install /path/to/checkout                                # from a local copy
uv tool upgrade sideload-kit
uv tool uninstall sideload-kit
```
`slk` restarts itself under `python -I`, so files lying next to a sample (`json.py`, ...) or on `PYTHONPATH`
are not imported. The openssl CLI is optional (certificate subjects). Keep samples in their own directory
(`samples/<case>/`) and outputs in `out/<case>/`; both are gitignored in this repo.

From a checkout, without installing:
```
pip install -r requirements-dev.txt -r requirements.txt    # in a venv; tests use hand-built PE files, no samples
python3 -I slk-cli.py <cmd> ...                            # same as `slk <cmd> ...`
python3 -I -m pytest
```

## Quick start
```
slk analyze suspicious.img                     # a file, several files, a folder, or an ISO / IMG image
slk analyze mail-attachment.zip                # opened too, with everything inside it
slk analyze samples/case1/ -o out/case1/       # default output: out/<name>/
slk analyze samples/case1/ --fast              # skip emulated stack strings and decompilation
```
It runs every step below, prints the findings worth reading first (how suspicious each file is, flagged files, network indicators, names
left by the author, anything that failed) and writes `report.md`, `iocs.csv`, `rules.yar` and [`detect/`](#scan-and-block). Expect about a
minute per case. Decompilation needs `slk build-sandbox` once; without it that step is skipped and the
summary says so. An address in the summary is a lead, not a verdict: legitimate host files carry their
vendor's domains too, so check the source given next to it.

## What it reads
| Files | What slk does |
|---|---|
| PowerShell, VBScript, JavaScript (also encoded: VBE, JSE), batch, HTA, HTML, WSF, `.reg`, `.url` | Undoes joined strings, character codes, base64, gzip, reversed text; finds addresses, behaviour, programs carried as text. Evaluates nothing |
| Shortcuts (`.lnk`) | Target, arguments, icon, maker's computer name, data attached behind the shortcut |
| ZIP, 7-Zip, RAR, CAB, gzip, bzip2, xz, tar, ISO / IMG, also split over several files | Takes the files out, 4 levels deep, and analyses each. Tries the usual sample passwords (`infected`, ...) |
| Disk images (VHD, VHDX, raw) with FAT, exFAT or NTFS | Takes the files out without mounting, hidden NTFS streams too |
| Compiled help (`.chm`) | Pages with scripts, programs inside |
| Windows installer (MSI) | Programs and cabinets inside, and the commands and scripts that run during installation |
| Programs that carry other files: PyInstaller, NSIS, .NET single-file, self-extracting archives | Takes the files out. Lists names and texts of compiled Python scripts and the steps of an NSIS installer |
| OneNote (`.one`) | Attached files, and whether one of them is a program or script |
| Word, Excel, PowerPoint (old and new), RTF | Macro source, what starts by itself, templates and objects loaded from elsewhere, DDE, Excel 4.0 sheets, embedded files |
| PDF | Links, scripts, actions that start by themselves, attached files |
| EXE, DLL | Signature, API hashing, what the imports make possible (injection, keystrokes, ...), packer, and the steps below |
| .NET programs | What every method calls, texts it hides (base64, reversed, joined), addresses it downloads from, files carried as resources. Works out texts that the program decrypts with its own code, by interpreting only that code |

**Not opened**, and named in the report: Inno Setup and AutoIt programs, NSIS with bzip2, VMDK, WIM and DMG images, encrypted disks, RAR 1.5, RAR 7 with a
dictionary over 4 GB, ZIP with PPMd, Implode or Shrink, and split archives with a part missing. The archive readers are Python code of this project, because a
damaged archive must not reach a native parser on your computer; files taken from 7-Zip and RAR archives are checked against their checksum.

Programs packed with UPX are restored without running them. Other packers are only named. VMProtect and Themida turn the code into instructions of their own, so the
original is no longer in the file. MPRESS, ASPack and similar could be undone, but no sample was at hand to check an unpacker against. Code behind a .NET
protector (ConfuserEx, .NET Reactor, ...) is not restored.

**How suspicious.** Each file is rated `high`, `medium`, `low`, `nothing found` or `not judged`, with every reason and its offset or RVA. The rule is fixed and
stands at the top of `slk/suspicion.py`. `nothing found` is not "safe". Measured on files shipped with ordinary software: of 4,366 scripts
and documents and 1,948 Windows programs, none was rated high; 125 were medium, mostly Excel add-ins with macros and PDF forms with scripts
(version 0.11; repeated on 1,100 files in 0.12 and on 957 in 0.13: none high). Most script, document and disk-image readers were
tested on self-made files, because few real malicious ones were at hand: how many they miss is unknown.

## Scan and block
`OUT/detect/` holds what scanners and firewalls can load: `scan.yar` (YARA and ClamAV), `clamav.hsb`, `sha256.txt`, `block-ip.txt`,
`block-domain.txt`, `block-url.txt`, `suricata.rules`. How to use each: [step 4 of the guide](docs/how-to-use.md#4-scan-for-it-and-block-it).
```
slk scan out/case1 /path/to/check              # needs no scanner; reads only. Exit status: 0 nothing, 1 found, 2 not all was read
slk scan --inside out/case1 /path/to/check     # also opens archives and documents; slower
slk feed out/case1 out/case2 -o feed           # one folder for several cases; --allow FILE leaves entries out
```
* **Holds back by default**: a value is listed only if its origin ties it to the attacker (decrypted config, string built on the stack
  of a payload or unsigned file, XOR-hidden URL, or a hidden or downloaded URL in a script or document rated high). Genuine signed files, vendor domains, public services, private addresses and plain text go to
  `held-back.csv` with the reason. A C2 address stored as plain text is therefore held back too: read that file.
* **Values are untrusted**: each one must parse as a domain, IPv4 address or URL before it is written, so a sample cannot add lines or rules.
* **Rules cover variants**: API-hash loops, export name template, unpacking stub, and two or more of PDB path, C2 code (addresses masked) and config
  strings. Every rule must match its own sample or it is not written.
* **Scripts, macros and shortcuts** rated high get rules from what the author wrote: lines with names of their own, the macro project's identity, the
  computer that made the shortcut. Addresses, encoded data and words that ordinary scripts share are left out. Names that look random make no rule.
  `_inside` rules need text that is packed in the file: use `slk scan --inside`; YARA alone does not see it.
* **Tested** with YARA 4.5, ClamAV 1.5.5 and Suricata 8.0.9. On 19,759 clean Windows programs (CrossOver, .NET, Office parts) the rules
  from the two cases above matched none; rules from one Rainmeter build found the loader and container of another. The block lists follow the
  vendors' documented formats but were not loaded into a real firewall. The script and document rules are newer: 404 made from ordinary files were
  compared with 34,492 ordinary files, and matched another product 357 times, mostly copies of the same component. They were not run in YARA or
  ClamAV, and no real malicious script was available for testing.

## Use it from any AI agent
The repo ships a guide that teaches an AI agent to run `slk`, follow up on the results, and report what is
proven separately from what is guessed. It is an [Agent Skill](https://agentskills.io), an open format, and names no vendor.
```
slk skill --install                    # ~/.agents/skills, the shared folder: Codex, Gemini CLI, GitHub Copilot, ...
slk skill --install ~/.claude/skills   # Claude Code reads its own folder
slk skill --install DIR                # any other agent: its skills folder
slk skill                              # print the guide
```
* **No skill support, but it has a shell**: tell the agent "run `slk skill` and follow it".
* **Chat only, no shell**: run `slk analyze` yourself, then give the chat the printed guide and `report.md`.
  That sends the case details to that service.

An installed copy does not update itself: after `uv tool upgrade`, run `slk skill --install --force`. Without
`--force`, a copy that differs (older, or edited by you) is kept.

### Or a model on your own computer
`slk explain out/case1/ [--model NAME] [--lang zh-TW]` asks a local [Ollama](https://ollama.com) model to put a finished
analysis in plain words and writes `out/case1/ai_explanation.md`. It is optional; no other command uses a model.
Setup, including a `.gguf` file you already have: [step 7 of the guide](docs/how-to-use.md#7-explain-a-case-with-a-model-on-your-computer-optional).
* **Stays local**: it connects only to `127.0.0.1`, `::1` or `localhost`, ignores proxy settings, follows no redirects, and
  refuses Ollama's cloud models. Whatever listens on that port gets the report, so do not forward it to another machine.
* **The model decides nothing**: the indicator table and the open points on the page are written by `slk`. Values in the model's text that are not in
  `report.md` are marked. Wrong reasoning about real values is not detected.
* **What to expect**: a 9B model (Qwen3.5, 8-bit) took 10 to 20 seconds per case on an Apple silicon Mac. It named
  the payload and the C2 in most runs of the two cases above, but sometimes skipped or misattributed a step, and it mixed up
  unrelated disk images in one report.
* **Never cut silently**: a report too large for the model's context is refused.

## Layout
```
slk/skill.py              prints or installs slk/skills/sideload-analysis/SKILL.md, the guide for AI agents
slk/winsafe.py            Windows: tools only from PATH, no DLLs from the current folder, names that cannot be double-clicked
slk/_entry.py             the installed `slk` command: restarts under python -I
slk-cli.py                the same CLI from a checkout (python3 -I slk-cli.py <cmd> ...)
slk/pe_load.py        M0  PEImage: files AND memory-dumped images (mapped=True, base=)
slk/disasm.py         M0  capstone helpers: xrefs_to(), split_functions(), rip_target()
slk/triage.py         M1  classify host / side-load DLL / container, flags
slk/filetype.py       M1  what a file really is, from its bytes; names that mislead
slk/authenticode.py   M2  Authenticode hash recompute vs. declared digest (valid / tampered / unsigned)
slk/der.py            M2  minimal DER walker: pulls digest + algorithm out of SpcIndirectDataContent
slk/apihash.py        M3  pluggable hash algos (fnv1a_lower, ror13, djb2, crc32...), seed/cmp scanner,
                          cached resolve() (one hash table per algo+seed+dictionary)
slk/capability.py     M3  what a program can do, from functions that only mean something together; packer
slk/dotnet.py         M3  .NET programs: calls, hidden texts, resources, from metadata and instructions
slk/il.py, ilapi.py   M4  interprets the .NET code that decrypts a text; any call it does not know stops it
slk/strings_x.py      M4  single-byte XOR brute force; per-function Unicorn stack-string recovery
slk/script_x.py       M4  addresses and behaviour in script source; undoes text tricks, evaluates nothing
slk/encoded.py        M4  VBE and JSE scripts back to source
slk/crypto_id.py      M5  constants + rotate statistics → "ChaCha variant 16/11/8/5" style hints
slk/emu.py            M6  Emu(mode='x64'|'x86'): run_function()/run_until(), built-in handlers
slk/carve.py          M7  entropy, embedded-PE carving, plaintext scoring
slk/container.py      M7  guess an unknown container's structure (XOR'd length table, stub, ISO)
slk/iso9660.py        M7  pure-Python ISO 9660 reader (PVD + Joliet): list/extract files without mounting
slk/archive.py        M7  archives of every kind, with limits on size, number and depth
slk/sevenzip.py, rar.py, cab.py, aes.py   M7  the 7-Zip, RAR and cabinet formats and their encryption
slk/ppmd.py, deflate64.py, quantum.py, des.py   M7  older compression methods, and DES for .NET texts
slk/volumes.py        M7  puts archives together that are split over several files
slk/vdisk.py, fat.py, ntfs.py   M7  VHD, VHDX and raw disks, and the files on them
slk/chm.py            M7  compiled help files
slk/bundle.py, nsis.py, pycode.py   M7  files carried by PyInstaller, NSIS, .NET single-file and self-extracting programs
slk/msi.py            M7  installers: actions, scripts, files
slk/onenote.py        M7  files attached to OneNote pages
slk/upx.py            M7  restores programs packed with UPX, without running them
slk/lnk.py            M7  shortcuts: target, arguments, attached data
slk/ole.py            M7  OLE compound files and the VBA source in them
slk/office.py         M7  Office and RTF documents
slk/pdf.py            M7  PDF objects: links, scripts, actions, attachments
slk/pipeline.py       M8  run_case(): the whole chain over a case directory → one result dict
slk/suspicion.py      M8  how suspicious each file is, and why
slk/report.py         M8  report.md (4 tables) + iocs.csv + rules.yar writers
slk/explain.py        M8  optional: a local model explains a finished report; the only module that opens a connection
slk/detect.py         M8  detect/: scan rules, hashes, block lists; decides what is safe to list
slk/docrules.py       M8  scan rules for scripts and documents; opens files for slk scan --inside
slk/scan.py           M8  matches those rules and hashes against files, without YARA
slk/yara_gen.py       M8  YARA draft rules from apihash seed/cmp sites and crypto fingerprints
slk/ports.py          M4  C2 port: constant stored beside a stack-string host, only if its users reach htons/connect
slk/rea.py            M9  optional: Ghidra pseudocode via REA, only inside an offline throw-away VM
slk/sandbox/rea/          image definition for that VM (Containerfile, npm lockfile, build.sh)
slk/families/__init__.py  DRIVERS + match(): picks a driver by the container's bytes, not its name
slk/families/teniodl_db.py     zymophore.db container: header XOR 0xAA, 4 blobs, ChaCha-variant, ctr=index+1
slk/families/rainmeter_bin.py  Rainmeter.bin: emulate ror13 stub → dump inner DLL → emulate config decrypt → parse
slk/data/api_names.txt    export-name dictionary for hash resolution (extend with tools/build_api_names.py)
tools/build_api_names.py  harvest export names from a System32 copy into slk/data/api_names.txt (repo checkout only)
tests/                    pytest suite; tests/fixtures/pe_writer.py builds x64 + x86 DLLs from bytes,
                          tests/test_iso9660.py builds a tiny ISO 9660 image around them
```

## Workflow (what the modules give you, in order)
```
slk triage  samples/case1/            # who is host, who is loader, who is container
slk sig     samples/case1/x.dll        # 'hash-mismatch' = patched after signing
slk apihash samples/case1/x.dll        # mov/cmp seed pairs → API names
slk crypto  samples/case1/x.dll        # FNV prime? ChaCha rotations standard or custom?
slk xrefs   samples/case1/x.dll 0x180041ebf
slk family teniodl_db samples/case1/payload.db -o out/case1
slk carve   out/case1/blob3.bin        # embedded PE?
slk strings out/case1/blob3_pe_4841.pe_ --emu   # XOR tables + stack strings (C2, keys, CLSIDs)
slk family rainmeter_bin samples/case2/Rainmeter.bin -o out/case2
slk container samples/case3/unknown.dat   # no driver yet? guess the layout first
```
For a dump from memory: add `--mapped --base 0x180000000` to `apihash/strings/crypto/xrefs`.

### One-shot report
```
slk report samples/case1/ -o out/case1/          # add --emu-strings for stack strings (slow)
slk yara   samples/case1/ -o out/case1/          # only rules.yar
```
`report` runs triage → sig → apihash → crypto → the matching family driver (`families.match` decides
by the container's bytes) → strings on every input, carved and dumped PE, and writes to `out/case1/`:
* `report.md` — how suspicious each file is, with reasons; 1. files (hashes, signature + digest algo, flags), 2. loader API sequence
  (VA / RVA / seed / target / resolved name per site, with the crypto hints), 3. decryption stages
  (per driver: input offset, cipher, key source, output; unknown containers get `structure guess`
  rows from `slk/container.py`), 4. config / IOCs (C2, service names, paths, pdb, mutex, CLSID,
  each with section+offset, file offset or RVA); behaviour of scripts, documents and programs.
* `iocs.csv` — `indicator_type, indicator_value, package, source, handling, note, found_in`. `found_in` is the kind of
  file the value was read from (`FOUND_IN` in `slk/report.py`), also in table 4 and the summary. `signed file, hash matches`
  means unchanged since signing: the certificate chain and the signer are not verified. Strings
  inside the certificate table are skipped (CA URLs), so data hidden there is not reported.
* `rules.yar` — DRAFT YARA: one `_apihash` rule per PE from the actual `mov reg, seed … cmp reg, target`
  bytes (≤ 20 resolved sites, each commented with the API name and RVAs) and one `_crypto` rule from
  the rotation amounts and cipher constants. The `_crypto` rules match harmless programs that use the same cipher: for scanning use `detect/scan.yar`.
Family drivers expose `analyze(container_path, out_dir) -> dict` for this; their `main()` is a thin wrapper.

A disk image in the case directory (`.img`/`.iso`, ISO 9660 `CD001` at 0x8001) is opened by
`slk/iso9660.py` (no mount, no extra dependency): its files are extracted to `out/case1/iso_<image-stem>/iso/`
and go through the same chain as inputs. Table 1 and `iocs.csv` show them as `name (<image>:<offset>)`
where `<offset>` is the file offset of the file's data inside the image; table 3 keeps the image's own
`structure guess` row with `extracted N files`. Driver output for a container found in an image lands under
`iso_<image-stem>/<family>/`, so two images holding a `Rainmeter.bin` each do not overwrite one another.

### Decompile in a sandbox (optional)
[REA](https://github.com/morluto/rea) (MIT) drives Ghidra to turn a function into pseudocode. Its parsers
are third-party code fed with malware, so `slk` runs it only inside an Apple `container` VM.
Needs macOS on Apple silicon, `container`, and a local Ghidra 12.2 (Homebrew's, or `GHIDRA_INSTALL_DIR`).
```
slk build-sandbox                                                     # once; needs network, about 2 minutes
slk decompile samples/case1/x.dll 0x180041170       # any VA inside the function (x64)
slk decompile out/case2/inner_mapped.bin 0x451165c4 --mapped --base 0x450b2000
slk report samples/case1/ -o out/case1/ --decompile # + section 5: 5 busiest loader functions per PE
python3 -I -m pytest -m sandbox                                       # boots the VM and probes its limits
```
* **Isolation**: one VM per call; no network or DNS, all capabilities dropped, non-root, read-only root
  filesystem, CPU / memory / time / output limits. The only host path inside is a read-only copy of the sample.
* **Fails closed**: without the VM or the image the command stops. There is no switch to run REA on the host.
* **Static only**: REA can also launch and debug targets; `slk` calls nothing but `rea decompile`, and
  Frida's native part is not installed in the image.
* **Output is untrusted**: it returns over stdout, and control and bidirectional characters are removed.

### x86 samples
`PEImage.is64` drives everything: `apihash`, `strings`, `crypto` and `triage` work on PE32 as they are,
and `Emu(mode='x86')` emulates stdcall/cdecl routines (all arguments on the stack, 4-byte pointers,
`FS` → TEB). Built-in handlers are shared; an x86 handler for an API outside `STDCALL_ARGS` must
pass `pop=` to `Emu.on()` so the callee-cleanup matches.
```
from slk.emu import Emu
e = Emu(mode='x86'); e.map_image(code, 0x400000)
e.run_function(0x400000, [0x1234])        # mov eax,[esp+4]; xor eax,0x55; ret  -> 0x1261
```

### Extending the API dictionary
```
python3 -I tools/build_api_names.py /path/to/System32-copy --dry-run   # counts only
python3 -I tools/build_api_names.py /path/to/System32-copy             # merge into slk/data/api_names.txt
```
Parses export directories with pefile only (nothing is executed), adds the module file names
(loaders hash those too), keeps comment lines, de-duplicates and sorts. `apihash.resolve()` builds one
hash table per (algo, seed, dictionary) and caches it, so a bigger dictionary costs nothing per site.

## Writing a new family driver
1. `triage` + `sig` tell you which file to open and which export the host calls.
2. Disassemble that export; `crypto` + `apihash` turn the loader into an API call list.
3. Find the file read → decrypt → `VirtualProtect` chain; identify the cipher by its
   constants/rotations (M5) and the container header by the code right after `ReadFile`.
4. Either re-implement the cipher (fast, deterministic — see `teniodl_db.py`) or, if it is
   big/unknown, let the sample decrypt itself under `Emu.run_function()` with handlers only
   for the handful of imports it touches (see `rainmeter_bin.decrypt_config`).
5. Carve the result, repeat from step 1 on the next stage.

An API registered without a handler (`on(va, name)`, or `on_many()` for a name that has no built-in)
stops emulation when it is called. To stub one, pass an explicit handler such as `lambda e: e.ret(0)`.
After every run check `e.stop_reason()`: anything but `None` means the output is incomplete.

Rules of thumb that kept this safe: never run an entry point or DllMain; stop on any
unhandled API; give every finding an RVA so someone else can check it.

## Known limits
* `strings --emu` is per-function and skips calls, so strings assembled across calls are missed;
  each function is capped at 50k instructions / 2 s.
* `slk/ports.py` reports a port only for hosts found as stack strings, when exactly one constant (20 to 65535) sits beside
  the host in a global and code using it reaches Winsock imports. Ports in encrypted configs, passed in registers,
  or used through APIs resolved by hash are missed. Verified on x64; the x86 path has only a synthetic test.
* `find_resolver()` in the Rainmeter driver looks for the ror13 stub in the first 4 KB (`--window`);
  other stubs need `--resolver-off` / `--entry-off`.
* ISO 9660 images: `slk/iso9660.py` reads the PVD and a Joliet SVD (escape `%/@`, `%/C`, `%/E`) and
  walks subdirectories, but ignores Rock Ridge names, El Torito boot entries and multi-extent files
  (only the first extent is used), and does not open UDF-only or hybrid-MBR images.
* Scripts: a value computed by the script's own arithmetic or by its own decoding function stays hidden. Capabilities show what a program could do, not what it does.
* Office: if the macro source was removed and only compiled code is left, the report says so but cannot show it. PDF: encrypted files are not decrypted.
* `report --decompile` picks functions by resolved API-hash sites, so PEs without any are skipped; use
  `decompile FILE VA` for those. On x86, pass the function's start address (there is no `.pdata`).
* `detect/` has YARA rules only for the evidence named under [Scan and block](#scan-and-block). A sample without any gets no rule, and no hash if
  nothing ties it to an attack. `slk scan` opens archives and documents only with `--inside`, and never disk images.
* .NET: text is worked out only if the code that decrypts it needs nothing from outside (network, files, the computer's own values). Programs behind a protector are not restored.
* Compiled Python is shown as names and texts, not as source. Modules that PyInstaller encrypted, and scripts changed by PyArmor, stay closed.
* `rules.yar` is validated by a self-check of the emitted subset, not by a YARA compiler.
* `tools/build_api_names.py` needs a copy of Windows binaries; the repo ships only the hand-kept list.

## License
[MIT](LICENSE). The dependencies are installed separately and keep their own licenses: pefile (MIT),
Capstone (BSD), Unicorn (GPLv2), and for the optional sandbox REA (MIT) and Ghidra (Apache-2.0). If you
redistribute a bundle that includes Unicorn, its GPLv2 terms apply to that bundle.
