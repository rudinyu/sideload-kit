# How to use slk

English | [繁體中文](how-to-use.zh-TW.md)

`slk` answers three questions about a suspicious Windows file, mail attachment, folder or disk image: how suspicious is it and
why, what is hidden inside, and where does it connect? It never runs the sample.

## Before you start

- **Treat every sample as live malware**, and the output folder too: it holds the unpacked payloads.
- Work outside Dropbox, OneDrive, iCloud and git folders, so nothing is synced or shared by accident.
- Do not double-click or mount a suspicious ISO or IMG file. `slk` reads it directly.
- Do not open, ping or look up the addresses you find. That can alert the attacker.
- Antivirus may delete files from the output folder. That is expected.
- **On Windows the unpacked files can really run**, so use a separate analysis machine or virtual machine, not
  your work computer. Files taken out of an image get `_` added to their name, so a double-click does not start them.
  Do not rename them back.

## 1. Install

`slk` runs on Windows (64-bit Intel or AMD), macOS and Linux.

**One click.** On Windows, in PowerShell:

```powershell
irm https://raw.githubusercontent.com/rudinyu/sideload-kit/master/install.ps1 | iex
```

It downloads the portable zip of the latest release (Python is inside, nothing else is needed), unpacks it under
`%LOCALAPPDATA%\Programs\sideload-kit`, adds that folder to your PATH and installs the guide for AI agents.
You can also take `slk-portable-win64-<version>.zip` from the [releases page](https://github.com/rudinyu/sideload-kit/releases)
yourself, unzip it anywhere and run `slk.cmd` from that folder.

On a Mac or Linux:

```bash
curl -LsSf https://raw.githubusercontent.com/rudinyu/sideload-kit/master/install.sh | sh
```

Open a new terminal afterwards. The rest of this section is the manual way, with [uv](https://docs.astral.sh/uv/);
it needs Python 3.11 or later.

On a Mac:

```bash
brew install uv
```

On Windows, in PowerShell. Open a new window afterwards:

```powershell
winget install --id astral-sh.uv -e
```

Then, on any system:

```bash
uv tool install git+https://github.com/rudinyu/sideload-kit
slk --version
```

If the shell cannot find `slk`, run `uv tool update-shell` and open a new terminal.

## 2. Analyze

Give it everything that arrived together: the EXE, the DLL and the data file, or the whole image.

```bash
slk analyze suspicious.img
slk analyze mail-attachment.zip
slk analyze case1/
slk analyze setup.exe helper.dll data.bin -o out/case1
```

It opens ZIP, 7-Zip, RAR and CAB files (split ones too), ISO, IMG, virtual disks (VHD, VHDX), help files (CHM), installers (MSI, NSIS) and Python programs
made with PyInstaller, and looks inside them. Keep all parts of a split archive in one folder and analyze the folder. It reads programs, scripts (also VBE, JSE), shortcuts, Office documents,
OneNote files and PDFs. What it cannot open is named in the report: unpack that yourself in the analysis machine and analyze the folder.

A case takes about a minute. Results go to `out/<name>/` in the current folder unless you pass `-o`.
`--fast` is quicker but can miss addresses that are assembled in code, so do not rely on it for a verdict.

## 3. Read the result

This is the summary of a real case. The addresses are written with `[.]` here so that nobody clicks them.

```
teniodl: 2 files, 1 PE files unpacked

Suspicion: high
  TenioDL_core.dll: finds 68 Windows functions by hash instead of by name (first at RVA 0x3d43e)
  zymophore.db: encrypted container that slk unpacked (teniodl_db) (file offset 0x0)
  teniodl_db/blob3_pe_4841.pe_: program taken out of an encrypted container (blob3+0x12e9)

Flagged files
  TenioDL_core.dll: SIGNED BUT TAMPERED; export RVA outside .text
  zymophore.db: encrypted/compressed container (entropy>7.9)

Network
  ipv4         112[.]213[.]111[.]93   [unpacked payload: teniodl_db/blob3_pe_4841.pe_ stack string in fn 140003680]
  port         9090   [unpacked payload: teniodl_db/blob3_pe_4841.pe_ constant at 1400036b2 in fn 140003680; inferred: stored beside 112[.]213[.]111[.]93; its users reach htons in fn 140005c00; built-in default, other code can replace it]
  domain       p2pupdate[.]gamedl[.]qq[.]com   [signed file, changed after signing: TenioDL_core.dll file offset 0x52250]
```

- **Suspicion:** how suspicious each file is, with the strongest reason and its place. `report.md` lists all reasons.
- **Flagged files:** the DLL was changed after it was signed, and the data file is encrypted.
- **Network:** the text in brackets says what kind of file each address was found in, then where. The first
  was hidden in the unpacked payload: a strong lead. The domain is in a tampered copy of a Tencent DLL and looks
  like the vendor's own update server: check before blocking it.
- **`inferred` port:** `slk` found the number beside the address in the code and followed it to the network calls. It is
  the built-in default, and here the program can switch to another one while running.
- **Incomplete** or **Skipped**, if shown, lists what could not be checked.

| Level | Meaning |
|---|---|
| `high` | Something ordinary files do not do, or several strong signs. Treat it as malicious until shown otherwise |
| `medium` | One strong sign or several weaker ones. Ordinary installers, Excel add-ins and PDF forms get this too, and so does a genuine program used to start a bad DLL |
| `low` | A weak sign. Common in ordinary files |
| `nothing found` | None of the signs `slk` knows. **It does not mean safe** |
| `not judged` | Part of the file could not be read: packed, encrypted or an unsupported format |

Use `found_in`, shown in the brackets above and as the last column of `iocs.csv`, to decide what to check first:

| `found_in` | Meaning |
|---|---|
| `decrypted config`, `unpacked payload` | From the hidden malware itself. The strongest leads |
| `hidden text in a script or document` | Was hidden by joining, encoding or reversing text. A strong lead if the file is rated `high` |
| `script or document` | Readable text. Often a harmless link. Check each one |
| `unsigned file`, `data file` | No signature to go by. Check each one |
| `signed file, changed after signing` | A mix of the vendor's data and the attacker's. Check each one |
| `signed file, hash matches` | Most likely the vendor's own. Do not block without checking |
| `signed file, hash not checked` | `slk` could not read the signature. Treat it as unsigned |

`found_in` is a fact, not a verdict. Attackers also use genuine signed programs, and `slk` does not check who signed a file.
It also does not search the signature block of a signed file, where data can be hidden without breaking the signature.

An empty result does not mean the file is safe. It can be a family `slk` does not know.

| File | Use |
|---|---|
| `report.md` | The full report, with the position of every finding |
| `detect` folder | Rules and lists ready for scanners and firewalls: see step 4 |
| `iocs.csv` | Every hash and address found, including harmless ones, so do not load it into a firewall. Copy values from here, not by hand. `found_in` says what kind of file each came from |
| `rules.yar` | Draft YARA rules for analysts. They can match harmless programs; scan with `detect/scan.yar` instead |
| Other folders | Unpacked payloads and pseudocode. Handle as malware |

## 4. Scan for it and block it

`slk analyze` also writes a `detect` folder with files that scanners and firewalls can load.

**Scan a computer or a shared folder.** This needs no other software. It only reports; it deletes nothing:

```bash
slk scan out/case1 /path/to/check
slk scan --inside out/case1 /path/to/check
```

`--inside` also opens archives and documents. It is slower, but Office macros and scripts in ZIP files can only be found this way.

`FOUND` lines name the file and the rule that matched. ClamAV and YARA can use the same rules:

```bash
clamscan -d out/case1/detect/scan.yar -d out/case1/detect/clamav.hsb -r /path/to/check
yara -r out/case1/detect/scan.yar /path/to/check
```

**Block the addresses.** The lists have one entry per line, the form that most firewalls import:

| File | Use |
|---|---|
| `block-ip.txt`, `block-domain.txt`, `block-url.txt` | Firewall lists, for example a Palo Alto External Dynamic List, a FortiGate threat feed or an OPNsense alias; the domain list also suits DNS filters |
| `suricata.rules` | Alerts for the same addresses in Suricata. They warn; they do not block |
| `scan.yar` | YARA rules for the malware and its variants, also for scripts, macros and shortcuts. Rules ending in `_inside` need `slk scan --inside` |
| `clamav.hsb`, `sha256.txt` | Hashes of the exact files, for ClamAV, antivirus and EDR products |
| `held-back.csv` | What was found but not listed, with the reason |

Firewalls usually fetch a list from a web address, so put the files on a web server inside your network. Merge several cases into one
folder first. Entries in `allow.txt`, one per line, are left out every time; a domain also covers its subdomains:

```bash
slk feed out/case1 out/case2 -o feed
slk feed out/case1 out/case2 -o feed --allow allow.txt
```

- **Read `held-back.csv`.** `slk` lists only what it can tie to the attacker. Genuine signed programs, vendor domains, public services
  and plain text addresses are held back. A real C2 address can be among them: check it, then add it to your firewall yourself.
- **Alert first, block later.** Use the rules in report-only mode for a few days before you let a product delete files or cut connections.
- **Addresses change owners.** Remove IP addresses after a few months unless you still see them in use.
- **This does not replace antivirus.** The rules find the cases you analysed and close variants, nothing else. Without `--inside`
  they do not look inside ZIP files, and `slk scan` never opens disk images.

## 5. Let an AI do the follow-up (optional)

`slk` includes a guide for AI agents. Install it once:

```bash
slk skill --install
slk skill --install ~/.claude/skills
```

The first command covers agents that read the shared folder `~/.agents/skills`, such as Codex, Gemini CLI and
GitHub Copilot. The second is for Claude Code. Then open a new chat and ask:

> Is this image malicious, and what is its C2 address and port? /path/to/suspicious.img

If the agent does not pick up the guide, tell it: "run `slk skill` and follow it". AI can make mistakes, so compare
the addresses in its answer with `iocs.csv` before you block anything. What the agent reads is sent to its provider.

To keep the case on your own computer, use a local model instead: see step 7.

## 6. Look deeper (optional)

Decompiling turns a function into readable pseudocode. It runs in an offline virtual machine and needs a Mac with
Apple silicon. On Windows and Linux this one step is skipped, and everything else works. Set it up once:

```bash
brew install ghidra container
container system start
slk build-sandbox
```

After that, `slk analyze` decompiles the main loader functions and the ones that handle a C2 address by itself. To
check the inferred port in the case above, decompile the function named in the summary:

```bash
slk decompile out/teniodl/teniodl_db/blob3_pe_4841.pe_ 0x140003680
```

The pseudocode stores `0x2382` next to the address, which is 9090 in decimal. `xrefs` shows what uses it:

```bash
slk xrefs out/teniodl/teniodl_db/blob3_pe_4841.pe_ 0x14003e130
```

Run `slk --help` for the other commands.

## 7. Explain a case with a model on your computer (optional)

`slk explain` asks a small local model to put a finished analysis in plain words. Nothing leaves the computer. It needs
[Ollama](https://ollama.com); start the Ollama app, or run this and leave the window open:

```bash
ollama serve
```

**Get a model, once.** Download one (about 7.6 GB):

```bash
ollama pull qwen3.5:9b
```

Or use a `.gguf` file you already have. Create a text file named `Modelfile` with this one line:

```
FROM /path/to/model.gguf
```

Then import it. Ollama makes its own copy, so this takes as much disk space again:

```bash
ollama create mymodel -f Modelfile
```

**Explain a case.** Analyze first, then give `slk explain` the output folder:

```bash
slk analyze case1/ -o out/case1
slk explain out/case1 --model mymodel
slk explain out/case1 --model mymodel --lang zh-TW
```

`ollama list` shows the model names. With only one model installed, `--model` can be left out. It takes well under a minute on a recent
Mac and longer on a computer without a fast graphics chip. The page is printed and saved as `ai_explanation.md` in the same folder:

| Part | Written by | Use it for |
|---|---|---|
| Findings | `slk` | Addresses, ports and flagged files, each with its source |
| Open points | `slk` | What to check before you block anything |
| AI explanation | the model | Understanding the case. Not evidence |

- **The model makes mistakes.** In tests it often credited the EXE with work the DLL does. Check its steps against `report.md`.
- **`[not in the report]`** marks an address, port, hash or file name the model got wrong or made up. Do not use it.
  Wrong reasoning about real values is not marked.
- **One case at a time.** With several disk images in one report, the model mixes them up.
- Ollama's cloud models are refused, because they would send the report away.

## Update and uninstall

Installed with one click or from the portable zip on Windows: run the install line again, it replaces the folder.
Installed with uv:

```bash
uv tool upgrade sideload-kit
slk skill --install --force
slk skill --install ~/.claude/skills --force
```

`--force` replaces the installed guide, including any changes you made to it. To remove the tool:

```bash
uv tool uninstall sideload-kit
```

## Problems

| Message | What to do |
|---|---|
| `UNREADABLE, NOT ANALYSED` | Antivirus probably blocked the file. Work in an isolated virtual machine and exclude one sample folder there. Do not turn protection off on a work computer |
| `Skipped: decompilation (...)` | The sandbox is not ready. The rest of the result is valid. See step 6 |
| `is not a PE file` | That command takes an EXE or DLL. Use `slk analyze` for images and data files |
| `NOT OPENED: ...` | `slk` cannot read that part, for example an archive with an unknown password. Unpack it in the analysis machine and analyze the folder |
| `PACKED: ...` | The program is compressed or protected and `slk` saw little of it. Do not read an empty result as harmless |
| `... has no detection files` | The folder comes from an older version. Run `slk analyze` on the samples again |
| `several inputs are named ...` | Two files share a name. Analyze them separately |
| `exists and differs; use --force` | An older or edited guide is installed. Add `--force` to replace it |
| `no model server at ...` | Start Ollama, then run `slk explain` again. Everything else in `slk` works without it |
| `choose a model with --model` | Add `--model` and one of the names listed in the message |
| `the report needs a context of ...` | Analyze fewer files at once, or raise `--ctx` if the computer has enough memory |
| `no answer within ... seconds` | Use a smaller model, or a longer limit such as `--timeout 1800` |
| `no Ghidra at ...` | Install Ghidra, or set `GHIDRA_INSTALL_DIR` to its folder |
