# slk 使用說明

[English](how-to-use.md) | 繁體中文

`slk` 用來分析可疑的 Windows 檔案、郵件附件、資料夾或映像檔，回答三個問題：有多可疑、為什麼，裡面藏了什麼，會連到哪裡。
它從頭到尾都不會執行樣本。

## 開始之前

- **把所有樣本當成真的惡意程式**，輸出資料夾也一樣，裡面有解出來的惡意程式。
- 不要在 Dropbox、OneDrive、iCloud 或 git 資料夾裡操作，以免不小心同步或分享出去。
- 不要雙擊或掛載可疑的 ISO、IMG 檔。`slk` 會直接讀取。
- 不要開啟、ping 或查詢找到的位址，這可能會驚動攻擊者。
- 防毒軟體可能會刪除輸出資料夾裡的檔案，這是正常的。
- **在 Windows 上，解出來的惡意程式真的能執行**，所以請用獨立的分析電腦或虛擬機，不要用平常工作的電腦。
  從映像檔取出的檔案，檔名後面會加上 `_`，雙擊不會啟動。請不要把檔名改回來。

## 1. 安裝

`slk` 可以在 Windows（64 位元 Intel 或 AMD）、macOS 和 Linux 上執行。

**一鍵安裝。** Windows 請在 PowerShell 執行：

```powershell
irm https://raw.githubusercontent.com/rudinyu/sideload-kit/master/install.ps1 | iex
```

它會下載最新 release 的可攜式 zip（裡面已含 Python，不需要另外安裝任何東西），解壓到
`%LOCALAPPDATA%\Programs\sideload-kit`，把該資料夾加進 PATH，並安裝給 AI 代理用的指南。
也可以自己到 [releases 頁面](https://github.com/rudinyu/sideload-kit/releases) 下載 `slk-portable-win64-<版本>.zip`，
解壓到任何地方，在該資料夾執行 `slk.cmd`。

Mac 或 Linux：

```bash
curl -LsSf https://raw.githubusercontent.com/rudinyu/sideload-kit/master/install.sh | sh
```

完成後開一個新的終端機。以下是手動安裝方式，使用 [uv](https://docs.astral.sh/uv/)，需要 Python 3.11 以上。

Mac：

```bash
brew install uv
```

Windows 請在 PowerShell 執行，完成後開一個新視窗：

```powershell
winget install --id astral-sh.uv -e
```

接下來各系統都一樣：

```bash
uv tool install git+https://github.com/rudinyu/sideload-kit
slk --version
```

如果找不到 `slk` 指令，執行 `uv tool update-shell`，再開一個新的終端機。

## 2. 分析

把一起收到的檔案全部給它：EXE、DLL 和資料檔，或整個映像檔。

```bash
slk analyze suspicious.img
slk analyze mail-attachment.zip
slk analyze case1/
slk analyze setup.exe helper.dll data.bin -o out/case1
```

它會打開 ZIP、7-Zip、RAR、CAB（包含分割檔）、ISO、IMG、虛擬硬碟（VHD、VHDX）、說明檔（CHM）和安裝檔（MSI、NSIS），以及用 PyInstaller 做成的 Python 程式，檢查裡面的檔案。它也看得懂程式、腳本（包含 VBE、JSE）、捷徑、Office 文件、OneNote 和 PDF。
分割檔請把每一份都放在同一個資料夾，一起分析。
打不開的部分會寫在報告裡，請在分析用的電腦上自己解開，再分析整個資料夾。

一個案例大約一分鐘。沒有指定 `-o` 時，結果會放在目前資料夾的 `out/<名稱>/`。
`--fast` 比較快，但可能漏掉在程式碼裡組合出來的位址，所以不要只靠它下結論。

## 3. 看懂結果

以下是一個真實案例的摘要。這裡的位址用 `[.]` 表示，避免有人誤點。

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

- **Suspicion（可疑程度）：** 每個檔案有多可疑，附上最主要的理由和位置。全部理由寫在 `report.md`。
- **Flagged files（有標記的檔案）：** DLL 在簽章之後被改過，資料檔則是加密的。
- **Network（網路位址）：** 方括號裡先寫位址來自哪一種檔案，再寫位置。第一個藏在解出來的惡意程式裡，是很強的線索。
  網域則在被竄改的騰訊 DLL 裡，看起來是原廠的更新伺服器，封鎖前要先查證。
- **標示 `inferred` 的連接埠：** 這是推論出來的。`slk` 在程式碼裡找到存在位址旁邊的數字，並追到連線的地方。
  它是程式內建的預設值，這個案例在執行時可能會換成別的。
- 如果出現 **Incomplete** 或 **Skipped**，後面會列出沒能檢查的部分。

| 可疑程度 | 意思 |
|---|---|
| `high` | 高。有正常檔案不會做的事，或有好幾個明顯跡象。在證明無害之前，請當成惡意檔案 |
| `medium` | 中。有一個明顯跡象，或幾個較弱的跡象。一般的安裝程式、Excel 增益集和 PDF 表單也會得到這個等級，被借來啟動惡意 DLL 的正版程式也是 |
| `low` | 低。只有微弱的跡象，正常檔案也常見 |
| `nothing found` | 沒有發現 `slk` 認得的跡象，**不代表安全** |
| `not judged` | 無法判斷。有一部分讀不到，例如加殼、加密或不支援的格式 |

`found_in` 就是上面方括號裡的來源，也是 `iocs.csv` 的最後一欄，可以用來決定先查哪些：

| `found_in` | 意思 |
|---|---|
| `decrypted config`, `unpacked payload` | 來自解密後的設定檔或惡意程式，是最強的線索 |
| `hidden text in a script or document` | 原本用拆字、編碼或反轉藏起來的文字。檔案是 `high` 時，是很強的線索 |
| `script or document` | 直接看得到的文字，常常只是無害的連結，要逐一查證 |
| `unsigned file`, `data file` | 沒有簽章可以參考，要逐一查證 |
| `signed file, changed after signing` | 簽章後被改過，原廠和攻擊者的內容混在一起，要逐一查證 |
| `signed file, hash matches` | 多半是原廠自己的內容，沒查證前不要封鎖 |
| `signed file, hash not checked` | `slk` 讀不懂這個簽章，請當成沒有簽章 |

`found_in` 只說明來源，不是判決。攻擊者也會利用真正的簽章程式，而且 `slk` 不會檢查簽章的人是誰。
它也不會搜尋檔案的簽章區，那裡可以藏資料而不破壞簽章。

沒有找到東西不代表檔案安全，也可能是 `slk` 還不認得的家族。

| 檔案 | 用途 |
|---|---|
| `report.md` | 完整報告，每項發現都附上位置 |
| `detect` 資料夾 | 可以直接給掃毒軟體和防火牆使用的規則和清單，請看步驟 4 |
| `iocs.csv` | 找到的所有雜湊值和位址，也包含無害的，所以不要整份匯入防火牆。請從這裡複製，不要手動輸入。`found_in` 欄寫明每一筆來自哪一種檔案 |
| `rules.yar` | 給分析人員參考的 YARA 草稿，可能誤中正常程式。掃描請改用 `detect/scan.yar` |
| 其他資料夾 | 解出來的惡意程式和虛擬碼，請當成惡意程式處理 |

## 4. 掃描與封鎖

`slk analyze` 也會產生 `detect` 資料夾，裡面的檔案可以直接給掃毒軟體和防火牆使用。

**掃描電腦或共用資料夾。** 不需要其他軟體。它只會回報，不會刪除任何檔案：

```bash
slk scan out/case1 /path/to/check
slk scan --inside out/case1 /path/to/check
```

加上 `--inside` 會一併打開壓縮檔和文件。速度較慢，但 Office 巨集和 ZIP 裡的腳本只有這樣才找得到。

`FOUND` 後面是檔案名稱和符合的規則。ClamAV 和 YARA 也能用同一組規則：

```bash
clamscan -d out/case1/detect/scan.yar -d out/case1/detect/clamav.hsb -r /path/to/check
yara -r out/case1/detect/scan.yar /path/to/check
```

**封鎖位址。** 清單每行一筆，是多數防火牆可以匯入的格式：

| 檔案 | 用途 |
|---|---|
| `block-ip.txt`, `block-domain.txt`, `block-url.txt` | 防火牆封鎖清單，例如 Palo Alto 的 External Dynamic List、FortiGate 的 threat feed、OPNsense 的 alias。網域清單也適合 DNS 過濾 |
| `suricata.rules` | 給 Suricata 用的警示規則，針對同一批位址。只會警示，不會封鎖 |
| `scan.yar` | YARA 規則，可以抓到惡意程式和它的變種，也包含腳本、巨集和捷徑。名稱以 `_inside` 結尾的規則要用 `slk scan --inside` |
| `clamav.hsb`, `sha256.txt` | 檔案本身的雜湊值，給 ClamAV、防毒軟體和 EDR 使用 |
| `held-back.csv` | 有找到但沒有列入的項目，附上原因 |

防火牆通常會從一個網址定時抓清單，所以請把檔案放在內部的網頁伺服器上。有好幾個案件時，先合併成一個資料夾。
寫在 `allow.txt` 裡的項目每次都會排除，一行一個，寫網域時也包含它的子網域：

```bash
slk feed out/case1 out/case2 -o feed
slk feed out/case1 out/case2 -o feed --allow allow.txt
```

- **請看 `held-back.csv`。** `slk` 只列出能確定和攻擊者有關的項目。真正的簽章程式、原廠網域、公共服務和明文位址都會保留不列。
  真正的 C2 也可能在裡面，請查證後再自己加進防火牆。
- **先警示，再封鎖。** 先用只回報的模式觀察幾天，再讓產品自動刪檔或斷線。
- **IP 會換主人。** 幾個月後如果沒有再看到連線，就把它移除。
- **這不能取代防毒軟體。** 規則只能找到你分析過的案件和相近的變種。沒加 `--inside` 時不會檢查 ZIP 裡面的檔案；`slk scan` 一律不打開映像檔。

## 5. 讓 AI 接手追查（選用）

`slk` 內附一份給 AI 看的指引，安裝一次就好：

```bash
slk skill --install
slk skill --install ~/.claude/skills
```

第一行適用於會讀共用資料夾 `~/.agents/skills` 的 AI，例如 Codex、Gemini CLI 和 GitHub Copilot。第二行給 Claude Code 用。
接著開一個新對話，直接問：

> 這個映像檔是不是惡意的？C2 的位址和連接埠是什麼？ /路徑/suspicious.img

如果 AI 沒有使用這份指引，就跟它說：「執行 `slk skill` 並照著做」。AI 可能出錯，封鎖任何位址之前，
請先和 `iocs.csv` 核對。另外，AI 讀到的內容會傳給它的服務商。

不想讓案件資料離開這台電腦，可以改用本機模型，請看步驟 7。

## 6. 深入分析（選用）

反編譯可以把函式轉成看得懂的虛擬碼。它在離線的虛擬機裡執行，需要 Apple 晶片的 Mac。
在 Windows 和 Linux 上只會略過這一步，其他功能都能用。只要設定一次：

```bash
brew install ghidra container
container system start
slk build-sandbox
```

之後 `slk analyze` 會自動反編譯主要的載入器函式，以及處理 C2 位址的函式。以上面的案例來說，想核對推論出來的連接埠，
就反編譯摘要裡提到的函式：

```bash
slk decompile out/teniodl/teniodl_db/blob3_pe_4841.pe_ 0x140003680
```

虛擬碼在位址旁邊存了 `0x2382`，換成十進位就是 9090。用 `xrefs` 可以查出哪些程式碼用到它：

```bash
slk xrefs out/teniodl/teniodl_db/blob3_pe_4841.pe_ 0x14003e130
```

其他指令請看 `slk --help`。

## 7. 用自己電腦上的模型說明案件（選用）

`slk explain` 會請本機的小模型把分析結果寫成白話說明，資料不會離開這台電腦。它需要 [Ollama](https://ollama.com)。
請先開啟 Ollama 應用程式，或執行下面這行並讓視窗開著：

```bash
ollama serve
```

**準備模型，只要一次。** 可以下載一個（約 7.6 GB）：

```bash
ollama pull qwen3.5:9b
```

也可以用你已經有的 `.gguf` 檔。建立一個名為 `Modelfile` 的文字檔，內容只有這一行：

```
FROM /path/to/model.gguf
```

再匯入。Ollama 會自己存一份複本，所以會再占用同樣大小的空間：

```bash
ollama create mymodel -f Modelfile
```

**說明案件。** 先分析，再把輸出資料夾交給 `slk explain`：

```bash
slk analyze case1/ -o out/case1
slk explain out/case1 --model mymodel
slk explain out/case1 --model mymodel --lang zh-TW
```

用 `ollama list` 可以查模型名稱。只裝了一個模型時，可以省略 `--model`。較新的 Mac 不到一分鐘就會完成，沒有快速顯示晶片的電腦會比較久。
結果會顯示在畫面上，並存成同一個資料夾裡的 `ai_explanation.md`：

| 部分 | 誰寫的 | 用途 |
|---|---|---|
| 分析結果 | `slk` | 位址、連接埠和可疑檔案，都附上來源 |
| 還不能確定的事 | `slk` | 封鎖之前要先查證的事 |
| AI 說明 | 模型 | 幫助看懂案件，不能當證據 |

- **模型會寫錯。** 實測時，它常把 DLL 做的事說成是 EXE 做的。請用 `report.md` 核對它寫的步驟。
- **`[報告裡沒有]`** 表示這個位址、連接埠、雜湊值或檔名是模型寫錯或編造的，請不要使用。
  如果值是真的、推論是錯的，就不會標出來。
- **一次只說明一個案件。** 一份報告有好幾個映像檔時，模型會把它們混在一起。
- Ollama 的雲端模型會把報告傳出去，所以會被拒絕。

## 更新與移除

Windows 用一鍵安裝或可攜式 zip 裝的：再執行一次安裝指令，它會整個資料夾換新。用 uv 裝的：

```bash
uv tool upgrade sideload-kit
slk skill --install --force
slk skill --install ~/.claude/skills --force
```

`--force` 會覆蓋已安裝的指引，包括你自己改過的內容。要移除工具：

```bash
uv tool uninstall sideload-kit
```

## 常見問題

| 訊息 | 怎麼處理 |
|---|---|
| `UNREADABLE, NOT ANALYSED` | 檔案可能被防毒軟體擋住。請在隔離的虛擬機裡操作，只排除一個樣本資料夾。不要在工作用的電腦上關閉防護 |
| `Skipped: decompilation (...)` | 沙箱還沒準備好，其他結果仍然有效。請看步驟 6 |
| `is not a PE file` | 這個指令只接受 EXE 或 DLL。映像檔和資料檔請用 `slk analyze` |
| `NOT OPENED: ...` | `slk` 讀不到這個部分，例如密碼不明的壓縮檔。請在分析用的電腦上解開，再分析整個資料夾 |
| `PACKED: ...` | 程式被壓縮或保護過，`slk` 只看到一小部分。沒有發現不等於無害 |
| `... has no detection files` | 這個資料夾是舊版產生的，請對樣本重新執行 `slk analyze` |
| `several inputs are named ...` | 有兩個檔案同名，請分開分析 |
| `exists and differs; use --force` | 已裝了較舊或改過的指引，加上 `--force` 可以覆蓋 |
| `no model server at ...` | 啟動 Ollama 再執行一次 `slk explain`。`slk` 的其他功能不需要它 |
| `choose a model with --model` | 加上 `--model` 和訊息裡列出的其中一個名稱 |
| `the report needs a context of ...` | 一次分析少一點檔案；電腦記憶體夠的話，也可以調高 `--ctx` |
| `no answer within ... seconds` | 換小一點的模型，或延長時間，例如 `--timeout 1800` |
| `no Ghidra at ...` | 安裝 Ghidra，或把 `GHIDRA_INSTALL_DIR` 設成它的資料夾 |
