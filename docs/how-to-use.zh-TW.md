# slk 使用說明

[English](how-to-use.md) | 繁體中文

`slk` 用來分析可疑的 Windows 檔案、資料夾或映像檔，回答三個問題：是不是 DLL 側載攻擊、裡面藏了什麼、會連到哪裡。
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

`slk` 可以在 Windows（64 位元 Intel 或 AMD）、macOS 和 Linux 上執行。需要 Python 3.11 以上，並用 [uv](https://docs.astral.sh/uv/) 安裝。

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
slk analyze case1/
slk analyze setup.exe helper.dll data.bin -o out/case1
```

一個案例大約一分鐘。沒有指定 `-o` 時，結果會放在目前資料夾的 `out/<名稱>/`。
`--fast` 比較快，但可能漏掉在程式碼裡組合出來的位址，所以不要只靠它下結論。

## 3. 看懂結果

以下是一個真實案例的摘要。這裡的位址用 `[.]` 表示，避免有人誤點。

```
teniodl: 2 files, 1 PE files unpacked

Flagged files
  TenioDL_core.dll: SIGNED BUT TAMPERED; export RVA outside .text
  zymophore.db: encrypted/compressed container (entropy>7.9)

Network
  ipv4         112[.]213[.]111[.]93   [unpacked payload: teniodl_db/blob3_pe_4841.pe_ stack string in fn 140003680]
  port         9090   [unpacked payload: teniodl_db/blob3_pe_4841.pe_ constant at 1400036b2 in fn 140003680; inferred: stored beside 112[.]213[.]111[.]93; its users reach htons in fn 140005c00; built-in default, other code can replace it]
  domain       p2pupdate[.]gamedl[.]qq[.]com   [signed file, changed after signing: TenioDL_core.dll file offset 0x52250]
```

- **Flagged files（可疑檔案）：** DLL 在簽章之後被改過，資料檔則是加密的。
- **Network（網路位址）：** 方括號裡先寫位址來自哪一種檔案，再寫位置。第一個藏在解出來的惡意程式裡，是很強的線索。
  網域則在被竄改的騰訊 DLL 裡，看起來是原廠的更新伺服器，封鎖前要先查證。
- **標示 `inferred` 的連接埠：** 這是推論出來的。`slk` 在程式碼裡找到存在位址旁邊的數字，並追到連線的地方。
  它是程式內建的預設值，這個案例在執行時可能會換成別的。
- 如果出現 **Incomplete** 或 **Skipped**，後面會列出沒能檢查的部分。

`found_in` 就是上面方括號裡的來源，也是 `iocs.csv` 的最後一欄，可以用來決定先查哪些：

| `found_in` | 意思 |
|---|---|
| `decrypted config`, `unpacked payload` | 來自解密後的設定檔或惡意程式，是最強的線索 |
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
| `iocs.csv` | 雜湊值和位址，用來封鎖和搜尋。請從這裡複製，不要手動輸入。`found_in` 欄寫明每一筆來自哪一種檔案 |
| `rules.yar` | YARA 規則草稿，使用前先用正常檔案測試 |
| 其他資料夾 | 解出來的惡意程式和虛擬碼，請當成惡意程式處理 |

## 4. 讓 AI 接手追查（選用）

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

**案件資料不想離開這台電腦時：** 安裝並啟動 [Ollama](https://ollama.com) 後，可以請本機的小模型把分析結果寫成白話說明：

```bash
ollama pull qwen3.5:9b
slk explain out/teniodl --model qwen3.5:9b
slk explain out/teniodl --model qwen3.5:9b --lang zh-TW
```

結果是同一個資料夾裡的 `ai_explanation.md`。位址表和「還不能確定的事」由 `slk` 產生，只有「AI 說明」底下的文字是模型寫的。
文字裡如果有報告中沒有的位址、雜湊值或檔名，會標上 `[報告裡沒有]`，但 `slk` 無法檢查推論對不對，而小模型確實會寫錯細節。
請一次只說明一個案件：一份報告有好幾個映像檔時，模型會把它們混在一起。
報告只會傳給這台電腦上的伺服器，Ollama 的雲端模型會被拒絕。

## 5. 深入分析（選用）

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

## 更新與移除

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
| `Skipped: decompilation (...)` | 沙箱還沒準備好，其他結果仍然有效。請看步驟 5 |
| `is not a PE file` | 這個指令只接受 EXE 或 DLL。映像檔和資料檔請用 `slk analyze` |
| `several inputs are named ...` | 有兩個檔案同名，請分開分析 |
| `exists and differs; use --force` | 已裝了較舊或改過的指引，加上 `--force` 可以覆蓋 |
| `no model server at ...` | 啟動 Ollama 再執行一次 `slk explain`。`slk` 的其他功能不需要它 |
| `no Ghidra at ...` | 安裝 Ghidra，或把 `GHIDRA_INSTALL_DIR` 設成它的資料夾 |
