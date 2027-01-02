# One-click install of sideload-kit (`slk`) on Windows (64-bit), in PowerShell:
#
#   irm https://raw.githubusercontent.com/rudinyu/sideload-kit/master/install.ps1 | iex
#
# Default: downloads the portable zip of the latest GitHub release (Python included, nothing else
# needed), unpacks it under %LOCALAPPDATA%\Programs\sideload-kit, adds that folder to the user PATH and
# installs the AI-agent guide (~\.agents\skills, and ~\.claude\skills if that folder exists).
# Run from a checkout (.\install.ps1), or with $env:SLK_SOURCE=<git url or folder>, it installs that
# source with uv instead (uv is installed first if missing). $env:SLK_NO_SKILL=1 skips the guide.
# Nothing here runs a sample.
$ErrorActionPreference = 'Stop'
$Repo = 'rudinyu/sideload-kit'
$Dest = Join-Path $env:LOCALAPPDATA 'Programs\sideload-kit'

function Say($s) { Write-Host $s }
function Die($s) { Write-Error "install.ps1: $s"; exit 1 }
function Refresh-Path {
    $env:Path = [Environment]::GetEnvironmentVariable('Path', 'User') + ';' + [Environment]::GetEnvironmentVariable('Path', 'Machine') + ';' + $env:Path
}
function Add-UserPath($dir) {
    $user = [Environment]::GetEnvironmentVariable('Path', 'User')
    if (-not (($user -split ';') -contains $dir)) {
        [Environment]::SetEnvironmentVariable('Path', ($user.TrimEnd(';') + ';' + $dir).TrimStart(';'), 'User')
    }
    $env:Path = "$dir;$env:Path"
}
function Install-Skill($slk) {
    if ($env:SLK_NO_SKILL -eq '1') { return }
    Say '== installing the agent guide'
    & $slk skill --install --force
    $claude = Join-Path $HOME '.claude\skills'
    if (Test-Path $claude) { & $slk skill --install $claude --force }
}

# --- A. portable zip from the latest release (default) -------------------------------------
function Install-Portable {
    if (-not [Environment]::Is64BitOperatingSystem) { Die 'the portable build is 64-bit only; use the uv route ($env:SLK_SOURCE)' }
    Say "== looking up the latest release of $Repo"
    $rel = Invoke-RestMethod "https://api.github.com/repos/$Repo/releases/latest" -Headers @{ 'User-Agent' = 'sideload-kit-install' }
    $asset = $rel.assets | Where-Object { $_.name -like 'slk-portable-win64-*.zip' } | Select-Object -First 1
    if (-not $asset) { return $false }
    $sum = $rel.assets | Where-Object { $_.name -eq ($asset.name + '.sha256') } | Select-Object -First 1
    $tmp = Join-Path ([IO.Path]::GetTempPath()) $asset.name
    Say "== downloading $($asset.name) ($([math]::Round($asset.size / 1MB)) MB)"
    Invoke-WebRequest $asset.browser_download_url -OutFile $tmp -UseBasicParsing
    if ($sum) {
        $want = ((Invoke-WebRequest $sum.browser_download_url -UseBasicParsing).Content -split '\s+')[0]
        $have = (Get-FileHash $tmp -Algorithm SHA256).Hash
        if ($want -ne $have) { Die "sha256 of $($asset.name) is $have, release says $want" }
    }
    Say "== unpacking into $Dest"
    $stage = Join-Path ([IO.Path]::GetTempPath()) ('slk-unpack-' + [IO.Path]::GetRandomFileName())
    Expand-Archive $tmp -DestinationPath $stage -Force
    $inner = Join-Path $stage 'slk-portable-win64'
    if (-not (Test-Path (Join-Path $inner 'slk.cmd'))) { Die 'zip layout not recognised (no slk-portable-win64\slk.cmd)' }
    if (Test-Path $Dest) { Remove-Item $Dest -Recurse -Force }
    New-Item -ItemType Directory -Path (Split-Path $Dest) -Force | Out-Null
    Move-Item $inner $Dest
    Remove-Item $stage -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item $tmp -Force -ErrorAction SilentlyContinue
    Add-UserPath $Dest
    $slk = Join-Path $Dest 'slk.cmd'
    Say "== $(& $slk --version)"
    Install-Skill $slk
    return $true
}

# --- B. uv tool install (checkout, $env:SLK_SOURCE, or no release yet) -----------------------
function Install-Uv($src) {
    if (-not (Get-Command uv -ErrorAction SilentlyContinue)) {
        if (Get-Command winget -ErrorAction SilentlyContinue) {
            Say '== installing uv with winget'
            winget install --id astral-sh.uv -e --accept-source-agreements --accept-package-agreements
        } else {
            Say '== installing uv (https://astral.sh/uv)'
            Invoke-RestMethod https://astral.sh/uv/install.ps1 | Invoke-Expression
        }
        Refresh-Path
        if (-not (Get-Command uv -ErrorAction SilentlyContinue)) { Die 'uv was installed but is not on PATH; open a new PowerShell window and run this script again' }
    }
    Say "== uv $((uv --version) -replace '^uv ', '')"
    Say "== installing sideload-kit from $src"
    uv tool install --force --python '>=3.11' $src
    if ($LASTEXITCODE -ne 0) { Die 'uv tool install failed' }
    uv tool update-shell 2>$null | Out-Null
    Refresh-Path
    $bindir = (uv tool dir --bin 2>$null)
    if ($bindir) { $env:Path = "$bindir;$env:Path" }
    if (-not (Get-Command slk -ErrorAction SilentlyContinue)) { Die "slk is installed in $bindir but not on PATH; open a new PowerShell window" }
    Say "== $(slk --version)"
    Install-Skill 'slk'
}

$src = $env:SLK_SOURCE
if (-not $src -and $PSScriptRoot) {
    $pyproject = Join-Path $PSScriptRoot 'pyproject.toml'
    if ((Test-Path $pyproject) -and (Select-String -Path $pyproject -Pattern '^name = "sideload-kit"' -Quiet)) { $src = $PSScriptRoot }
}
if ($src) {
    Install-Uv $src
} elseif (-not (Install-Portable)) {
    Say '== no portable zip in the latest release; installing with uv instead'
    Install-Uv "git+https://github.com/$Repo"
}

Say ''
Say 'Done. Open a new PowerShell window, then:  slk analyze suspicious.img'
