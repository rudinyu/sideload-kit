"""Module 3 helper: what a program is able to do, judged by the Windows functions it can reach, and how it was built.

analyze(pe, by_hash) groups functions that only mean something together (writing into another process AND starting a thread there). A function can be
reached in three ways: the import table, a name kept as text for GetProcAddress, or a hash (apihash). Having a capability is not proof of using it.
Also: packers, self-made installers and scripts turned into programs, .NET.
"""
from __future__ import annotations
import re, struct
from .pe_load import PEImage

_G = lambda s: frozenset(s.split())
_OPENS = _G('OpenProcess CreateProcess NtOpenProcess CreateProcessAsUser CreateProcessInternal')
_NET = _G('InternetOpenUrl HttpSendRequest HttpSendRequestEx WinHttpSendRequest WSAStartup WSASocket connect WSAConnect getaddrinfo InternetConnect InternetReadFile WinHttpReadData WinHttpConnect')
RULES = (                                                    # (capability, strength, groups: one function of every group is needed)
    ('writes code into another process and starts it', 'strong', (_G('WriteProcessMemory NtWriteVirtualMemory NtMapViewOfSection'), _G('CreateRemoteThread CreateRemoteThreadEx NtCreateThreadEx RtlCreateUserThread QueueUserAPC NtQueueApcThread SetThreadContext Wow64SetThreadContext NtSetContextThread NtUnmapViewOfSection'), _OPENS | _G('VirtualAllocEx NtAllocateVirtualMemory'))),
    ('records keystrokes', 'medium', (_G('GetAsyncKeyState GetKeyState GetRawInputData SetWindowsHookEx'), _G('GetKeyNameText ToUnicode ToUnicodeEx ToAscii ToAsciiEx MapVirtualKey MapVirtualKeyEx GetKeyboardState'), _G('GetForegroundWindow'), _G('GetWindowText'), _G('GetAsyncKeyState SetWindowsHookEx GetRawInputData'))),
    ('takes pictures of the screen', 'weak', (_G('BitBlt StretchBlt'), _G('CreateCompatibleBitmap CreateDIBSection'), _G('GetDesktopWindow CreateDC'), _G('GetDIBits GdipSaveImageToStream GdipSaveImageToFile'))),
    ('reads the clipboard', 'weak', (_G('GetClipboardData'), _G('SetClipboardViewer AddClipboardFormatListener GetClipboardSequenceNumber'))),
    ('reads saved passwords or memory of the login process', 'medium', (_G('CryptUnprotectData MiniDumpWriteDump CredEnumerate LsaRetrievePrivateData SamIConnect LsaEnumerateLogonSessions VaultEnumerateItems'), _G('MiniDumpWriteDump CredEnumerate LsaRetrievePrivateData SamIConnect LsaEnumerateLogonSessions VaultEnumerateItems'), _G('OpenProcess CredEnumerate LsaRetrievePrivateData SamIConnect VaultEnumerateItems LsaEnumerateLogonSessions'))),
    ('installs a Windows service', 'medium', (_G('CreateService'), _G('OpenSCManager'))),
    ('acts as another user', 'weak', (_G('ImpersonateLoggedOnUser DuplicateTokenEx SetThreadToken CreateProcessWithTokenW CreateProcessWithToken CreateProcessAsUser'), _G('OpenProcessToken'), _G('AdjustTokenPrivileges'))),
    ('lists running programs', 'weak', (_G('CreateToolhelp32Snapshot EnumProcesses WTSEnumerateProcesses'), _G('Process32First Process32Next EnumProcesses WTSEnumerateProcesses'))),
    ('encrypts files it searches for', 'weak', (_G('FindFirstFile FindFirstFileEx'), _G('FindNextFile'), _G('CryptEncrypt BCryptEncrypt'), _G('WriteFile'), _G('MoveFile MoveFileEx DeleteFile'))),
    ('looks for a debugger', 'weak', (_G('CheckRemoteDebuggerPresent NtSetInformationThread NtQueryInformationProcess'),)),
    ('downloads a file', 'medium', (_G('URLDownloadToFile URLOpenBlockingStream'),)),
    ('talks to the network', 'weak', (_NET,)),
    ('starts programs', 'weak', (_G('CreateProcess ShellExecute ShellExecuteEx WinExec CreateProcessAsUser'),)))
_TEXT = (                                                    # traces in text; ASCII or UTF-16
    ('starts with Windows', 'medium', r'CurrentVersion\\\\?Run(?:Once)?(?![A-Za-z])|schtasks(?:\.exe)?\s[^\0]{0,40}/create'),
    ('deletes backup copies', 'strong', r'vssadmin(?:\.exe)?\s+delete\s+shadows|wmic(?:\.exe)?\s+shadowcopy\s+delete|recoveryenabled\s+no'),
    ('switches off malware protection', 'strong', r'DisableRealtimeMonitoring|Add-MpPreference\s+-Exclusion|amsiInitFailed'),
    ('knows the script check of malware protection (AMSI)', 'medium', r'AmsiScanBuffer|AmsiScanString'),
    ('runs hidden PowerShell', 'strong', r'powershell(?:\.exe)?\s[^\0]{0,80}-(?:enc\w*|e|ec|w(?:indowstyle)?\s+hidden)\s'))
_WANTED = frozenset().union(*(g for _, _, gs in RULES for g in gs))
_NAMES_RE = re.compile(rb'(?<![A-Za-z0-9_])((?:Nt|Zw)?(?:' + b'|'.join(sorted((n.removeprefix('Nt').encode() for n in _WANTED), key=len, reverse=True)) + rb')[AW]?)\0')
_TEXT_RE = [(w, s, re.compile(p.encode(), re.I)) for w, s, p in _TEXT]

def plain(name: str) -> str:
    """CreateProcessW -> CreateProcess, ZwOpenProcess -> NtOpenProcess."""
    if name.startswith('Zw'): name = 'Nt' + name[2:]
    return name if name in _WANTED else name[:-1] if name[-1:] in 'AW' and name[:-1] in _WANTED else name

def reachable(pe: PEImage, by_hash: dict[str, int]) -> dict[str, tuple[str, int, str]]:
    """{function: (way, RVA, name as written)}; way is 'hash', 'import' or 'text'. by_hash: name -> RVA of the code that looks it up."""
    out: dict[str, tuple[str, int, str]] = {}
    for n, rva in by_hash.items(): out.setdefault(plain(n.split('!')[-1]), ('hash', rva, n.split('!')[-1]))
    for i in pe.imports():
        if i['name']: out.setdefault(plain(i['name']), ('import', i['iat'] - pe.base, i['name']))
    table = {v[2] for v in out.values()} | {s['name'] for s in (pe.exports() or {}).get('symbols', [])}      # a DLL that offers a function names it too
    for m in _NAMES_RE.finditer(pe.img):
        n = m[1].decode()
        if n not in table and plain(n) in _WANTED: out.setdefault(plain(n), ('text', m.start(1), n))
    return out

_PLACE = {'hash': 'looked up by hash at RVA', 'import': 'import table RVA', 'text': 'name in text at RVA'}

def analyze(pe: PEImage, by_hash: dict[str, int]) -> dict:
    """{findings: [{what, strength, where, seen}] like script_x.analyze, built: [text], packed: why or ''}. Offsets are RVAs."""
    have, out = reachable(pe, by_hash), []
    for what, lvl, groups in RULES:
        got = [next((n for w in ('hash', 'import', 'text') for n in sorted(g) if n in have and have[n][0] == w), None) for g in groups]
        if None in got: continue
        got = list(dict.fromkeys(got)); ways = {have[n][0] for n in got}
        if 'hash' in ways: lvl = {'weak': 'medium'}.get(lvl, 'strong')             # hiding the lookup is itself a sign
        way, rva, _ = min((have[n] for n in got), key=lambda x: ('hash', 'text', 'import').index(x[0]))
        out.append(dict(what=what, strength=lvl, where=f'{_PLACE[way]} {rva:#x}', seen=', '.join(have[n][2] for n in got)))
    wide = pe.img[::2], pe.img[1::2]                         # UTF-16 text becomes readable when every other byte is dropped
    for what, lvl, pat in _TEXT_RE:
        m = pat.search(pe.img)
        places = [(m.start(), m)] if m else [(2 * w.start() + odd, w) for odd in (0, 1) if (w := pat.search(wide[odd]))]
        if places: out.append(dict(what=what, strength=lvl, where=f'text at RVA {places[0][0]:#x}', seen=places[0][1][0].decode('latin-1')[:100]))
    built, packed = make(pe)
    return dict(findings=out, built=built, packed=packed)

_PACKERS = {'UPX0': 'UPX', 'UPX1': 'UPX', '.vmp0': 'VMProtect', '.vmp1': 'VMProtect', '.vmp2': 'VMProtect', '.themida': 'Themida', '.winlice': 'WinLicense', '.aspack': 'ASPack', '.adata': 'ASPack', '.MPRESS1': 'MPRESS', '.MPRESS2': 'MPRESS',
            '.petite': 'Petite', '.nsp0': 'NsPack', '.nsp1': 'NsPack', '.enigma1': 'Enigma', '.enigma2': 'Enigma', 'PEC2': 'PECompact', 'pec1': 'PECompact', '.boom': 'The Boomerang', '.ccg': 'CCG', '.y0da': 'yoda', 'FSG!': 'FSG', '.svkp': 'SVKP', '.taz': 'PESpin'}
_MADE = ((b'Nullsoft', 'NSIS installer'), (b'Inno Setup Setup Data', 'Inno Setup installer'), (b'AU3!EA0', 'AutoIt script made into a program'), (b'MEI\x0c\x0b\x0a\x0b\x0e', 'Python script made into a program (PyInstaller)'), (b';!@Install@!UTF-8!', '7-Zip self-extracting archive'))

def make(pe: PEImage) -> tuple[list[str], str]:
    """(how the file was made, why it looks packed or ''). Packed or wrapped contents are not unpacked, so what slk sees is only the wrapper."""
    built, packed, secs = [], '', pe.sections()
    names = {s['name'] for s in secs}
    if hit := next((p for n, p in _PACKERS.items() if n in names), ''): packed = f'section names of {hit}'
    ep = pe.pe.OPTIONAL_HEADER.AddressOfEntryPoint; n = len(pe.imports()); net = dotnet(pe)
    home = next((s for s in secs if s['va'] <= ep < s['va'] + max(s['vsize'], s['rsize'])), None)
    if not packed and net is None and not pe.mapped and ep and home and secs and n <= 20:
        if home['entropy'] > 7.2: packed = f'starts in section {home["name"]!r} with entropy {home["entropy"]} and only {n} imports'
        elif home is not secs[0] and home['chars'] & 0x80000000: packed = f'starts in writable section {home["name"]!r} with only {n} imports'
    if net is not None: built.append(f'.NET program ({net or "version unknown"})')
    end = max((s['raw'] + s['rsize'] for s in secs), default=0)
    cert, _ = pe.security_dir()
    tail = pe.raw[end:cert if cert > end else len(pe.raw)] if not pe.mapped else b''
    for mark, what in _MADE:
        k = pe.raw.find(mark, 0 if mark[:4] in (b'Null', b'Inno') else end) if not pe.mapped else -1
        if k >= 0 and len(tail) > 1000: built.append(f'{what} (file offset {k:#x})'); break
    else:
        if len(tail) > 65536: built.append(f'{len(tail)} bytes of other data after the program (file offset {end:#x})')
    return built, packed

def dotnet(pe: PEImage) -> str | None:
    """Runtime version text of a .NET program, '' when unreadable, None for other programs."""
    d = pe.pe.OPTIONAL_HEADER.DATA_DIRECTORY
    if len(d) < 15 or not d[14].VirtualAddress or d[14].Size < 72: return None
    h = pe.read(d[14].VirtualAddress, 16)
    if len(h) < 16: return ''
    root = pe.read(struct.unpack_from('<I', h, 8)[0], 280)
    if root[:4] != b'BSJB': return ''
    n, = struct.unpack_from('<I', root, 12)
    return root[16:16 + min(n, 255)].split(b'\0')[0].decode('latin-1')
