"""Module 1 helper: what a file really is, from its bytes first and its name second.

identify(raw, name) gives a short format name such as 'PDF' or 'PowerShell script'. mismatch(fmt, name) says when the name
pretends to be something else. Nothing is opened or unpacked here.
"""
from __future__ import annotations
import os, re
from . import encoded, iso9660

SEVENZIP, RAR, CAB, GZIP, XZ, BZIP2, TAR, ONENOTE, MSI, JAR, APK = ('7-Zip archive', 'RAR archive', 'CAB archive', 'gzip archive', 'xz archive', 'bzip2 archive', 'tar archive', 'OneNote document', 'Windows installer (MSI)',
                                                                   'Java archive', 'Android app')
PE, ZIP, OOXML, OLE, PDF, LNK, ISO, RTF = 'PE', 'ZIP archive', 'Office document (OOXML)', 'Office document (OLE)', 'PDF', 'Windows shortcut (LNK)', 'disk image (ISO 9660)', 'RTF document'
PS, VBS, JS, BAT, HTA, HTML, WSF, REG, URLFILE = ('PowerShell script', 'VBScript', 'JavaScript', 'batch script', 'HTML application (HTA)', 'HTML page', 'Windows script file',
                                                  'registry file', 'internet shortcut')
PY, SH, TEXT, DATA = 'Python script', 'shell script', 'text', 'data'
SCRIPTS = (PS, VBS, JS, BAT, HTA, HTML, WSF, REG, URLFILE, PY, SH)
CHM = 'compiled help (CHM)'
VHD, VHDX, DISK = 'virtual disk (VHD)', 'virtual disk (VHDX)', 'disk image (FAT or NTFS)'
UNOPENED = ('virtual disk (VMDK)', 'disk image (WIM)', 'disk image (macOS DMG)')      # recognised, but slk does not look inside
_MAGIC = [(b'MZ', PE), (b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1', OLE), (b'L\0\0\0\x01\x14\x02\0', LNK), (b'{\\rt', RTF), (b"7z\xbc\xaf'\x1c", '7-Zip archive'), (b'Rar!\x1a\x07', 'RAR archive'),
          (b'MSCF\0\0\0\0', 'CAB archive'), (b'\x1f\x8b\x08', 'gzip archive'), (b'\xfd7zXZ\0', 'xz archive'), (b'BZh', 'bzip2 archive'), (b'ITSF', 'compiled help (CHM)'), (b'conectix', 'virtual disk (VHD)'), (b'vhdxfile', 'virtual disk (VHDX)'), (b'KDMV', 'virtual disk (VMDK)'), (b'MSWIM\0\0\0', 'disk image (WIM)'),
          (bytes.fromhex('e4525c7b8cd8a74daeb15378d02996d3'), 'OneNote document'), (b'\x7fELF', 'Linux program (ELF)'),
          (b'\xcf\xfa\xed\xfe', 'macOS program (Mach-O)'), (b'\xca\xfe\xba\xbe', 'macOS program or Java class'), (b'\x89PNG\r\n', 'PNG image'), (b'\xff\xd8\xff', 'JPEG image'), (b'GIF8', 'GIF image')]
_EXT = {'.ps1': PS, '.psm1': PS, '.psd1': PS, '.vbs': VBS, '.vbe': VBS, '.jse': JS, '.vba': VBS, '.bas': VBS, '.js': JS, '.mjs': JS, '.cjs': JS, '.bat': BAT, '.cmd': BAT, '.hta': HTA, '.htm': HTML, '.html': HTML, '.xhtml': HTML, '.svg': HTML,
        '.wsf': WSF, '.sct': WSF, '.wsc': WSF, '.reg': REG, '.url': URLFILE, '.py': PY, '.pyw': PY, '.sh': SH, '.command': SH, '.css': TEXT, '.json': TEXT, '.md': TEXT, '.map': TEXT}
_LOOKS = [(re.compile(p, re.I | re.M), f) for p, f in (                          # only when the extension says nothing
    (r'\A\s*<hta:|<hta:application', HTA), (r'\A\s*(?:<\?xml[^>]*>\s*)?<(?:job|package|scriptlet|component)\b', WSF), (r'\A\s*(?:<!doctype html|<html|<svg|<script)', HTML),
    (r'\AWindows Registry Editor|\AREGEDIT4', REG), (r'\A\s*\[InternetShortcut\]', URLFILE), (r'\A#!.*python', PY), (r'\A#!.*sh\b', SH),
    (r'^\s*@?echo off\b|^\s*@?setlocal\b|%~dp0', BAT), (r'\b(?:Invoke-Expression|IEX|Invoke-WebRequest|New-Object\s+(?:System\.)?Net\.|FromBase64String|Get-[A-Z]\w+|Start-Process|Write-Host)\b|\[(?:System\.)?Convert\]::|\bpowershell(?:\.exe)?\s+-', PS),
    (r'^\s*(?:Sub|Function|Dim|Set)\s+\w+[\s(=][^{;]*$(?=[\s\S]*\b(?:End Sub|End Function|CreateObject\())|\bWScript\.CreateObject\b|\bOn Error Resume Next\b', VBS),
    (r'\b(?:new ActiveXObject|WScript\.|eval\(|String\.fromCharCode|document\.write)|\bfunction\s*\w*\s*\([^)]*\)\s*\{|^\s*(?:var|let|const)\s+\w+\s*=', JS))]

def decode(raw: bytes) -> tuple[str, int, int] | None:
    """(text, bytes per character, offset of the first character) for text files, None for binary. One byte per character is kept for
    UTF-8 and local code pages (as Latin-1), so that position * width + start is the file offset."""
    if raw[:2] in (b'\xff\xfe', b'\xfe\xff'): return raw[2:].decode('utf-16le' if raw[0] == 0xff else 'utf-16be', errors='replace'), 2, 2
    start = 3 if raw[:3] == b'\xef\xbb\xbf' else 0
    head = raw[start:start + 65536]
    if not head: return None
    if len(head) >= 8 and head[1::2].count(0) > len(head) * .45 and head[::2].count(0) == 0: return raw.decode('utf-16le', errors='replace'), 2, 0
    if b'\0' in head or sum(c < 32 and c not in (9, 10, 12, 13) for c in head) > len(head) * .01: return None
    return raw[start:].decode('latin-1'), 1, start

def _disk(raw: bytes) -> bool:
    from . import vdisk
    try: return bool(vdisk.partitions(vdisk.flat(raw)))
    except ValueError: return False

def identify(raw: bytes, name: str = '') -> str:
    """Format name; DATA when nothing fits. Bytes win over the name, except to tell one kind of text from another."""
    ext = os.path.splitext(name.lower().rstrip('_'))[1]
    if raw[:4] in (b'PK\3\4', b'PK\5\6') or raw[:8] in (b'PK\7\x08PK\3\4', b'PK00PK\3\4'):       # the last two: split, or meant to be
        if b'[Content_Types].xml' in raw[:4096] or b'[Content_Types].xml' in raw[-65536:]: return OOXML
        return 'Android app' if b'AndroidManifest.xml' in raw[-65536:] else 'Java archive' if b'META-INF/MANIFEST.MF' in raw[-65536:] and ext in ('.jar', '.war') else ZIP
    for m, f in _MAGIC:
        if raw.startswith(m): return 'Windows installer (MSI)' if f == OLE and ext in ('.msi', '.msp') else f
    if iso9660.is_iso(raw): return ISO
    if b'conectix' in (raw[-512:-504], raw[-511:-503]): return VHD
    if raw[-512:-508] == b'koly': return 'disk image (macOS DMG)'
    if raw[510:512] == b'\x55\xaa' and len(raw) >= 65536 and _disk(raw): return DISK
    if raw[257:262] == b'ustar': return 'tar archive'
    if b'%PDF-' in raw[:1024]: return PDF
    t = decode(raw)
    if not t: return DATA
    if ext in _EXT: return _EXT[ext]
    head = t[0][:20000]; coded = '#@~^' in head[:200]
    if coded and re.match(r'\s*#@~\^', head): return JS if re.search(r'new ActiveXObject|\bvar\s+\w+\s*=|\bfunction\s*\w*\s*\([^)]*\)\s*\{', ''.join(b[2] for b in encoded.blocks(head))) else VBS
    return next((f for p, f in _LOOKS if p.search(head)), TEXT)

_NAMES = {PE: {'.exe', '.dll', '.sys', '.scr', '.com', '.ocx', '.cpl', '.pif', '.mui', '.drv', '.efi', '.node', '.pyd', '.xll', '.tsp', '.ax', '.acm', '.winmd', '.exe_', '.dll_', '.pe_'}, LNK: {'.lnk'}, PDF: {'.pdf', '.ai', '.fdf'}}
_LURE = {'.pdf', '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx', '.txt', '.rtf', '.csv', '.jpg', '.jpeg', '.png', '.gif', '.bmp', '.mp3', '.mp4', '.htm', '.html', '.zip'}
_RUNS = {'.exe', '.scr', '.com', '.pif', '.cpl', '.lnk', '.js', '.jse', '.vbs', '.vbe', '.wsf', '.hta', '.bat', '.cmd', '.ps1', '.msi', '.url'}
_BIDI = re.compile('[\u202a-\u202e\u2066-\u2069]')

def mismatch(fmt: str, name: str) -> str:
    """Why the name misleads the reader about the file, or ''."""
    name = name.rsplit('/', 1)[-1]
    if _BIDI.search(name): return 'name contains characters that reverse the text direction, which hides the real extension'
    parts = name.lower().split('.')
    ext, before = '.' + parts[-1] if len(parts) > 1 else '', '.' + parts[-2].strip() if len(parts) > 2 else ''
    if ext in _RUNS and before in _LURE: return f'double extension: looks like {before} but is opened as {ext}'
    if re.search(r'\s{8,}\.\w+$', name): return 'long gap before the extension, which hides it'
    if ext in _LURE and fmt in _NAMES: 
        if ext not in _NAMES[fmt]: return f'named {ext} but is a {fmt} file'
    if ext in _LURE - {'.txt', '.htm', '.html', '.csv'} and fmt in SCRIPTS: return f'named {ext} but is a {fmt}'
    return ''
