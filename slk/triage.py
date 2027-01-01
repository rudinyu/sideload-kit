"""Module 1: classify every file in a directory as host / side-load DLL / container."""
import os, hashlib
from .pe_load import PEImage
from .carve import entropy
from . import authenticode, filetype

SYSTEM_DLLS = {'kernel32.dll','kernelbase.dll','ntdll.dll','user32.dll','advapi32.dll','gdi32.dll','shell32.dll','ole32.dll',
 'oleaut32.dll','comctl32.dll','shlwapi.dll','msvcrt.dll','version.dll','comdlg32.dll','gdiplus.dll','wininet.dll','ws2_32.dll',
 'dwmapi.dll','uxtheme.dll','iphlpapi.dll','psapi.dll','winmm.dll','urlmon.dll','crypt32.dll','bcrypt.dll','imm32.dll','rpcrt4.dll',
 'secur32.dll','setupapi.dll','winhttp.dll','wtsapi32.dll','netapi32.dll','userenv.dll','mpr.dll','wevtapi.dll','vssapi.dll',
 'fwpuclnt.dll','msimg32.dll','ucrtbase.dll','vcruntime140.dll','msvcp140.dll','api-ms-win','ext-ms-win','d3d','dxgi','opengl32.dll'}
def is_system(d):
    d = d.lower(); return d in SYSTEM_DLLS or d.startswith(('api-ms-win','ext-ms-win','vcruntime','msvcp','msvcr','d3d','dxgi'))

def triage_file(path, name=None):
    """Classify one file. name: what the file is really called, when its name on disk differs. A file that
    cannot be read (antivirus often locks or removes samples) gives a record of type 'unreadable'."""
    name = name or os.path.basename(path)
    try: raw = open(path, 'rb').read()
    except OSError as ex:
        return dict(file=name, type='unreadable', size=0, sha256='-', md5='-', entropy=0.0,
                    flags=[f'UNREADABLE, NOT ANALYSED ({ex.strerror or ex}); antivirus may have blocked or removed it'])
    rec = dict(file=name, size=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
               md5=hashlib.md5(raw).hexdigest(), entropy=round(entropy(raw), 3), flags=[])
    if raw[:2] != b'MZ':
        rec['type'] = 'data'; rec['format'] = filetype.identify(raw, name)
        from .carve import looks_like_code_x64
        if (why := filetype.mismatch(rec['format'], name)): rec['flags'].append('MISLEADING NAME: ' + why)
        if rec['format'] in filetype.UNOPENED: rec['flags'].append(f'NOT OPENED: {rec["format"]}; slk does not read this format')
        if rec['format'] != filetype.DATA: return rec
        if looks_like_code_x64(raw[:8]): rec['flags'].append('starts with x64 code (unpacker stub + packed payload)')
        if rec['entropy'] > 7.9: rec['flags'].append('encrypted/compressed container (entropy>7.9)')
        return rec
    if (why := filetype.mismatch(filetype.PE, name)): rec['flags'].append('MISLEADING NAME: ' + why)
    try: pe = PEImage(path)
    except Exception as ex:
        rec['type'] = 'pe-unparseable'; rec['flags'].append(str(ex)); return rec
    rec['type'] = 'dll' if pe.pe.FILE_HEADER.Characteristics & 0x2000 else 'exe'
    rec['arch'] = 'x64' if pe.is64 else 'x86'
    rec['compile_time'] = pe.compile_time().isoformat()
    rec['imphash'] = pe.imphash(); rec['sections'] = pe.sections(); rec['version'] = pe.version_info()
    rec['signature'] = authenticode.check(pe)
    dirs, cert = pe.pe.OPTIONAL_HEADER.DATA_DIRECTORY, pe.security_dir()[0]
    rec['at'] = dict(signature=f'signature at file offset {cert:#x}' if cert else 'no signature', exports=f'export table RVA {dirs[0].VirtualAddress:#x}', imports=f'import table RVA {dirs[1].VirtualAddress:#x}',
                     entry=f'entry point RVA {pe.pe.OPTIONAL_HEADER.AddressOfEntryPoint:#x}')
    imps = pe.imports(); rec['import_count'] = len(imps)
    nonsys = sorted({i['dll'] for i in imps if not is_system(i['dll'])})
    byord = [f"{i['dll']}!#{i['ordinal']}" for i in imps if i['name'] is None and not is_system(i['dll'])]
    rec['non_system_imports'] = [f"{i['dll']}!{i['name'] or '#%d' % i['ordinal']}" for i in imps if not is_system(i['dll'])]
    if rec['type'] == 'exe' and nonsys and len(imps) <= 8:
        rec['flags'].append(f'trampoline host: {len(imps)} imports, hands off to {", ".join(nonsys)}')
    if byord: rec['flags'].append('imports by ordinal from non-system DLL: ' + ', '.join(byord))
    if rec['signature']['status'].startswith('hash-mismatch'): rec['flags'].append('SIGNED BUT TAMPERED')
    ex = pe.exports()
    if ex:
        rec['exports'] = ex
        mod = (ex['module'] or '').lower(); fn = rec['file'].lower()
        if mod and mod != fn: rec['flags'].append(f"export module name '{ex['module']}' != file name")
        names = [s['name'] for s in ex['symbols'] if s['name']]
        filler = any(n in ('A1','A2','A3','MAX_FUNCS') for n in names)
        if filler: rec['flags'].append('filler export names (A1/A2/A3/MAX_FUNCS) — side-load template')
        # alphabetical ordinals are normal for any DLL without a .def file; only flag them when
        # another side-load tell (renamed module or filler names) is present and there are >= 5 exports
        if len(names) >= 5 and names == sorted(names) and ((mod and mod != fn) or filler):
            rec['flags'].append('exports alphabetically ordinal-assigned (no .def ordinals)')
        if any(s['section'] not in ('.text', None) for s in ex['symbols']): rec['flags'].append('export RVA outside .text')
    if rec['type'] == 'dll' and rec['signature']['status'] == 'unsigned' and rec.get('version'):
        rec['flags'].append('unsigned DLL carrying version info')
    return rec

def list_files(d: str) -> list[str]:
    """Files directly inside d, sorted, without Finder's .DS_Store."""
    return [os.path.join(d, f) for f in sorted(os.listdir(d)) if f != '.DS_Store' and os.path.isfile(os.path.join(d, f))]

def triage_dir(d):
    return [triage_file(p) for p in list_files(d)]
