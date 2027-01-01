"""slk/capability.py on stand-in images: groups of functions, the three ways to reach them, packers, .NET."""
import struct, types
import pytest
from slk import capability as c, dotnet, pipeline, report


class Img:
    """The part of PEImage that capability uses."""
    def __init__(self, imports=(), text=b'', secs=None, ep=0x1000, tail=b'', exports=(), com=None, mapped=False):
        self.base, self.mapped = 0x400000, mapped
        self._imp = [dict(dll='k.dll', name=n, ordinal=None, iat=self.base + 0x2000 + 8 * i) for i, n in enumerate(imports)]
        self.img = bytes(0x3000) + text; self._exp = [dict(name=n) for n in exports]
        self._secs = secs or [dict(name='.text', va=0x1000, vsize=0x1000, raw=0x400, rsize=0x1000, entropy=6.0, chars=0x60000020)]
        self.raw = bytes(max(s['raw'] + s['rsize'] for s in self._secs)) + tail
        dirs = [types.SimpleNamespace(VirtualAddress=0, Size=0) for _ in range(16)]
        if com: dirs[14] = types.SimpleNamespace(VirtualAddress=0x3000, Size=72)
        self.pe = types.SimpleNamespace(OPTIONAL_HEADER=types.SimpleNamespace(AddressOfEntryPoint=ep, DATA_DIRECTORY=dirs))
    def imports(self): return self._imp
    def exports(self): return dict(symbols=self._exp)
    def sections(self): return self._secs
    def security_dir(self): return 0, 0
    def read(self, rva, n): return self.img[rva:rva + n]


INJECT = ('OpenProcess', 'WriteProcessMemory', 'CreateRemoteThread')
found = lambda img, h=None: {f['what']: f for f in c.analyze(img, h or {})['findings']}
W = 'writes code into another process and starts it'


def test_needs_every_group():
    f = found(Img(INJECT))[W]; assert f['strength'] == 'strong' and f['where'] == 'import table RVA 0x2008' and all(n in f['seen'] for n in INJECT)
    for i in range(3): assert W not in found(Img(INJECT[:i] + INJECT[i + 1:]))


@pytest.mark.parametrize('names', [('GetAsyncKeyState',), ('GetKeyState', 'MapVirtualKeyW', 'GetForegroundWindow', 'GetWindowTextW'), ('CreateProcessW', 'GetProcAddress', 'IsDebuggerPresent')])
def test_ordinary_imports_are_at_most_weak(names): assert all(f['strength'] == 'weak' for f in found(Img(names)).values())


def test_names_in_text_and_by_hash():
    t = b'\0'.join(n.encode() for n in ('NtWriteVirtualMemory', 'ZwOpenProcess', 'NtCreateThreadEx')) + b'\0'
    f = found(Img(text=b'..\0' + t))[W]; assert f['where'] == 'name in text at RVA 0x3003'
    assert W not in found(Img(text=b'..\0' + t, exports=('NtWriteVirtualMemory', 'ZwOpenProcess', 'NtCreateThreadEx')))         # a DLL that offers them
    f = found(Img(), {'connect': 0x1234})['talks to the network']; assert (f['strength'], f['where']) == ('medium', 'looked up by hash at RVA 0x1234')


@pytest.mark.parametrize('enc', ['ascii', 'utf-16le'])
@pytest.mark.parametrize('pad', [0, 1])
def test_text_traces(enc, pad):
    t = 'Software\\Microsoft\\Windows\\CurrentVersion\\Run'; f = found(Img(text=bytes(pad) + t.encode(enc) + b'\0\0'))['starts with Windows']
    at = 0x3000 + pad + t.index('Current') * (2 if enc != 'ascii' else 1); assert f['where'] == f'text at RVA {at:#x}'


def test_text_lookalikes(): assert not found(Img(text=b'CurrentVersion\\RunServicesX CurrentVersion\\Running vssadmin list shadows'))


def sec(name, va=0x1000, e=6.0, chars=0x60000020, raw=0x400): return dict(name=name, va=va, vsize=0x1000, raw=raw, rsize=0x1000, entropy=e, chars=chars)


@pytest.mark.parametrize('img, part', [(Img(secs=[sec('UPX0'), sec('UPX1', 0x2000)]), 'UPX'), (Img(secs=[sec('.text', e=7.9)]), 'entropy 7.9'), (Img(secs=[sec('.text'), sec('.x', 0x2000, chars=0xE0000020)], ep=0x2010), 'writable section'),
                                       (Img(secs=[sec('.text', e=7.9)], imports=[f'f{i}' for i in range(40)]), ''), (Img(), ''), (Img(secs=[sec('.text', e=7.9)], mapped=True), '')])
def test_packed(img, part): p = c.make(img)[1]; assert part in p and bool(p) == bool(part)


def test_dotnet_and_wrappers():
    meta = b'BSJB' + bytes(8) + struct.pack('<I', 12) + b'v4.0.30319\0\0'; cor = struct.pack('<IHHII', 72, 2, 5, 0x3000 + 72, 100).ljust(72, b'\0')
    assert c.make(Img(text=cor + meta, com=True))[0] == ['.NET program (v4.0.30319)'] and dotnet.version(Img(text=bytes(200), com=True)) == '' and dotnet.version(Img()) is None
    assert 'PyInstaller' in c.make(Img(tail=b'x' * 2000 + b'MEI\x0c\x0b\x0a\x0b\x0e'))[0][0] and 'AutoIt' in c.make(Img(tail=b'AU3!EA06' + b'x' * 2000))[0][0]
    assert 'other data after' in c.make(Img(tail=b'x' * 70000))[0][0] and not c.make(Img(tail=b'x' * 100))[0]


def test_in_the_report(tmp_path, fx64_path, monkeypatch):
    monkeypatch.setattr(c, 'analyze', lambda pe, h: dict(findings=[dict(what=W, strength='strong', where='import table RVA 0x10', seen='x')], built=['.NET program (v4)'], packed='section names of UPX'))
    res = pipeline.run_case(fx64_path, str(tmp_path / 'o')); md = report.report_md(res)
    assert W in md and 'PACKED: section names of UPX' in md and '.NET program (v4)' in md
    def boom(pe, h): raise RuntimeError('x')
    monkeypatch.setattr(c, 'analyze', boom); res = pipeline.run_case(fx64_path, str(tmp_path / 'p')); assert res['pe_analysis'][0]['iocs'] is not None and any('capabilities not judged' in f for f in res['files'][0]['flags'])
