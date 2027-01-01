"""slk/filetype.py: formats from bytes, and names that mislead."""
import io, zipfile
import pytest
from slk import filetype as ft, triage


def zipped(*names):
    b = io.BytesIO()
    with zipfile.ZipFile(b, 'w') as z: [z.writestr(n, 'x') for n in names]
    return b.getvalue()


@pytest.mark.parametrize('raw, name, want', [
    (b'MZ' + bytes(100), 'a.pdf', ft.PE), (zipped('a.txt'), 'a.docx', ft.ZIP), (zipped('[Content_Types].xml', 'word/document.xml'), 'x.bin', ft.OOXML),
    (bytes.fromhex('d0cf11e0a1b11ae1') + bytes(600), 'a.doc', ft.OLE), (bytes.fromhex('d0cf11e0a1b11ae1') + bytes(600), 'a.msi', 'Windows installer (MSI)'), (b'junk\n%PDF-1.7\n', 'a', ft.PDF),
    (bytes.fromhex('4c0000000114020000000000c000000000000046'), 'a', ft.LNK), (b'{\\rtf1 x}', 'a.doc', ft.RTF), (b'Rar!\x1a\x07\x01\0', 'a.zip', 'RAR archive'),
    (b'x = 1', 'a.ps1', ft.PS), (b'x = 1', 'a.VBS', ft.VBS), (b'x = 1', 'a.vbs_', ft.VBS), (b'@echo off\r\ndir', 'noext', ft.BAT), (b'IEX (New-Object Net.WebClient)', 'a.txt', ft.PS),
    (b'<html><body>', 'x', ft.HTML), (b'<job id="1"><script>', 'x', ft.WSF), (b'[InternetShortcut]\r\nURL=http://a.b', 'x', ft.URLFILE), ('\ufeffWrite-Host 1'.encode('utf-16le'), 'x', ft.PS),
    (b'var a = 1;\n', 'x', ft.JS), ('日本語のメモ、ただの文章です。'.encode(), 'a.txt', ft.TEXT), ('這是說明文字，沒有別的。'.encode('cp950'), 'a.txt', ft.TEXT), (b'Dear all, please start the process.', 'a.txt', ft.TEXT),
    (bytes(range(256)) * 4, 'a.ps1', ft.DATA), (b'', 'a.ps1', ft.DATA)])
def test_identify(raw, name, want): assert ft.identify(raw, name) == want


@pytest.mark.parametrize('fmt, name, part', [(ft.PE, 'invoice.pdf', 'named .pdf but is a PE'), (ft.PE, 'invoice.pdf.exe', 'double extension'), (ft.LNK, '報價單.docx.lnk', 'double extension'), (ft.PE, 'inv\u202efdp.exe', 'reverse'),
                                             (ft.PE, 'invoice' + ' ' * 40 + '.exe', 'long gap'), (ft.VBS, 'x.jpg', 'named .jpg'), (ft.LNK, 'dir/a.pdf', 'named .pdf')])
def test_misleading_names(fmt, name, part): assert part in ft.mismatch(fmt, name)


@pytest.mark.parametrize('fmt, name', [(ft.PE, 'setup.exe'), (ft.PE, 'lib.v1.2.dll'), (ft.PDF, 'a.pdf'), (ft.OOXML, 'a.docx'), (ft.OLE, 'a.doc'), (ft.RTF, 'a.doc'), (ft.PS, 'notes.txt'), (ft.DATA, 'a.pdf'), (ft.JS, 'jquery.min.js')])
def test_ordinary_names(fmt, name): assert ft.mismatch(fmt, name) == ''


def test_triage_says_what_it_cannot_open(tmp_path, fx64):
    (tmp_path / 'a.chm').write_bytes(b'ITSF\x03\0\0\0' + bytes(50)); (tmp_path / 'scan.pdf').write_bytes(fx64.data)
    r = triage.triage_file(str(tmp_path / 'a.chm')); assert r['format'] == 'compiled help (CHM)' and any('NOT OPENED' in f for f in r['flags'])
    assert any('MISLEADING NAME' in f for f in triage.triage_file(str(tmp_path / 'scan.pdf'))['flags'])
