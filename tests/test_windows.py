"""Windows behaviour (slk/winsafe.py). The rules are simulated so they are checked on every system."""
import builtins, os, stat, subprocess, sys
import pytest
from slk import _entry, authenticode, iso9660, pipeline, report, triage, winsafe


def _exe(path):
    path.write_bytes(b'x'); path.chmod(path.stat().st_mode | stat.S_IXUSR); return str(path)


def test_tools_next_to_a_sample_are_never_run(tmp_path, monkeypatch):
    name = 'openssl' + ('.exe' if winsafe.WINDOWS else '')
    samples, good = tmp_path / 'samples', tmp_path / 'bin'; samples.mkdir(); good.mkdir()
    _exe(samples / name); monkeypatch.chdir(samples)
    for path in ('', '.', str(samples), os.pathsep.join(['.', str(samples), ''])):
        monkeypatch.setenv('PATH', path); assert winsafe.find_tool('openssl') is None
    monkeypatch.setattr(authenticode.subprocess, 'run', lambda *a, **k: pytest.fail('ran a planted program'))
    assert authenticode.cert_subjects(b'x') == []
    want = _exe(good / name); monkeypatch.setenv('PATH', os.pathsep.join(['.', str(good)]))
    assert winsafe.find_tool('openssl') == want


def test_extracted_names(monkeypatch):
    for n in ('NUL', 'nul.txt', 'COM1', 'com1.tar.gz', 'aux .c', 'LPT9.dll'): assert iso9660.safe_name(n).startswith('_'), n
    for n in ('NULL.txt', 'console.exe', 'COM10', '稽查名單.exe'): assert iso9660.safe_name(n) == n
    assert iso9660.safe_name('a.exe. .') == 'a.exe' and iso9660.safe_name('a.txt:evil.exe') == 'a.txt_evil.exe'
    monkeypatch.setattr(winsafe, 'WINDOWS', True); assert winsafe.disk_name('a.exe') == 'a.exe_'


def test_extracted_programs_cannot_be_double_clicked(tmp_path, fx64, monkeypatch):
    listing = [dict(path=p, offset=0, size=len(fx64.data), names='joliet') for p in ('fixture.dll', 'FIXTURE.DLL')]
    monkeypatch.setattr(iso9660, 'list_files', lambda d: [dict(f) for f in listing]); monkeypatch.setattr(iso9660, 'is_iso', lambda d: d[:3] == b'ISO')
    real = iso9660.extract; monkeypatch.setattr(iso9660, 'extract', lambda raw, out: real(fx64.data, out))
    monkeypatch.setattr(winsafe, 'WINDOWS', True)
    (tmp_path / 'x.img').write_bytes(b'ISO' + bytes(64))
    res = pipeline.run_case(str(tmp_path / 'x.img'), str(tmp_path / 'o'))
    disk = [r['extracted_path'] for r in res['files'] if r.get('origin')]
    assert len({p.lower() for p in disk}) == 2 and all(p.endswith('_') and os.path.isfile(p) for p in disk)
    md = report.report_md(res)
    assert '### fixture.dll (x.img:0x0)' in md and 'dll_' not in md.split('## 2.')[0].split('| fixture.dll')[1]
    assert not any('!= file name' in f for f in res['files'][1]['flags'])          # judged by the real name


def test_antivirus_removing_files_is_reported(tmp_path, fx64, monkeypatch):
    for n in ('blocked.dll', 'ok.dll'): (tmp_path / n).write_bytes(fx64.data)
    real = builtins.open
    def deny(p, *a, **k):
        if str(p).endswith('blocked.dll'): raise OSError(22, 'virus')
        return real(p, *a, **k)
    monkeypatch.setattr(builtins, 'open', deny)
    res = pipeline.run_case(str(tmp_path), str(tmp_path / 'o')); s = report.summary(res)
    assert 'Incomplete' in s and 'antivirus' in s.split('Incomplete')[1] and len(res['pe_analysis']) == 1
    assert not any(r['source'] == 'blocked.dll' for r in report.ioc_rows(res)) and report.report_md(res) and report.triage_md(res['files'])


def test_restart_keeps_the_exit_status(monkeypatch):
    monkeypatch.setattr(sys, 'path', ['', '/evil', *sys.path])
    assert _entry._run_and_wait([sys.executable, '-I', '-c', 'raise SystemExit(7)']) == 7
    assert '' not in sys.path and '/evil' not in sys.path


def test_output_survives_any_file_name(tmp_path, fx64):
    (tmp_path / '稽查名單 é.dll').write_bytes(fx64.data)
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    r = subprocess.run([sys.executable, '-I', os.path.join(root, 'slk-cli.py'), 'analyze', '--fast', str(tmp_path), '-o', str(tmp_path / 'o')], capture_output=True)
    assert r.returncode == 0, r.stderr.decode(errors='replace')
    assert '稽查名單 é.dll' in (tmp_path / 'o' / 'iocs.csv').read_text(encoding='utf-8')
