"""`slk analyze`: any mix of files and folders in, one summary and report out."""
import os, struct
import pytest
from slk import __main__ as cli, pipeline, rea, strings_x
from slk.families import teniodl_db
from slk.pe_load import PEImage


def _container(payload: bytes) -> bytes:
    blobs = [teniodl_db.decrypt(p, i + 1) for i, p in enumerate((b'A' * 80, b'B' * 80, b'C' * 80, b'\0' * 64 + payload))]
    return bytes(c ^ 0xaa for c in struct.pack('<4I', *map(len, blobs))) + b''.join(blobs)


@pytest.fixture
def no_vm(monkeypatch):
    def down(): raise rea.SandboxError('no sandbox here')
    monkeypatch.setattr(rea, 'check_available', down)


def test_folder_end_to_end(tmp_path, fx64, no_vm, capsys):
    d = tmp_path / 'case1'; d.mkdir()
    (d / 'fixture.dll').write_bytes(fx64.data); (d / 'a.db').write_bytes(_container(fx64.data)); (d / '.DS_Store').write_bytes(b'x')
    cli.analyze([str(d)], str(tmp_path / 'o'), fast=False)
    cap = capsys.readouterr()
    assert 'case1: 2 files, 1 PE files unpacked' in cap.out and 'http://fixture.example/c2' in cap.out
    assert 'Skipped: decompilation (no sandbox here)' in cap.out and 'sizes' not in cap.out
    assert 'analysing a.db' in cap.err
    for f in ('report.md', 'iocs.csv', 'rules.yar'): assert (tmp_path / 'o' / f).is_file()


def test_single_file_and_default_output(tmp_path, fx64_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path); monkeypatch.setattr(rea, 'check_available', lambda: pytest.fail('--fast must not start the VM'))
    cli.analyze([fx64_path], None, fast=True)
    assert (tmp_path / 'out' / 'fixture' / 'report.md').is_file() and '--fast' in capsys.readouterr().out


def test_bad_inputs(tmp_path, fx64_path):
    for paths, msg in (([str(tmp_path / 'nope')], 'no such file'), ([str(tmp_path)], 'no files'), ([fx64_path, fx64_path], 'several inputs')):
        with pytest.raises(SystemExit, match=msg): cli.analyze(paths, str(tmp_path / 'o'), True)


def test_two_containers_of_one_family_do_not_mix(tmp_path, fx64):
    for n, pay in (('a.db', fx64.data), ('b.db', fx64.data[:-1] + b'Z')): (tmp_path / n).write_bytes(_container(pay))
    res = pipeline.run_case([str(tmp_path / 'a.db'), str(tmp_path / 'b.db')], str(tmp_path / 'o'))
    assert len({d['path'] for d in res['derived']}) == 2
    assert [open(d['path'], 'rb').read()[-1:] for d in res['derived']] == [fx64.data[-1:], b'Z']


def test_one_failure_does_not_stop_the_rest(tmp_path, fx64, monkeypatch):
    for n in ('a.dll', 'b.dll'): (tmp_path / n).write_bytes(fx64.data)
    real = pipeline.analyze_pe
    def flaky(path, **k):
        if path.endswith('a.dll'): raise RuntimeError('boom')
        return real(path, **k)
    monkeypatch.setattr(pipeline, 'analyze_pe', flaky)
    res = pipeline.run_case(str(tmp_path), str(tmp_path / 'o'))
    assert 'ANALYSIS FAILED: RuntimeError: boom' in res['files'][0]['flags'] and len(res['pe_analysis']) == 1


def test_pe_without_text_section(fx64):
    pe = PEImage(data=fx64.data.replace(b'.text\0', b'UPX1\0\0', 1))
    assert pe.section('.text') is None
    from slk.apihash import scan_seed_cmp_pairs
    assert len(scan_seed_cmp_pairs(pe)) == 1


def test_stack_strings_narrow_and_wide():
    from fixtures.pe_writer import build_x64_fixture
    fx = build_x64_fixture(); d = bytearray(fx.data); pe = PEImage(data=fx.data)
    # overwrite xor33: mov rax,"stackstr" ; mov [rsp-8],rax ; mov rax,"wide"(utf-16) ; mov [rsp+20h],rax ; ... ; ret
    code = b'\x48\xb8' + b'stackstr' + bytes.fromhex('48894424f8') + b'\x48\xb8' + 'wide'.encode('utf-16le') + bytes.fromhex('4889442420')
    code += b'\x48\xb8' + 'end!'.encode('utf-16le') + bytes.fromhex('4889442428') + b'\xc3'
    off = pe.rva2off(fx.rvas['xor33']); d[off:off + len(code)] = code
    got = [s for _, s in strings_x.emulated_stack_strings(PEImage(data=bytes(d)))]
    assert b'stackstr' in got and b'W:wideend!' in got


def test_report_says_where_to_start_and_what_is_plain_text(tmp_path, fx64):
    from slk import report
    (tmp_path / 'fixture.dll').write_bytes(fx64.data); (tmp_path / 'README.txt').write_text('請讀我\nhello', encoding='utf-8')
    md = report.report_md(pipeline.run_case(str(tmp_path), str(tmp_path / 'o')))
    assert 'entry point: none; exports: ' in md and 'Run 180001030' in md
    assert 'plain text: read it' in md and 'structure guess' not in md


def test_xrefs_says_when_there_are_none(fx64_path):
    import subprocess, sys
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    r = subprocess.run([sys.executable, '-I', os.path.join(root, 'slk-cli.py'), 'xrefs', fx64_path, '0x180002000'], capture_output=True, encoding='utf-8')
    assert r.stdout.strip() == '0 direct references to 0x180002000'


def test_xrefs_finds_direct_calls():
    from types import SimpleNamespace as I
    from slk import disasm
    ins = [I(mnemonic='call', op_str='0x1000', operands=[]), I(mnemonic='jne', op_str='0x1000', operands=[]), I(mnemonic='mov', op_str='0x1000', operands=[])]
    real, disasm.rip_target = disasm.rip_target, lambda i: None
    try: assert disasm.xrefs_to(ins, 0x1000) == ins[:2]
    finally: disasm.rip_target = real


def test_non_pe_input_gets_a_clear_message(tmp_path):
    import subprocess, sys
    f = tmp_path / 'x.img'; f.write_bytes(b'\0' * 4096)
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    r = subprocess.run([sys.executable, '-I', os.path.join(root, 'slk-cli.py'), 'sig', str(f)], capture_output=True, encoding='utf-8')
    assert r.returncode == 1 and 'is not a PE file' in r.stderr and 'Traceback' not in r.stderr
