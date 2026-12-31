"""slk/rea.py: the sandbox definition, failing closed, untrusted-output handling, report wiring.
Tests marked `sandbox` boot the real VM: python3 -I -m pytest -m sandbox"""
import json, subprocess
import pytest
from slk import pipeline, rea, report
from slk.pe_load import PEImage


def _out(*items):
    return ''.join(f'@@fn {a}\n{b}\n\n' for a, b in items) + '@@end\n'


def test_sandbox_argv_isolation():
    argv = rea.sandbox_argv('/x/in', 'n')
    pairs = list(zip(argv, argv[1:]))
    for want in (('--network', 'none'), ('--cap-drop', 'ALL'), ('--user', '1000:1000')): assert want in pairs
    assert '--read-only' in argv and '--no-dns' in argv
    mounts = [b for a, b in pairs if a in ('--mount', '-v', '--volume')]
    assert mounts == ['type=bind,source=/x/in,target=/in,readonly']
    assert not {'--ssh', '--publish-socket', '-p', '--publish', '--cap-add', '--virtualization', '-e', '--env'} & set(argv)


def test_only_the_decompile_command_is_used():
    calls = [l.split('rea ', 1)[1].split()[0] for l in rea._SCRIPT.splitlines() if l.strip().startswith('rea ')]
    assert calls == ['decompile']


def test_fails_closed_without_runtime_or_image(monkeypatch, pe64):
    monkeypatch.setattr(rea.subprocess, 'Popen', lambda *a, **k: pytest.fail('ran something outside the sandbox'))
    monkeypatch.setattr(rea, 'MACOS', False)
    with pytest.raises(rea.SandboxError, match='needs a Mac'): rea.decompile(pe64, [pe64.base + 0x1030])
    monkeypatch.setattr(rea, 'MACOS', True)
    monkeypatch.setattr(rea.shutil, 'which', lambda n: None)
    with pytest.raises(rea.SandboxError, match='only runs inside'): rea.decompile(pe64, [pe64.base + 0x1030])
    monkeypatch.setattr(rea.shutil, 'which', lambda n: '/x/' + n)
    monkeypatch.setattr(rea.subprocess, 'run', lambda *a, **k: subprocess.CompletedProcess(a, 1))
    with pytest.raises(rea.SandboxError, match='build-sandbox'): rea.decompile(pe64, [pe64.base + 0x1030])


def test_parse_output_is_defensive():
    evil = json.dumps({'normalized_result': 'x = "\x1b[2Ja\u202eb";\n@@fn 0x9\n\ty();'})
    r = rea.parse_output(_out(('0x1', evil), ('0x2', '{"message":"nope"}'), ('0x3', 'boom'), ('0x4', '')))
    assert r['0x1']['code'] == 'x = "[2Jab";\n@@fn 0x9\n\ty();\n'      # no escape/bidi; marker in code is just text
    assert r['0x2'] == {'error': 'nope'} and r['0x3'] == {'error': 'boom'} and 'error' in r['0x4']
    assert set(r) == {'0x1', '0x2', '0x3', '0x4'}
    with pytest.raises(rea.SandboxError, match='incomplete'): rea.parse_output('@@fn 0x1\n{}')


def test_decompile_maps_and_dedups(monkeypatch, pe64):
    seen = {}
    def vm(target, addrs, timeout): seen.update(target=target, addrs=addrs); return _out((addrs[0], '{"normalized_result":"f(){}"}'))
    monkeypatch.setattr(rea, '_run_vm', vm)
    r = rea.decompile(pe64, [pe64.base + 0x1030, pe64.base + 0x1030, pe64.base + 0x1090])
    assert seen['addrs'] == ['0x180001030', '0x180001090'] and seen['target'] == pe64.raw
    assert r[0]['code'] == 'f(){}\n' and r[0]['rva'] == 0x1030 and 'missing' in r[1]['error']


def test_memory_dump_is_rebuilt_as_a_file(pe64):
    dump = PEImage(data=bytes(pe64.img), mapped=True, base=0x45000000)
    again = PEImage(data=rea.file_image(dump))
    assert again.base == 0x45000000 and again.read(0x1030, 32) == pe64.read(0x1030, 32)


def test_report_section_only_when_requested(monkeypatch, tmp_path, fx64_path):
    case = tmp_path / 'case'; case.mkdir(); (case / 'fixture.dll').write_bytes(open(fx64_path, 'rb').read())
    res = pipeline.run_case(str(case), str(tmp_path / 'out'))
    assert '## 5.' not in report.report_md(res)
    monkeypatch.setattr(rea, '_run_vm', lambda t, addrs, to: _out((addrs[0], '{"normalized_result":"loader(){}"}')))
    pipeline.decompile_case(res)
    f = res['pe_analysis'][0]['decompiled'][0]
    assert f['apis'] == ['LoadLibraryA'] and 'loader(){}' in open(f['path'], encoding='utf-8').read()
    assert '## 5. Decompiled' in report.report_md(res) and f'{f["rva"]:#x}' in report.report_md(res)
    def down(*a): raise rea.SandboxError('no vm')
    monkeypatch.setattr(rea, '_run_vm', down); pipeline.decompile_case(res)
    assert 'ERROR: no vm' in report.report_md(res)


PROBE = r'''
t(){ if eval "$2" >/dev/null 2>&1; then echo "ALLOWED $1"; else echo "blocked $1"; fi; }
tcp(){ node -e 'require("net").connect(+process.argv[2],process.argv[1]).on("error",()=>process.exit(1)).on("connect",()=>process.exit(0))' $1 $2; }
t rootfs "echo x > /opt/x"; t sample "echo x > /in/target.bin"; t beside "echo x > /in/x"; t host "ls /Users"
t internet "timeout 5 sh -c 'exec 3<>/dev/tcp/1.1.1.1/443' || tcp 1.1.1.1 443"; t mac "tcp 192.168.64.1 22"
t mount "mount -t tmpfs none /mnt"; t root '[ "$(id -u)" = 0 ]'; t caps '! grep -q "CapEff:.0000000000000000" /proc/self/status'
t scratch "echo x > /work/x"
'''


@pytest.mark.sandbox
def test_real_sandbox_boundaries(tmp_path):
    rea.check_available()
    (tmp_path / 'target.bin').write_bytes(b'sample')
    argv = rea.sandbox_argv(str(tmp_path), 'slk-rea-probe') + ['--entrypoint', 'sh', rea.IMAGE, '-c', PROBE]
    lines = subprocess.run(argv, capture_output=True, text=True, timeout=60).stdout.split('\n')
    got = {l.split()[1]: l.split()[0] for l in lines if l.startswith(('ALLOWED', 'blocked'))}
    assert got.pop('scratch') == 'ALLOWED'                 # proves the probe itself works
    assert len(got) == 9 and set(got.values()) == {'blocked'}, got
    assert (tmp_path / 'target.bin').read_bytes() == b'sample' and len(list(tmp_path.iterdir())) == 1


@pytest.mark.sandbox
def test_real_decompile(pe64):
    ok, bad = rea.decompile(pe64, [pe64.base + 0x1030, pe64.base + 0x3000])
    for want in ('GetProcessHeap', 'HeapAlloc', 'memcpy', '0x33'): assert want in ok['code']
    assert 'error' in bad


@pytest.mark.sandbox
def test_real_timeout_kills_the_vm(pe64, monkeypatch):
    names, real = [], rea.sandbox_argv                     # only our own VM: other analyses may be running
    monkeypatch.setattr(rea, 'sandbox_argv', lambda d, name, *a, **k: names.append(name) or real(d, name, *a, **k))
    with pytest.raises(rea.SandboxError, match='timed out'): rea.decompile(pe64, [pe64.base + 0x1030], timeout=3)
    listed = subprocess.run(['container', 'list', '--all'], capture_output=True, text=True).stdout
    assert len(names) == 1 and names[0].startswith('slk-rea-') and names[0] not in listed
