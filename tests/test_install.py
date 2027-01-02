"""What an installed copy depends on: everything it needs lives inside the slk package."""
import os, subprocess, sys
import pytest
import slk
from slk import _entry as m, apihash, rea

PKG = os.path.dirname(os.path.abspath(slk.__file__))
ROOT = os.path.dirname(PKG)


def test_runtime_files_are_inside_the_package():
    assert os.path.abspath(apihash.DEFAULT_NAMES_PATH).startswith(PKG + os.sep) and 'LoadLibraryA' in apihash.load_names()
    for f in ('Containerfile', 'build.sh', 'package.json', 'package-lock.json'):
        assert os.path.isfile(os.path.join(PKG, 'sandbox', 'rea', f))


def test_cli_restarts_isolated(monkeypatch):
    seen = {}
    def execv(exe, argv): seen['argv'] = argv; raise SystemExit
    monkeypatch.setattr(m.os, 'execv', execv); monkeypatch.setattr(m, '_run_and_wait', lambda argv: execv(None, argv)); monkeypatch.setattr(m.sys, 'argv', ['slk', 'sig', 'a b.dll'])
    monkeypatch.setattr(m.sys, 'flags', type('F', (), {'isolated': 0}))
    with pytest.raises(SystemExit): m.cli()
    assert seen['argv'] == [sys.executable, '-I', '-m', 'slk', 'sig', 'a b.dll']


def test_planted_modules_are_not_loaded(tmp_path):
    for n in ('json', 'pefile', 'argparse'): (tmp_path / f'{n}.py').write_text('raise SystemExit("PLANTED")', encoding='utf-8')
    # what the installed console script does, run from a hostile directory that is also on PYTHONPATH
    code = f'import sys; sys.path.append({ROOT!r}); import os; from slk import _entry; os.execv = lambda e, a: print("restart", a[1:4]) or sys.exit(0); _entry._run_and_wait = lambda a: os.execv(0, a)\n_entry.cli()'
    env = dict(os.environ, PYTHONPATH=str(tmp_path))
    r = subprocess.run([sys.executable, '-c', code], cwd=tmp_path, capture_output=True, encoding='utf-8', env=env)
    assert 'PLANTED' not in r.stdout + r.stderr
    born_isolated = subprocess.run([sys.executable, '-c', 'import sys; print(sys.flags.isolated)'], capture_output=True, encoding='utf-8', env=env).stdout.strip() == '1'
    if born_isolated:       # a python._pth build (the portable zip): already isolated, no restart, straight to the CLI
        assert r.returncode == 2 and 'usage: slk' in r.stderr and 'restart' not in r.stdout
    else:
        assert r.stdout.strip() == "restart ['-I', '-m', 'slk']"


def _slk(*args, cwd=None):
    return subprocess.run([sys.executable, '-I', os.path.join(ROOT, 'slk-cli.py'), *args], capture_output=True, encoding='utf-8', cwd=cwd)


def test_version_and_family_from_any_directory(tmp_path):
    assert _slk('--version', cwd=tmp_path).stdout.strip() == f'slk {slk.__version__}'
    r = _slk('family', 'rainmeter_bin', '--help', cwd=tmp_path)
    assert r.returncode == 0 and '--resolver-off' in r.stdout and 'slk family rainmeter_bin' in r.stdout
    assert _slk('family', 'nope', 'x').returncode == 2


def test_build_sandbox_runs_the_bundled_script(monkeypatch):
    monkeypatch.setattr(rea, 'MACOS', True); monkeypatch.setattr(rea.shutil, 'which', lambda n: '/x/container')
    monkeypatch.setattr(rea.subprocess, 'run', lambda argv, **k: subprocess.CompletedProcess(argv, 0 if os.path.isfile(argv[1]) else 1))
    assert rea.build_image() == 0
