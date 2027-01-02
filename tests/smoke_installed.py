"""CI: run the installed `slk` command the way a user does, from a folder that contains planted files.
All samples are the harmless hand-built fixtures. SLK_PYTHON=<python.exe of the portable zip> runs that
interpreter's `-I -m slk` instead of the `slk` installed next to this Python."""
import os, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [HERE, os.path.dirname(HERE)]
from fixtures.pe_writer import build_x64_fixture   # noqa: E402

if os.environ.get('SLK_PYTHON'):
    cmd = [os.environ['SLK_PYTHON'], '-I', '-m', 'slk']
else:
    slk = shutil.which('slk', path=os.path.dirname(sys.executable) + os.pathsep + os.path.join(os.path.dirname(sys.executable), 'Scripts'))
    assert slk, 'slk is not installed next to this Python'
    cmd = [slk]
d = tempfile.mkdtemp()
for n in ('json.py', 'pefile.py', 'subprocess.py', 'argparse.py', 'urllib.py', 'socket.py'): open(os.path.join(d, n), 'w', encoding='utf-8').write('raise SystemExit("PLANTED")')
if os.name == 'nt':                 # a planted program that would be visible if it ran
    shutil.copy(os.path.join(os.environ['SystemRoot'], 'System32', 'whoami.exe'), os.path.join(d, 'openssl.exe'))
case = os.path.join(d, '案例'); os.mkdir(case)
open(os.path.join(case, '可疑.dll'), 'wb').write(build_x64_fixture().data)
env = dict(os.environ, PYTHONPATH=d)


def run(*args, code=0):
    r = subprocess.run([*cmd, *args], cwd=d, env=env, capture_output=True, encoding='utf-8')
    print('$ slk', *map(ascii, args)); print(ascii(r.stdout)[:1500]); print(ascii(r.stderr)[:600])
    assert r.returncode == code and 'PLANTED' not in r.stdout + r.stderr, r.returncode
    return r.stdout


assert run('--version').startswith('slk ')
out = run('analyze', '案例')
assert 'http://fixture.example/c2' in out and '可疑.dll' in out
if sys.platform != 'darwin': assert 'needs a Mac' in out
assert os.path.isfile(os.path.join(d, 'out', '案例', 'report.md'))
run('feed', os.path.join('out', '案例'), '-o', 'feed')
assert os.path.isfile(os.path.join(d, 'feed', 'block-domain.txt'))
run('scan', 'feed', '案例', code=2)                 # the fixture is no attack, so there is nothing to look for
run('explain', os.path.join('out', '案例'), '--url', 'http://127.0.0.1:1', code=1)      # no model server there
run('sig', os.path.join('案例', '可疑.dll'))
run('sig', 'json.py', code=1)      # not a PE file: exit status must survive the restart
print('OK')
