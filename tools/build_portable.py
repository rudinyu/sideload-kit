"""Build the portable Windows zip: Python's embeddable distribution + slk + its three wheels, no installer.

    python3 -I tools/build_portable.py -o dist            # -> dist/slk-portable-win64-<version>.zip

Runs on any OS (it only downloads and unpacks; nothing is executed), so the zip can be built and
checked on a Mac and is built for real on windows-latest by .github/workflows/portable.yml, which
also runs the result. Layout of the zip:

    slk-portable-win64/
        slk.cmd            "%~dp0python\\python.exe" -I -m slk %*
        README.txt
        python/            python.org embeddable build, python313._pth points at Lib\\site-packages
            Lib/site-packages/   slk, pefile, capstone, unicorn (wheels unpacked, nothing else)

A ._pth file makes the interpreter ignore PYTHONPATH, the user site directory and registry entries,
so the same isolation `slk` asks for with -I holds here too. Every download is checked against a
pinned sha256 (the interpreter) or the sha256 PyPI publishes (the wheels).
"""
from __future__ import annotations
import argparse, glob, hashlib, io, json, os, re, shutil, subprocess, sys, urllib.request, zipfile

PYTHON_VERSION = '3.13.17'
PYTHON_SHA256 = '9e35319bffedab8b36ad44d8f377cb4f1733bcec257a0b6d04d94f01486ddb38'   # python-3.13.17-embed-amd64.zip
PYTHON_URL = f'https://www.python.org/ftp/python/{PYTHON_VERSION}/python-{PYTHON_VERSION}-embed-amd64.zip'
DEPS = ('pefile', 'capstone', 'unicorn')        # keep in step with pyproject.toml [project].dependencies
CPTAG = 'cp' + ''.join(PYTHON_VERSION.split('.')[:2])          # cp313
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOP = 'slk-portable-win64'

SLK_CMD = '@echo off\r\n"%~dp0python\\python.exe" -I -m slk %*\r\nexit /b %ERRORLEVEL%\r\n'
README_TXT = '''sideload-kit {version} - portable build for Windows (64-bit)

Nothing to install: unzip this folder anywhere and run slk.cmd from a command prompt or PowerShell.

    slk.cmd --version
    slk.cmd analyze suspicious.img
    slk.cmd skill --install            (the guide for AI agents; add ~\\.claude\\skills for Claude Code)

To use it as plain `slk`, add this folder to your PATH, or run install.ps1 from the repository, which
downloads this zip, unpacks it under %LOCALAPPDATA%\\Programs and adds it to PATH.

Contents: Python {python} (embeddable build from python.org) and the packages slk, pefile, capstone
and unicorn in python\\Lib\\site-packages. Nothing here runs a sample. The interpreter ignores
PYTHONPATH and other Python installations on the machine (python\\python313._pth).

Project: https://github.com/rudinyu/sideload-kit
'''


def fetch(url: str, sha256: str | None = None) -> bytes:
    with urllib.request.urlopen(url, timeout=120) as r: data = r.read()
    h = hashlib.sha256(data).hexdigest()
    if sha256 and h != sha256: raise SystemExit(f'{url}: sha256 {h} != expected {sha256}')
    return data


def wheel_rank(filename: str) -> int:
    """How well a wheel fits CPython {CPTAG} on win_amd64: higher is better, -1 does not fit."""
    m = re.match(r'^[^-]+-[^-]+(?:-[^-]+)?-([^-]+)-([^-]+)-([^-]+)\.whl$', filename)
    if not m: return -1
    pys, abi, plat = m.group(1).split('.'), m.group(2), m.group(3)
    if plat not in ('any', 'win_amd64'): return -1
    if CPTAG in pys and abi == CPTAG: return 4
    if abi == 'abi3' and any(re.fullmatch(r'cp3\d+', p) and int(p[3:]) <= int(CPTAG[3:]) for p in pys): return 3
    if abi == 'none' and any(p in ('py3', 'py2', CPTAG) for p in pys): return 2 if plat == 'win_amd64' else 1
    return -1


def pick_wheel(project: str) -> dict:
    """The best-fitting wheel of the newest release on PyPI: dict(filename, url, sha256). Refuses a
    release that declares a real dependency (the build would then ship an incomplete site-packages)."""
    j = json.loads(fetch(f'https://pypi.org/pypi/{project}/json'))
    ver = j['info']['version']
    ours = tuple(int(x) for x in PYTHON_VERSION.split('.')[:2])
    for req in j['info'].get('requires_dist') or []:
        marker = req.split(';', 1)[1] if ';' in req else ''
        m = re.search(r'python_version\s*(<=?)\s*"(\d+)\.(\d+)"', marker)
        old = m and (ours >= (int(m.group(2)), int(m.group(3))) if m.group(1) == '<' else ours > (int(m.group(2)), int(m.group(3))))
        if 'extra ==' in marker or old: continue          # only for an extra, or only for an older Python
        raise SystemExit(f'{project} {ver} depends on {req!r}: add it to DEPS in {__file__}')
    files = [(wheel_rank(f['filename']), f) for f in j['releases'][ver] if f['packagetype'] == 'bdist_wheel']
    rank, f = max(files, key=lambda t: t[0], default=(-1, None))
    if rank < 0: raise SystemExit(f'{project} {ver}: no wheel for {CPTAG}/win_amd64 on PyPI')
    return dict(filename=f['filename'], url=f['url'], sha256=f['digests']['sha256'], version=ver)


def unpack_wheel(data: bytes, site: str) -> None:
    """Install a wheel by unpacking it: purelib/platlib .data dirs merge into site-packages, scripts are
    dropped (slk.cmd is the launcher). Equivalent to `pip install --no-deps --target` for these wheels."""
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        for info in z.infolist():
            name = info.filename
            m = re.match(r'^[^/]+\.data/(purelib|platlib|scripts|headers|data)/(.*)$', name)
            if m:
                if m.group(1) not in ('purelib', 'platlib'): continue
                name = m.group(2)
            if not name or name.endswith('/') or '..' in name.split('/'): continue
            dst = os.path.join(site, *name.split('/'))
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            with z.open(info) as src, open(dst, 'wb') as out: shutil.copyfileobj(src, out)


def build_slk_wheel(tmp: str) -> str:
    """Build sideload-kit's own wheel into tmp with uv (if present) or pip, and return its path."""
    for cmd in (['uv', 'build', '--wheel', '-o', tmp, ROOT], [sys.executable, '-m', 'pip', 'wheel', '--no-deps', '-w', tmp, ROOT]):
        if shutil.which(cmd[0]) is None and cmd[0] != sys.executable: continue
        r = subprocess.run(cmd, capture_output=True, text=True)
        if r.returncode == 0:
            whl = glob.glob(os.path.join(tmp, 'sideload_kit-*.whl'))
            if whl: return whl[0]
        sys.stderr.write(r.stdout[-800:] + r.stderr[-800:])
    raise SystemExit('could not build the sideload-kit wheel (need uv or pip)')


def build(out_dir: str, cache: str | None) -> str:
    sys.path.insert(0, ROOT)
    from slk import __version__ as version
    work = os.path.join(out_dir, TOP)
    if os.path.isdir(work): shutil.rmtree(work)
    py = os.path.join(work, 'python'); site = os.path.join(py, 'Lib', 'site-packages')
    os.makedirs(site)
    # 1. the interpreter
    cached = os.path.join(cache, os.path.basename(PYTHON_URL)) if cache else None
    if cached and os.path.isfile(cached): data = open(cached, 'rb').read(); assert hashlib.sha256(data).hexdigest() == PYTHON_SHA256, cached
    else:
        print(f'downloading {PYTHON_URL}'); data = fetch(PYTHON_URL, PYTHON_SHA256)
        if cached: os.makedirs(cache, exist_ok=True); open(cached, 'wb').write(data)
    with zipfile.ZipFile(io.BytesIO(data)) as z: z.extractall(py)
    pth = glob.glob(os.path.join(py, 'python3*._pth'))
    assert len(pth) == 1, pth
    open(pth[0], 'w', newline='\r\n').write('\n'.join([os.path.basename(pth[0]).replace('._pth', '.zip'), '.', 'Lib\\site-packages',
                                                        '# site is not imported: no user site, no .pth files from elsewhere', '']))
    # 2. the packages
    manifest = [dict(project='python', version=PYTHON_VERSION, file=os.path.basename(PYTHON_URL), sha256=PYTHON_SHA256)]
    tmp = os.path.join(out_dir, '_wheels'); os.makedirs(tmp, exist_ok=True)
    slk_whl = build_slk_wheel(tmp)
    unpack_wheel(open(slk_whl, 'rb').read(), site)
    manifest.append(dict(project='sideload-kit', version=version, file=os.path.basename(slk_whl), sha256=hashlib.sha256(open(slk_whl, 'rb').read()).hexdigest()))
    for dep in DEPS:
        w = pick_wheel(dep)
        print(f'{dep} {w["version"]}: {w["filename"]}')
        unpack_wheel(fetch(w['url'], w['sha256']), site)
        manifest.append(dict(project=dep, version=w['version'], file=w['filename'], sha256=w['sha256']))
    shutil.rmtree(tmp)
    # 3. launcher, notes, zip
    open(os.path.join(work, 'slk.cmd'), 'w', newline='').write(SLK_CMD)
    open(os.path.join(work, 'README.txt'), 'w', newline='\r\n', encoding='utf-8').write(README_TXT.format(version=version, python=PYTHON_VERSION))
    json.dump(manifest, open(os.path.join(work, 'manifest.json'), 'w'), indent=1)
    zpath = os.path.join(out_dir, f'{TOP}-{version}.zip')
    with zipfile.ZipFile(zpath, 'w', zipfile.ZIP_DEFLATED) as z:
        for d, _, files in os.walk(work):
            for f in sorted(files):
                p = os.path.join(d, f); z.write(p, os.path.relpath(p, out_dir).replace(os.sep, '/'))
    open(zpath + '.sha256', 'w', newline='\n').write(f'{hashlib.sha256(open(zpath, "rb").read()).hexdigest()}  {os.path.basename(zpath)}\n')
    print(f'wrote {zpath} ({os.path.getsize(zpath) // 1048576} MB) and {zpath}.sha256')
    return zpath


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('-o', '--out', default=os.path.join(ROOT, 'dist'), help='output directory (default dist/)')
    ap.add_argument('--cache', default=None, help='directory that keeps the downloaded interpreter zip between builds')
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    build(a.out, a.cache)


if __name__ == '__main__': main()
