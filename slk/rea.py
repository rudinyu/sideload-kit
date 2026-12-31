"""Module 9 (optional): decompile chosen functions with REA + Ghidra inside a throw-away VM.

The sample is parsed by third-party code here (Ghidra, Node), so this never runs on the host: each
call boots one Apple `container` VM with no network, no capabilities, a read-only root filesystem and
one read-only mount holding a copy of the sample. Results come back over stdout only. If the sandbox
is not available the call FAILS; there is deliberately no option to run REA outside it.
REA can also launch or debug a target. Only `rea decompile` is ever invoked (see _SCRIPT), and nothing
from the caller reaches the command line except addresses formatted from ints.
Addresses are VAs; every result also carries the RVA. Build the image with `slk build-sandbox`.
"""
from __future__ import annotations
import json, os, re, shutil, subprocess, sys, tempfile, time, uuid
from .pe_load import PEImage

IMAGE = os.environ.get('SLK_REA_IMAGE', 'slk-rea:7.2.0')
MACOS = sys.platform == 'darwin'
MAX_OUTPUT = 32 << 20            # bytes of VM output accepted; output derived from malware is untrusted
MAX_FUNCTIONS = 50

# argv = addresses. The checkpoint (tmpfs, dies with the VM) lets calls 2..n skip Ghidra's import.
_SCRIPT = r'''
mkdir -p /work/ckpt && chmod 700 /work/ckpt && export REA_GHIDRA_CHECKPOINT_DIR=/work/ckpt
for a in "$@"; do
  echo "@@fn $a"
  rea decompile /in/target.bin "$a" --provider ghidra --detail complete --no-retain --json 2>/work/err || head -c 2000 /work/err
  echo
done
echo "@@end"
'''

class SandboxError(RuntimeError):
    """The sandbox is missing, timed out, or returned something that cannot be trusted."""

def sandbox_argv(in_dir: str, name: str, cpus: int = 4, memory: str = '6g') -> list[str]:
    """The `container run` prefix that defines the sandbox; in_dir is the only host path exposed."""
    if ',' in in_dir: raise SandboxError('mount path contains a comma')
    return ['container', 'run', '--rm', '--name', name, '--progress', 'none',
            '--network', 'none', '--no-dns', '--read-only', '--cap-drop', 'ALL', '--user', '1000:1000',
            '--cpus', str(cpus), '--memory', memory, '--tmpfs', '/work', '--tmpfs', '/tmp',
            '--mount', f'type=bind,source={in_dir},target=/in,readonly']

def check_available() -> None:
    """Raise SandboxError with a fix if the VM runtime or the image is missing."""
    if not MACOS: raise SandboxError('decompiling needs a Mac with Apple silicon; everything else works on this system')
    if not shutil.which('container'):
        raise SandboxError("Apple's `container` is not installed; REA only runs inside it")
    try: r = subprocess.run(['container', 'image', 'inspect', IMAGE], capture_output=True, timeout=30)
    except subprocess.TimeoutExpired: raise SandboxError('`container` does not respond; try `container system start`') from None
    if r.returncode: raise SandboxError(f'image {IMAGE} not found or `container` not running; run `slk build-sandbox`')

def build_image() -> int:
    """Build the sandbox image from the definition shipped in slk/sandbox/rea/ (needs network and a
    local Ghidra 12.2+, which is only copied). Returns the exit status of build.sh."""
    if not MACOS: raise SandboxError('decompiling needs a Mac with Apple silicon; everything else works on this system')
    if not shutil.which('container'): raise SandboxError("Apple's `container` is not installed")
    script = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'sandbox', 'rea', 'build.sh')
    return subprocess.run(['/bin/sh', script], env=dict(os.environ, SLK_REA_IMAGE=IMAGE)).returncode

def _run_vm(target: bytes, addrs: list[str], timeout: float) -> str:
    """Boot one VM over a private read-only copy of target and return its stdout. The VM is killed on
    timeout, on oversized output and on interruption."""
    check_available()
    name = 'slk-rea-' + uuid.uuid4().hex[:12]
    with tempfile.TemporaryDirectory(prefix='slk-rea-') as tmp:
        ind = os.path.join(tmp, 'in'); os.mkdir(ind)
        with open(os.path.join(ind, 'target.bin'), 'wb') as f: f.write(target)
        os.chmod(os.path.join(ind, 'target.bin'), 0o444)
        argv = sandbox_argv(ind, name) + ['--entrypoint', 'sh', IMAGE, '-c', _SCRIPT, 'slk'] + addrs
        out_p = os.path.join(tmp, 'stdout')
        with open(out_p, 'wb') as out, open(os.path.join(tmp, 'stderr'), 'w+b') as err:
            p = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=out, stderr=err)
            why, end = None, time.monotonic() + timeout
            try:
                while p.poll() is None and not why:
                    if time.monotonic() > end: why = f'timed out after {timeout:g} s'
                    elif os.path.getsize(out_p) > MAX_OUTPUT: why = 'produced too much output'
                    else: time.sleep(0.1)
            finally:
                if p.poll() is None:
                    subprocess.run(['container', 'kill', name], capture_output=True, timeout=30)
                    try: p.wait(20)
                    except subprocess.TimeoutExpired: p.kill()
            if why: raise SandboxError(f'sandbox {why}; VM killed')
            if p.returncode:
                err.seek(0); raise SandboxError('sandbox failed: ' + clean(err.read(2000).decode(errors='replace')).strip())
        if os.path.getsize(out_p) > MAX_OUTPUT: raise SandboxError('sandbox produced too much output')
        return open(out_p, encoding='utf-8', errors='replace').read()

def clean(text: str) -> str:
    """Drop control and bidi characters: decompiled text quotes strings chosen by the malware author."""
    return re.sub(r'[\x00-\x08\x0b-\x1f\x7f-\x9f\u200e\u200f\u202a-\u202e\u2066-\u2069]', '', text)

def parse_output(text: str) -> dict[str, dict]:
    """Split the VM output into {address: {'code': str} | {'error': str}}."""
    if not text.rstrip().endswith('@@end'): raise SandboxError('sandbox output is incomplete')
    out = {}
    for part in re.split(r'(?m)^@@fn ', text)[1:]:
        addr, _, body = part.partition('\n')
        body = re.sub(r'\n@@end\s*$', '', body).strip()
        try: d = json.loads(body)
        except ValueError: out[addr] = dict(error=clean(body)[:300] or 'no output'); continue
        code = d.get('normalized_result') if isinstance(d, dict) else None
        if isinstance(code, str) and code.strip(): out[addr] = dict(code=clean(code).strip() + '\n')
        else: out[addr] = dict(error=clean(str((d.get('message') if isinstance(d, dict) else None) or 'no function body at this address'))[:300])
    return out

def function_start(pe: PEImage, rva: int) -> int:
    """RVA of the function containing rva according to .pdata (x64); rva itself when unknown."""
    return next((b for b, e in pe.pdata_functions() if b <= rva < e), rva)

def file_image(pe: PEImage) -> bytes:
    """Bytes Ghidra can load: the file itself, or for a memory dump the image with repaired headers
    (raw offsets = RVAs), so that VAs are the same as everywhere else in slk."""
    return bytes(pe.pe.write()) if pe.mapped else pe.raw

def decompile(pe: PEImage, vas: list[int], timeout: float = 600) -> list[dict]:
    """Decompile the functions containing the given VAs in one sandbox VM. Returns, in order and without
    duplicates, [{va, rva, code} | {va, rva, error}] where va/rva are the function's start address."""
    starts = list(dict.fromkeys(function_start(pe, va - pe.base) for va in vas))
    if not starts: return []
    if len(starts) > MAX_FUNCTIONS: raise ValueError(f'at most {MAX_FUNCTIONS} functions per call')
    addrs = [f'{pe.base + r:#x}' for r in starts]
    res = parse_output(_run_vm(file_image(pe), addrs, timeout))
    return [dict(va=pe.base + r, rva=r, **res.get(a, dict(error='missing from sandbox output'))) for r, a in zip(starts, addrs)]

def api_functions(pe: PEImage, sites: list[dict], limit: int = 5) -> list[dict]:
    """The functions holding the most resolved API-hash sites (pipeline 'api_sites' records), busiest
    first: [{va, rva, apis}]. These are the loader routines worth reading."""
    fns: dict[int, list[str]] = {}
    for s in sites:
        apis = [n for names in s['resolved'].values() for n in names]
        if apis: fns.setdefault(function_start(pe, s['rva']), []).extend(apis)
    top = sorted(fns.items(), key=lambda kv: (-len(kv[1]), kv[0]))[:limit]
    return [dict(va=pe.base + r, rva=r, apis=list(dict.fromkeys(a))) for r, a in top]
