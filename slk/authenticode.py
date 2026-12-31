"""Module 2: Authenticode hash check without external verification libs.

Computes the PE hash the way SignTool does (skip CheckSum, the Security
data-directory entry and the certificate table itself), extracts the digest
declared inside the PKCS#7 SpcIndirectDataContent and compares them.
Result: 'unsigned' | 'valid' | 'hash-mismatch (tampered after signing)'.
Certificate subjects are listed via openssl if available.
"""
import hashlib, subprocess, tempfile, os, re
from .pe_load import PEImage
from . import winsafe, der

def pe_hash(pe: PEImage, algo='sha256'):
    data = pe.raw
    opt = pe.pe.OPTIONAL_HEADER
    cs_off = opt.get_file_offset() + 64                       # CheckSum field
    sec = opt.DATA_DIRECTORY[4]
    sd_off = sec.get_file_offset()
    cert_off = sec.VirtualAddress                             # file offset of cert table
    h = hashlib.new(algo)
    h.update(data[:cs_off]); h.update(data[cs_off+4:sd_off]); h.update(data[sd_off+8:cert_off if cert_off else len(data)])
    if cert_off and cert_off + sec.Size < len(data):          # data after the cert table (rare)
        h.update(data[cert_off + sec.Size:])
    return h.hexdigest()

def declared_digest_info(blob: bytes) -> tuple[str | None, str | None]:
    """(digest_hex, algo) from the PKCS#7 SpcIndirectDataContent via a real DER walk (slk.der).
    blob = certificate table body (file offset security_dir.VirtualAddress + 8)."""
    return der.spc_digest(blob)

def declared_digest(blob: bytes) -> str | None:
    """Declared digest as hex (backward-compatible wrapper around declared_digest_info)."""
    return declared_digest_info(blob)[0]

def cert_subjects(blob):
    tool = winsafe.find_tool('openssl')
    if not tool: return []
    try:
        with tempfile.NamedTemporaryFile(suffix='.p7', delete=False) as f: f.write(blob); p = f.name
        out = subprocess.run([tool, 'pkcs7', '-inform', 'DER', '-in', p, '-print_certs', '-noout'],
                             capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=20).stdout
        os.unlink(p)
        return [l.split('subject=', 1)[1].strip() for l in out.splitlines() if l.startswith('subject=')]
    except Exception:
        return []

def check(pe: PEImage) -> dict:
    """Authenticode status of a file-backed PEImage.
    status: 'unsigned' | 'valid' | 'hash-mismatch (tampered after signing)' | 'signature present, digest not parsed'.
    Also returns the declared digest/algo, the recomputed PE hashes and certificate subjects."""
    va, size = pe.security_dir()
    if not va or not size:
        return dict(status='unsigned')
    blob = pe.raw[va+8: va+size]
    decl, algo = declared_digest_info(blob)
    res = dict(declared=decl, declared_algo=algo, subjects=cert_subjects(blob))
    algos = [algo] if algo in hashlib.algorithms_available else []
    algos += [a for a in ('sha1', 'sha256') if a not in algos]
    for a in algos:
        h = pe_hash(pe, a); res['computed_' + a] = h
        if decl and h == decl:
            res['status'] = 'valid'; res['algo'] = a; return res
    res['status'] = 'hash-mismatch (tampered after signing)' if decl else 'signature present, digest not parsed'
    return res
