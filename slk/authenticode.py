"""Module 2: Authenticode hash check without external verification libs.

Computes the PE hash the way SignTool does (skip CheckSum, the Security
data-directory entry and the certificate table itself), extracts the digest
declared inside the PKCS#7 SpcIndirectDataContent and compares them.
Result: 'unsigned' | 'valid' | 'hash-mismatch (tampered after signing)'.
Certificate subjects are listed via openssl if available.
"""
import hashlib, subprocess, tempfile, os, re
from .pe_load import PEImage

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

def declared_digest(blob):
    """Find the SpcIndirectDataContent messageDigest OCTET STRING (first 20/32-byte octet string)."""
    # cheap ASN.1 walk: look for OID 1.3.6.1.4.1.311.2.1.15 then the first OCTET STRING of len 20/32/48
    i = blob.find(b'\x06\x0a\x2b\x06\x01\x04\x01\x82\x37\x02\x01\x0f')
    if i < 0: i = 0
    m = re.search(rb'\x04(\x14|\x20|\x30)', blob[i:i+600])
    while m:
        ln = m.group(1)[0]; s = i + m.start() + 2
        d = blob[s:s+ln]
        if len(d) == ln: return d.hex()
        m = re.search(rb'\x04(\x14|\x20|\x30)', blob[s:s+600])
    return None

def cert_subjects(blob):
    try:
        with tempfile.NamedTemporaryFile(suffix='.p7', delete=False) as f: f.write(blob); p = f.name
        out = subprocess.run(['openssl', 'pkcs7', '-inform', 'DER', '-in', p, '-print_certs', '-noout'],
                             capture_output=True, text=True, timeout=20).stdout
        os.unlink(p)
        return [l.split('subject=', 1)[1].strip() for l in out.splitlines() if l.startswith('subject=')]
    except Exception:
        return []

def check(pe: PEImage):
    va, size = pe.security_dir()
    if not va or not size:
        return dict(status='unsigned')
    blob = pe.raw[va+8: va+size]
    decl = declared_digest(blob)
    res = dict(declared=decl, subjects=cert_subjects(blob))
    for algo in ('sha1', 'sha256'):
        h = pe_hash(pe, algo); res['computed_' + algo] = h
        if decl and h == decl:
            res['status'] = 'valid'; res['algo'] = algo; return res
    res['status'] = 'hash-mismatch (tampered after signing)' if decl else 'signature present, digest not parsed'
    return res
