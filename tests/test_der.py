"""slk.der: hand-built DER blob shaped like Authenticode's SpcIndirectDataContent, plus real samples if present."""
import os, pytest
from slk import der, authenticode
from slk.pe_load import PEImage

SAMPLES = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'samples')


def tlv(tag: int, value: bytes) -> bytes:
    n = len(value)
    if n < 0x80: return bytes([tag, n]) + value
    lb = n.to_bytes((n.bit_length() + 7) // 8, 'big')
    return bytes([tag, 0x80 | len(lb)]) + lb + value


def oid(s: str) -> bytes:
    parts = [int(x) for x in s.split('.')]
    out = bytes([parts[0] * 40 + parts[1]])
    for v in parts[2:]:
        enc = bytes([v & 0x7f]); v >>= 7
        while v: enc = bytes([0x80 | (v & 0x7f)]) + enc; v >>= 7
        out += enc
    return tlv(0x06, out)


def build_pkcs7(digest: bytes, algo_oid='2.16.840.1.101.3.4.2.1', pad=0) -> bytes:
    data = tlv(0x30, oid('1.3.6.1.4.1.311.2.1.15') + tlv(0x05, b''))                # SpcAttributeTypeAndOptionalValue (SpcPeImageData)
    digest_info = tlv(0x30, tlv(0x30, oid(algo_oid) + tlv(0x05, b'')) + tlv(0x04, digest))
    spc = tlv(0x30, data + digest_info)
    content_info = tlv(0x30, oid('1.3.6.1.4.1.311.2.1.4') + tlv(0xa0, spc))     # SPC_INDIRECT_DATA contentType
    signed = tlv(0x30, tlv(0x02, b'\x01') + tlv(0x31, b'') + content_info + tlv(0x04, b'\0' * pad))
    return tlv(0x30, oid('1.2.840.113549.1.7.2') + tlv(0xa0, signed))


def test_oid_roundtrip():
    assert der.decode_oid(oid('1.3.6.1.4.1.311.2.1.15')[2:]) == '1.3.6.1.4.1.311.2.1.15'
    assert der.decode_oid(oid('2.16.840.1.101.3.4.2.1')[2:]) == '2.16.840.1.101.3.4.2.1'


def test_spc_digest_short_and_long_lengths():
    d = bytes(range(32))
    assert der.spc_digest(build_pkcs7(d)) == (d.hex(), 'sha256')
    assert der.spc_digest(build_pkcs7(d[:20], '1.3.14.3.2.26', pad=0x300)) == (d[:20].hex(), 'sha1')   # long-form lengths
    assert authenticode.declared_digest(build_pkcs7(d)) == d.hex()


def test_spc_digest_garbage_is_none():
    assert der.spc_digest(b'\x30\x80' + b'\0' * 10) == (None, None)
    assert der.spc_digest(b'') == (None, None)
    assert der.spc_digest(tlv(0x30, oid('1.2.3'))) == (None, None)


@pytest.mark.parametrize('rel,status', [('rainmeter/MSU804761.exe', 'valid'),
                                        ('teniodl/TenioDL_core.dll', 'hash-mismatch (tampered after signing)')])
def test_real_samples_authenticode(rel, status):
    p = os.path.join(SAMPLES, rel)
    if not os.path.exists(p): pytest.skip('sample not present')
    r = authenticode.check(PEImage(p))
    assert r['status'] == status and r['declared_algo'] in ('sha1', 'sha256') and len(r['declared']) in (40, 64)
