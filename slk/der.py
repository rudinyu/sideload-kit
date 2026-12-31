"""Module 2 helper: minimal DER (ASN.1) walker, enough to pull the declared digest out of an
Authenticode PKCS#7 blob without external libraries.

Offsets are relative to the start of the blob handed in (for authenticode.check that is the
PKCS#7 body = file offset of the certificate table + 8).
"""
from __future__ import annotations
from typing import Iterator, NamedTuple

OID_SPC_INDIRECT_DATA = '1.3.6.1.4.1.311.2.1.4'    # contentType of the signed content (SPC_INDIRECT_DATA_OBJID)
OID_SPC_PE_IMAGE_DATA = '1.3.6.1.4.1.311.2.1.15'   # type inside SpcAttributeTypeAndOptionalValue (SPC_PE_IMAGE_DATA_OBJID)
DIGEST_OIDS = {'1.3.14.3.2.26': 'sha1', '2.16.840.1.101.3.4.2.1': 'sha256',
               '2.16.840.1.101.3.4.2.2': 'sha384', '2.16.840.1.101.3.4.2.3': 'sha512',
               '1.2.840.113549.2.5': 'md5'}
TAG_SEQUENCE, TAG_SET, TAG_OID, TAG_OCTET, TAG_CTX0 = 0x30, 0x31, 0x06, 0x04, 0xa0


class Node(NamedTuple):
    """One TLV: tag byte (class+constructed bits included), value bytes, offset of the tag, offset after the TLV."""
    tag: int
    value: bytes
    start: int
    end: int

    @property
    def constructed(self) -> bool:
        return bool(self.tag & 0x20)


def read_tlv(blob: bytes, off: int = 0) -> Node:
    """Decode the TLV at ``off``. Supports short and long-form definite lengths only
    (indefinite length, as BER allows, raises ValueError)."""
    if off + 2 > len(blob): raise ValueError('truncated TLV at %#x' % off)
    tag, ln = blob[off], blob[off + 1]
    if tag & 0x1f == 0x1f: raise ValueError('multi-byte tag at %#x unsupported' % off)
    p = off + 2
    if ln == 0x80: raise ValueError('indefinite length at %#x unsupported' % off)
    if ln & 0x80:
        n = ln & 0x7f
        if n == 0 or n > 4 or p + n > len(blob): raise ValueError('bad long length at %#x' % off)
        ln = int.from_bytes(blob[p:p + n], 'big'); p += n
    if p + ln > len(blob): raise ValueError('TLV at %#x runs past end' % off)
    return Node(tag, blob[p:p + ln], off, p + ln)


def children(node: Node) -> list[Node]:
    """Decode the TLVs inside a constructed node (offsets are relative to node.value)."""
    out, off = [], 0
    while off < len(node.value):
        n = read_tlv(node.value, off); out.append(n); off = n.end
    return out


def decode_oid(value: bytes) -> str:
    """OID content bytes -> dotted string."""
    if not value: return ''
    first = value[0]; parts = [str(first // 40), str(first % 40)]; v = 0
    for b in value[1:]:
        v = (v << 7) | (b & 0x7f)
        if not b & 0x80: parts.append(str(v)); v = 0
    return '.'.join(parts)


def walk(node: Node) -> Iterator[Node]:
    """Depth-first over node and every constructed descendant (stops descending on decode errors)."""
    yield node
    if node.constructed:
        try: kids = children(node)
        except ValueError: return
        for k in kids: yield from walk(k)


def find_spc_indirect_data(blob: bytes) -> Node | None:
    """Return the SpcIndirectDataContent SEQUENCE inside a PKCS#7 blob, or None.
    It is the [0] EXPLICIT content of the SEQUENCE whose first child is OID 1.3.6.1.4.1.311.2.1.4
    (SignedData.contentInfo); its data.type is normally 1.3.6.1.4.1.311.2.1.15 (SpcPeImageData)."""
    try: root = read_tlv(blob)
    except ValueError: return None
    for n in walk(root):
        if n.tag != TAG_SEQUENCE: continue
        try: kids = children(n)
        except ValueError: continue
        if len(kids) >= 2 and kids[0].tag == TAG_OID and decode_oid(kids[0].value) == OID_SPC_INDIRECT_DATA and kids[1].tag == TAG_CTX0:
            inner = children(kids[1])
            if inner and inner[0].tag == TAG_SEQUENCE: return inner[0]
    return None


def spc_digest(blob: bytes) -> tuple[str | None, str | None]:
    """(digest_hex, algo_name) declared in the PKCS#7 SpcIndirectDataContent.messageDigest,
    or (None, None). algo_name is 'sha1'/'sha256'/... or the raw OID if unknown."""
    spc = find_spc_indirect_data(blob)
    if spc is None: return None, None
    try:
        kids = children(spc)                     # [data, messageDigest]
        if len(kids) < 2 or kids[1].tag != TAG_SEQUENCE: return None, None
        di = children(kids[1])                   # [AlgorithmIdentifier, OCTET STRING]
        if len(di) < 2 or di[0].tag != TAG_SEQUENCE or di[1].tag != TAG_OCTET: return None, None
        alg = children(di[0])
        oid = decode_oid(alg[0].value) if alg and alg[0].tag == TAG_OID else ''
        return di[1].value.hex(), DIGEST_OIDS.get(oid, oid or None)
    except ValueError:
        return None, None
