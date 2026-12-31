"""Family drivers tested without real containers: the stream cipher is its own inverse."""
import struct
from slk.families import teniodl_db


def test_teniodl_decrypt_roundtrip():
    pt = bytes(range(256)) * 3 + b'tail'
    for ctr in (0, 1, 5):
        ct = teniodl_db.decrypt(pt, ctr)
        assert ct != pt
        assert teniodl_db.decrypt(ct, ctr) == pt
    assert teniodl_db.decrypt(teniodl_db.decrypt(pt, 1), 2) != pt   # counter matters


def test_teniodl_block_is_deterministic():
    assert teniodl_db.block(teniodl_db.state(3)) == teniodl_db.block(teniodl_db.state(3))
    assert len(teniodl_db.block(teniodl_db.state(0))) == 64


def test_parse_container_synthetic():
    blobs = [b'A' * 10, b'B' * 0, b'C' * 33, b'D' * 1]
    hdr = bytes(c ^ 0xAA for c in struct.pack('<4I', *map(len, blobs)))
    d = hdr + b''.join(blobs) + b'trailer'
    sizes, got, trailer = teniodl_db.parse_container(d)
    assert sizes == (10, 0, 33, 1) and got == blobs and trailer == b'trailer'
