"""Family module: TenioDL_core.dll side-load + zymophore.db container (Gh0st/BlueBerry chain).

Container: 16-byte header XOR 0xAA = 4 little-endian blob sizes, blobs follow.
Cipher:    ChaCha variant — 12 rounds (6 double rounds), QR rotations 16/11/8/5,
           custom constants, counter starts at blob_index + 1.
Key/nonce are literals in the DLL's loader; override with --key/--nonce if a new build changes them.
"""
import struct, sys, os, argparse
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))
from slk.carve import entropy, find_pe, score_plaintext

M = 0xffffffff
CONSTS = (0x9e3779b9, 0x7f4a7c15, 0xb5297a4d, 0x1b56c4e9)
KEY = (0x9a2d8c4f, 0xd47137eb, 0x10b9a25e, 0x0b88f36c, 0x73cd4495, 0xb5fa621e, 0xac82df01, 0x609b3e57)
NONCE = (0x84ac167d, 0xb0523fe9, 0xc59e4a61)
ROT = (16, 11, 8, 5)
ROUNDS = 6

def rol(x, n): return ((x << n) | (x >> (32 - n))) & M
def qr(s, a, b, c, d, r=ROT):
    s[a] = (s[a] + s[b]) & M; s[d] = rol(s[d] ^ s[a], r[0])
    s[c] = (s[c] + s[d]) & M; s[b] = rol(s[b] ^ s[c], r[1])
    s[a] = (s[a] + s[b]) & M; s[d] = rol(s[d] ^ s[a], r[2])
    s[c] = (s[c] + s[d]) & M; s[b] = rol(s[b] ^ s[c], r[3])
def block(st, rounds=ROUNDS, rot=ROT):
    s = list(st)
    for _ in range(rounds):
        qr(s,0,4,8,12,rot); qr(s,1,5,9,13,rot); qr(s,2,6,10,14,rot); qr(s,3,7,11,15,rot)
        qr(s,0,5,10,15,rot); qr(s,1,6,11,12,rot); qr(s,2,7,8,13,rot); qr(s,3,4,9,14,rot)
    return struct.pack('<16I', *[(s[i] + st[i]) & M for i in range(16)])
def state(ctr, key=KEY, nonce=NONCE, consts=CONSTS):
    return [consts[0], consts[1], key[0], key[1], key[2], key[3], consts[2], consts[3],
            key[4], key[5], key[6], key[7], ctr & M, nonce[0], nonce[1], nonce[2]]
def decrypt(data, ctr0, **kw):
    out = bytearray(); ctr = ctr0
    for off in range(0, len(data), 64):
        ks = block(state(ctr, **kw)); ctr += 1
        out += bytes(a ^ b for a, b in zip(data[off:off+64], ks))
    return bytes(out)

def parse_container(d, hdr_xor=0xaa):
    sizes = struct.unpack('<4I', bytes(c ^ hdr_xor for c in d[:16]))
    blobs, off = [], 16
    for s in sizes: blobs.append(d[off:off+s]); off += s
    return sizes, blobs, d[off:]

CIPHER_DESC = 'ChaCha-variant 12 rounds rot 16/11/8/5 ctr=index+1'

def is_candidate(raw: bytes) -> bool:
    """Byte-level test for this container: not a PE, and the first 16 bytes XOR 0xAA decode to four
    little-endian sizes that are all > 0 and sum to at most the file length (header excluded)."""
    if len(raw) < 16 + 4 or raw[:2] == b'MZ': return False
    sizes = struct.unpack('<4I', bytes(c ^ 0xaa for c in raw[:16]))
    return all(s > 0 for s in sizes) and sum(sizes) <= len(raw) - 16

def analyze(container_path: str, out_dir: str, ctr_search: int = 8, **cipher_kw) -> dict:
    """Decrypt every blob of a zymophore.db-style container into ``out_dir``.

    Each blob tries counters 0..ctr_search-1 and keeps the one whose first 512 bytes score most
    like plaintext. Writes blobN.bin and carves every embedded PE to blobN_pe_<offset>.pe_
    (offset = byte offset inside the decrypted blob). cipher_kw (key=, nonce=, consts=) override
    the loader literals. Returns a JSON-friendly dict: family, container, header_xor, sizes,
    trailer_len, blobs=[{index, size, ctr, entropy, path, offset (file offset of the blob in the
    container), pes=[{offset, path}]}], stages=[rows for the decryption-stage table]."""
    d = open(container_path, 'rb').read(); os.makedirs(out_dir, exist_ok=True)
    sizes, blobs, trailer = parse_container(d)
    res = dict(family='teniodl_db', container=container_path, header_xor=0xaa, sizes=list(sizes),
               trailer_len=len(trailer), blobs=[], stages=[])
    off = 16
    for i, b in enumerate(blobs):
        best = max(range(ctr_search), key=lambda c: score_plaintext(decrypt(b[:512], c, **cipher_kw)))
        o = decrypt(b, best, **cipher_kw)
        p = os.path.join(out_dir, f'blob{i}.bin'); open(p, 'wb').write(o)
        pes = [dict(offset=po, path=os.path.join(out_dir, f'blob{i}_pe_{po}.pe_')) for po in find_pe(o)]
        for pe in pes: open(pe['path'], 'wb').write(o[pe['offset']:])
        res['blobs'].append(dict(index=i, size=len(o), ctr=best, entropy=round(entropy(o), 2), path=p, offset=off, pes=pes))
        res['stages'].append(dict(stage=f'blob{i} decrypt', input=f'{os.path.basename(container_path)}+{off:#x} ({len(b)} bytes)',
                                  cipher=CIPHER_DESC, key_source='literal in loader (KEY/NONCE/CONSTS)',
                                  output=p, location=f'ctr={best}; PE at ' + (', '.join(f'+{x["offset"]:#x}' for x in pes) or '-')))
        off += len(b)
    return res

def main():
    ap = argparse.ArgumentParser(); ap.add_argument('db'); ap.add_argument('-o', '--out', default='out_db')
    ap.add_argument('--ctr-search', type=int, default=8, help='try counters 0..N-1 per blob and keep the best')
    a = ap.parse_args()
    r = analyze(a.db, a.out, a.ctr_search)
    print('sizes', tuple(r['sizes']), 'trailer', r['trailer_len'], 'bytes')
    for b in r['blobs']:
        pes = [x['offset'] for x in b['pes']]
        print(f'blob{b["index"]}: {b["size"]} bytes ctr={b["ctr"]} entropy={b["entropy"]:.2f} embedded PE at {pes or "-"} -> {b["path"]}')
        for x in b['pes']: print('   carved', x['path'])
if __name__ == '__main__': main()
