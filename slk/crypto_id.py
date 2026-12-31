"""Module 5: crypto / hashing fingerprints from constants and rotate statistics."""
import struct, collections, re
from .disasm import text_instructions

CONSTS = {
    0x1000193: 'FNV prime (32-bit)', 0x811c9dc5: 'FNV offset basis', 0x100000001b3: 'FNV prime (64-bit)',
    0x9e3779b9: 'golden ratio delta (TEA/XTEA, SplitMix, custom ChaCha consts)', 0x7f4a7c15: 'golden ratio word 2',
    0x61707865: '"expa" (ChaCha/Salsa sigma)', 0x3320646e: '"nd 3"', 0x79622d32: '"2-by"', 0x6b206574: '"te k"',
    0x67452301: 'MD5/SHA1 IV A', 0xefcdab89: 'MD5/SHA1 IV B', 0x6a09e667: 'SHA-256 IV', 0x5a827999: 'SHA-1 K1',
    0xd76aa478: 'MD5 T1', 0x5bd1e995: 'MurmurHash2', 0xcc9e2d51: 'MurmurHash3', 0xedb88320: 'CRC32 poly (reflected)',
    0x04c11db7: 'CRC32 poly', 0x9e3779b97f4a7c15: 'golden ratio 64 (SplitMix64)', 0x63: 'AES sbox? (weak)',
}
STRINGS = {b'expand 32-byte k': 'ChaCha20/Salsa20 sigma', b'expand 16-byte k': 'ChaCha/Salsa tau',
           b'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/': 'base64 alphabet'}

def fingerprint(pe):
    found = collections.OrderedDict()
    data = bytes(pe.img)
    for s, what in STRINGS.items():
        i = data.find(s)
        if i >= 0: found[what] = hex(i)
    ins = text_instructions(pe)
    rots = collections.Counter(); imms = collections.Counter()
    for i in ins:
        if i.mnemonic in ('rol', 'ror', 'shld', 'shrd'):
            rots[(i.mnemonic, i.op_str.split(',')[-1].strip())] += 1
        for m in re.findall(r'0x[0-9a-f]{5,16}', i.op_str):
            v = int(m, 16)
            if v in CONSTS: imms[(hex(v), CONSTS[v])] += 1
    rot_vals = sorted({int(k[1], 16) for k in rots if k[1].startswith('0x')})
    hints = []
    if {16, 12, 8, 7} <= set(rot_vals) or {16, 20, 24, 25} <= set(rot_vals): hints.append('ChaCha standard rotations (16/12/8/7)')
    if {16, 11, 8, 5} <= set(rot_vals) or {16, 21, 24, 27} <= set(rot_vals): hints.append('ChaCha VARIANT rotations (16/11/8/5) — custom cipher')
    if {7, 9, 13, 18} <= set(rot_vals): hints.append('Salsa20 rotations')
    if 13 in rot_vals and any(k[0] == 'ror' and k[1] == '0xd' for k in rots): hints.append('ror13 API hashing')
    return dict(strings=found, constants=dict((f"{k[0]} {k[1]}", v) for k, v in imms.most_common()),
                rotations=dict((f"{k[0]} {k[1]}", v) for k, v in rots.most_common(12)), hints=hints)
