"""Module 4 helper: scripts stored with Microsoft's Script Encoder (.vbe, .jse, LANGUAGE="VBScript.Encode"). The encoding has no key.

A block is '#@~^' + length + '==' + text + checksum + '==^#~@'; both numbers are base64 of a 32-bit value. Every character below 128 is swapped through one of
three tables, chosen by its position modulo 64; characters that would break a page are written as '@' and a letter."""
from __future__ import annotations
import base64, re, struct

# for tab, then for characters 32-127: what each of the three tables writes instead (? where '@' and a letter is used)
OUT = bytes.fromhex('''
    643769507e2c225a654a4572613a5b5e79665d59755b274c42764560637623622a654d435f51337e53424f52205220637a264a21545a467138202b79266632632a572a586c767f2b477b46
    2530522c314f296c3d6949703f3f3f27787b3f3f3f675f513f3f3f62297a41247e5a2f3b663947323341736f774d215643755f7128263942787c466e534a64485c7431486772367d6e4b68
    707d35495d223f6a554b503a6a69602e236a7f097128706f3565497d745c242c5d2d7727544459373f257b6d7c3d7c236c436d3438286d5e314e5b392b6e7f3057366f4c547434346b7262
    4c254e33563056735e3a687378550957474b7732613b3524442e4d2f646b594f44453b215c2d37684153366158587a4879222e096050756b2d384e29553d3f51672f''')
PICK = bytes(int(c) for c in '1201202002021020102011200210200211020201011201021020112001120102')
ESCAPES = {'&': '\n', '#': '\r', '*': '>', '!': '<', '$': '@'}
_IN = [{x: 9 if i == 0 else 31 + i for i, x in enumerate(OUT[t::3]) if 31 + i not in (60, 62, 64)} for t in range(3)]
_BLOCK = re.compile(r'#@~\^([A-Za-z0-9+/]{6})==')
_num = lambda s: struct.unpack('<I', base64.b64decode(s + '==')[:4])[0]

def blocks(text: str) -> list[tuple[int, int, str, list[tuple[int, int]], bool]]:
    """[(start, end, decoded text, [(position in the decoded text, position in text)] where the two stop running along, checksum is right)]."""
    out, o = [], 0
    while m := _BLOCK.search(text, o):
        n, i, k, got, at = _num(m[1]), m.end(), 0, [], [(0, m.end())]; stop = min(len(text), i + n)
        while i < stop:
            c = text[i]
            if c == '@' and i + 1 < len(text): got.append(ESCAPES.get(text[i + 1], text[i + 1])); i += 2; at.append((k + 1, i))
            else: v = _IN[PICK[k & 63]].get(ord(c)); got.append(c if v is None else chr(v)); i += 1
            k += 1
        s = ''.join(got); end = text[i:i + 12]; good = end[6:] == '==^#~@' and re.fullmatch(r'[A-Za-z0-9+/]{6}', end[:6]) is not None and _num(end[:6]) == sum(map(ord, s)) & 0xFFFFFFFF
        o = i + 12 if end[6:] == '==^#~@' else i
        out.append((m.start(), o, s, at, good))
    return out
