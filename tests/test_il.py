"""Texts that .NET programs decrypt with their own code. fixtures/dotnet_hide.cs was compiled once (dotnet_hide.b64 is the library, zlib + base64); the expected
texts were confirmed by letting .NET itself call the same methods. slk only interprets it."""
import base64, os, random, zlib
import pytest
from slk import detect, dotnet, il, ilapi, pipeline
from slk.pe_load import PEImage

D = os.path.join(os.path.dirname(__file__), 'fixtures'); load = lambda n: zlib.decompress(base64.b64decode(open(os.path.join(D, n)).read())); RAW = load('dotnet_hide.b64')
HIDDEN = {'http://xor.evil-host.buzz/a.exe', 'https://xorkey.evil-host.buzz/k', 'http://shift.evil-host.buzz/s', 'http://hex.evil-host.buzz/h', 'http://numbers.evil-host.buzz/n', 'http://guard.evil-host.buzz/g', 'http://pick.evil-host.buzz/b',
          'http://table.evil-host.buzz/one', 'second.evil-host.buzz', '6606,7707', 'aes.evil-host.buzz,203.0.113.77', 'http://triple.evil-host.buzz/gate.php', 'http://classic.evil-host.buzz/in.php', 'http://zipped.evil-host.buzz/z'}

@pytest.fixture(scope='module')
def a(): return dotnet.analyze(PEImage(data=RAW))
@pytest.fixture(scope='module')
def m(): return dotnet.Meta(PEImage(data=RAW))
def row(m, name): return next(i for i in range(1, len(m.tables[6]) + 1) if m.member(6 << 24 | i) == 'Made.Hide.' + name)
def why(m, name, args=()):
    with pytest.raises(il.Stop) as e: il.Machine(m).run(row(m, name), list(args))
    return str(e.value)

def test_every_hidden_text_is_found(a):
    assert {t for _, t in a['texts']} == HIDDEN; pe = PEImage(data=RAW); assert all(pe.img[r] in (0x28, 0x6F) for r, _ in a['texts'])               # the place is the call

def test_addresses_and_their_kind(a):
    how = {i['value']: i['how'] for i in a['iocs']}; assert how['aes.evil-host.buzz'] == how['203.0.113.77'] == how['http://triple.evil-host.buzz/gate.php'] == 'decrypted' and how['https://plain.evil-host.buzz/x'] == 'joined'

def test_program_kept_encrypted_in_a_resource(a):
    c, = a['children']; assert c['data'] == load('dotnet_sample.b64') and any('its own code decrypts' in f['what'] for f in a['findings'])

def test_it_stops_at_everything_else(m):
    assert 'File::ReadAllText' in why(m, 'Stops::UseFile') and 'get_MachineName' in why(m, 'Stops::UseHost') and 'MachineName' in why(m, 'Settings::Load')
    x = il.Machine(m); x.left = 20_000
    with pytest.raises(il.Stop, match='too many steps'): x.run(row(m, 'Stops::UseForever'), [])
    with pytest.raises(il.Stop): x.array('u1', il.MAX_ARRAY + 1)

def test_entry_point_and_module_initializer_never_run(m):
    x = il.Machine(m); x.entry = row(m, 'Simple::UseXor')
    with pytest.raises(il.Stop, match='entry point'): x.run(x.entry, [])
    x = il.Machine(m); x.first_method = [1, 10_000]; x.start_type(1); assert not x.code                      # type 1 is <Module>

def test_no_handler_reaches_the_outside():
    bad = ('System.IO.File', 'System.Net', 'Process', 'Environment', 'Registry', 'Invoke', 'DateTime', 'Random', 'Marshal', 'Thread::', 'Console'); assert not [n for n in ilapi.API if any(b in n for b in bad)]
    src = open(ilapi.__file__).read() + open(il.__file__).read(); assert not any(w in src for w in ('open(', 'subprocess', 'import os', 'eval(', 'exec('))

def test_numbers_like_dotnet():
    x = il.Machine.__new__(il.Machine); x.mixed = False; f = lambda op, a, b: x.math(op, b, a)
    assert f(0x58, 0x7FFFFFFF, 1) == -2**31 and f(0x5B, -7, 2) == -3 and f(0x5D, -7, 2) == -1 and f(0x64, -1, 28) == 15 and f(0x63, -16, 2) == -4 and f(0x62, 1, 33) == 2 and f(0x5C, -1, 2) == 0x7FFFFFFF
    assert f(0x5A, il.Long(2**62), il.Long(4)) == 0 and il.fit(300, 'u1') == 44 and il.fit(200, 'i1') == -56
    with pytest.raises(il.Stop): f(0xD6, 0x7FFFFFFF, 1)

def test_password_derive_bytes():
    """Microsoft's own way to make keys, with its fault; values from .NET 11."""
    class M: room, mixed = 10**9, False; charge = lambda s, n: None
    Y = 'System.Security.Cryptography.PasswordDeriveBytes::'; o = ilapi.API[Y + '.ctor'](M(), ['ypw', il.Arr('u1', bytearray([1, 2, 3, 4])), 'MD5', 2], ['string', 'u1[]', 'string', 'i4'])
    assert [ilapi.API[Y + 'GetBytes'](M(), [o, n], ['this', 'i4']).v.hex().upper() for n in (30, 10, 20, 16)] == ['AECAC4594A9A359FE028DB4525F4A74567C00CD98F493095E9183E95F01B', 'C4591D911EEE4A591633', '09CA554323E475EB8C2D0FDD765C1A9BFC8CB7C5', '765C1A9B5E223AF8CD846B5F8F2F335D']

def test_des():
    from slk import des
    k = bytes.fromhex('0123456789abcdef'); assert des.decrypt(k, None, bytes.fromhex('3fa40e8a984d48156a271787ab8883f9893d51ec4b563b53')) == b'Now is the time for all '     # the example of FIPS 81
    assert des.decrypt(k * 3, bytes(8), bytes.fromhex('3fa40e8a984d4815')) == b'Now is t'

def test_in_the_case(tmp_path):
    p = tmp_path / 'a.dll'; p.write_bytes(RAW); res = pipeline.run_case(str(p), str(tmp_path / 'o')); r, inner = res['files'][:2]; assert inner['file'].startswith('decrypted_') and r['suspicion']['level'] == 'high'
    t, = (tmp_path / 'o/decoded').iterdir(); assert 'aes.evil-host.buzz,203.0.113.77' in t.read_text(encoding='utf-8') and any('worked out without running it' in f for f in r['flags'])
    detect.write(res, str(tmp_path / 'o')); d = tmp_path / 'o/detect'; assert 'xor.evil-host.buzz/a.exe' in (d / 'block-url.txt').read_text() and 'aes.evil-host.buzz' in (d / 'block-domain.txt').read_text()

def test_damaged_programs():
    r = random.Random(3)
    for _ in range(12):
        b = bytearray(RAW)
        for _ in range(r.randint(1, 12)): b[r.randrange(0x200, len(b))] = r.randrange(256)
        try: dotnet.analyze(PEImage(data=bytes(b)))
        except ValueError: pass
