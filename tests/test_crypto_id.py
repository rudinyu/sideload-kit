from slk import crypto_id


def test_fingerprint_flags_chacha_variant_rotations(pe64):
    fp = crypto_id.fingerprint(pe64)
    assert 'ChaCha VARIANT rotations (16/11/8/5) — custom cipher' in fp['hints']
    assert 'ChaCha standard rotations (16/12/8/7)' not in fp['hints']
    for r in ('ror 0x10', 'ror 0x15', 'ror 0x18', 'ror 0x1b'):
        assert fp['rotations'][r] == 1


def test_fingerprint_sees_fnv_constants(pe64):
    fp = crypto_id.fingerprint(pe64)
    assert any(k.startswith('0x811c9dc5') for k in fp['constants'])
    assert any(k.startswith('0x1000193') for k in fp['constants'])
