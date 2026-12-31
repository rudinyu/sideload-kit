from slk import carve


def test_entropy_bounds():
    assert carve.entropy(b'') == 0.0
    assert carve.entropy(b'\0' * 64) == 0.0
    assert abs(carve.entropy(bytes(range(256))) - 8.0) < 1e-9


def test_find_pe_inside_padding(fx64):
    blob = b'\0' * 100 + fx64.data + b'\xcc' * 10
    assert list(carve.find_pe(blob)) == [100]
    assert list(carve.find_pe(b'MZ' + b'\0' * 0x100)) == []


def test_score_plaintext_prefers_pe(fx64):
    assert carve.score_plaintext(fx64.data) > carve.score_plaintext(bytes(range(256)) * 2)
