from slk import apihash
from fixtures.pe_writer import FNV_SEED, FNV_TARGET


def test_algos_known_values():
    assert apihash.fnv1a_lower('LoadLibraryA') == FNV_TARGET
    assert apihash.fnv1a_lower('loadlibrarya') == FNV_TARGET
    assert apihash.ror13('kernel32.dll') == 0x6e2bca17
    assert apihash.djb2('') == 5381
    assert apihash.crc32('a') == 0xe8b7be43


def test_scan_seed_cmp_pairs_finds_fixture_loop(pe64, fx64):
    pairs = apihash.scan_seed_cmp_pairs(pe64)
    hits = [(va, s, t) for va, s, t in pairs if s == FNV_SEED and t == FNV_TARGET]
    assert len(hits) == 1
    cmp_va = hits[0][0]
    fn = fx64.rvas['fnv']
    assert pe64.base + fn < cmp_va < pe64.base + fn + 0x40   # the cmp sits inside the fnv function


def test_resolve_target_to_name(pe64):
    names = apihash.load_names(['LoadLibraryA'])
    assert 'LoadLibraryA' in apihash.resolve(FNV_TARGET, names, 'fnv1a_lower', FNV_SEED)
    assert apihash.resolve(0x12345678, names, 'fnv1a_lower', FNV_SEED) == []


def test_load_names_adds_zw_twins():
    names = apihash.load_names(['NtFooBar'])
    assert 'ZwFooBar' in names
