import os
from slk import triage, report


def test_triage_fixture_dll(fx64_path):
    rec = triage.triage_file(fx64_path)
    assert rec['type'] == 'dll' and rec['arch'] == 'x64'
    assert rec['signature']['status'] == 'unsigned'
    assert rec['exports']['module'] == 'fixture.dll'
    assert rec['non_system_imports'] == []
    assert rec['flags'] == []


def test_triage_dir_and_markdown(fx64_path):
    recs = triage.triage_dir(os.path.dirname(fx64_path))
    assert [r['file'] for r in recs] == ['fixture.dll']
    md = report.triage_md(recs)
    assert md.splitlines()[0].startswith('| file |') and 'fixture.dll' in md


def test_triage_data_file(tmp_path):
    p = tmp_path / 'blob.bin'; p.write_bytes(bytes(range(256)) * 64)
    rec = triage.triage_file(str(p))
    assert rec['type'] == 'data' and rec['entropy'] == 8.0
    assert any('entropy>7.9' in f for f in rec['flags'])


SAMPLES = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'samples')
ALPHA = 'exports alphabetically ordinal-assigned (no .def ordinals)'


def test_alphabetical_flag_needs_another_tell():
    """Rainmeter.dll (module 'rustdll.dll' != file, filler names, 9 exports) is flagged;
    TenioDL_core.dll (module == file, no filler names) is not, even though its exports are sorted."""
    rm = os.path.join(SAMPLES, 'rainmeter', 'Rainmeter.dll'); td = os.path.join(SAMPLES, 'teniodl', 'TenioDL_core.dll')
    if not (os.path.exists(rm) and os.path.exists(td)): import pytest; pytest.skip('samples not present')
    assert ALPHA in triage.triage_file(rm)['flags']
    assert ALPHA not in triage.triage_file(td)['flags']
