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
