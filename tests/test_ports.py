"""slk/ports.py: a port is reported only with evidence. The code is hand-written, instruction by instruction."""
from types import SimpleNamespace as N
import pytest
from slk import pipeline, ports, report

BASE, G = 0x400000, 0x409000                 # G: struct {port, host[]}


def _pe(iat='WS2_32.dll!htons'):
    fns = [(0x1000, 0x1100), (0x2000, 0x2100), (0x3000, 0x3100), (0x4000, 0x4100)]
    return N(base=BASE, is64=True, pdata_functions=lambda: fns, iat_map=lambda: {0x408000: iat})


def _code(*extra, imm='0x2382', port=G, buf=G + 4, thread=0x3000):
    def rip(a, t, size=7): return f'[rip + {t - a - size:#x}]'
    I = lambda a, m, o, size=7: N(address=BASE + a if a < BASE else a, size=size, mnemonic=m, op_str=o)
    A = lambda a: BASE + a
    return [I(0x1010, 'mov', f'dword ptr {rip(A(0x1010), port)}, {imm}'), I(0x1020, 'lea', f'rcx, {rip(A(0x1020), buf)}'),
            I(0x2010, 'lea', f'r9, {rip(A(0x2010), G)}'), I(0x2020, 'lea', f'r8, {rip(A(0x2020), A(thread))}'),       # CreateThread(fn, &G)
            I(0x3010, 'call', hex(A(0x4000)), 5), I(0x4010, 'call', f'qword ptr {rip(A(0x4010), 0x408000)}')] + [I(*x) for x in extra]


def find(code, pe=None): return ports.find_port(pe or _pe(), BASE + 0x1000, code)


def test_port_beside_the_host_that_reaches_the_network():
    r = find(_code())
    assert (r['port'], r['va'], r['global_va'], r['net_fn'], r['net_api'], r['writable']) == (9090, BASE + 0x1010, G, BASE + 0x4000, 'htons', False)
    assert find(_code(), _pe('WS2_32.dll!ord9'))['net_api'] == 'ord9'                              # imported by number
    w = (0x2050, 'mov', f'dword ptr [rip + {G - (BASE + 0x2050) - 7:#x}], eax')
    assert find(_code(w))['writable'] is True


@pytest.mark.parametrize('why, code, pe', [
    ('flag, not a port', _code(imm='1'), None), ('too large', _code(imm='0x12345'), None),
    ('far from the host', _code(port=G + 0x1000), None),
    ('two candidates', _code((0x1030, 'mov', f'dword ptr [rip + {G + 0x108 - (BASE + 0x1030) - 7:#x}], 0x1bb')), None),
    ('no path to the network', _code(thread=0x1000), None),
    ('other API', _code(), _pe('KERNEL32.dll!connect')), ('no code', [], None)])
def test_no_guessing(why, code, pe): assert find(code, pe) is None, why


def test_report_and_csv_say_it_is_inferred(monkeypatch, tmp_path, fx64):
    (tmp_path / 'a.dll').write_bytes(fx64.data)
    monkeypatch.setattr(pipeline.strings_x, 'emulated_stack_strings', lambda pe: [(0x180001030, b'203.0.113.93')])
    hit = dict(port=9090, va=0x180001040, global_va=1, net_fn=0x180001090, net_api='htons', writable=True)
    monkeypatch.setattr(ports, 'find_port', lambda *a: hit)
    res = pipeline.run_case(str(tmp_path), str(tmp_path / 'o'), emu_strings=True)
    row = next(r for r in report.ioc_rows(res) if r['indicator_type'] == 'port')
    assert row['indicator_value'] == '9090' and row['note'].startswith('inferred: stored beside 203.0.113.93') and 'can replace it' in row['note']
    assert 'port         9090' in report.summary(res) and '| port | 9090 |' in report.report_md(res)
    assert [f['va'] for f in pipeline.c2_functions(res['pe_analysis'][0])] == [0x180001030, 0x180001090]
    def boom(*a): raise ValueError('x')
    monkeypatch.setattr(ports, 'find_port', boom)
    res = pipeline.run_case(str(tmp_path), str(tmp_path / 'o'), emu_strings=True)
    assert '203.0.113.93' in report.summary(res) and 'port search failed' in report.summary(res)       # the host survives


def test_x86_absolute_addresses():
    I = lambda a, m, o: N(address=BASE + a, size=5, mnemonic=m, op_str=o)
    code = [I(0x1000, 'mov', f'dword ptr [{G:#x}], 0x1bb'), I(0x1005, 'push', hex(G + 4)), I(0x100a, 'int3', ''),
            I(0x1010, 'push', f'dword ptr [{G:#x}]'), I(0x1015, 'call', 'dword ptr [0x408000]'), I(0x101a, 'int3', '')]
    pe = N(base=BASE, is64=False, pdata_functions=lambda: [], iat_map=lambda: {0x408000: 'WSOCK32.dll!connect'})
    assert ports.find_port(pe, BASE + 0x1000, code)['port'] == 443
