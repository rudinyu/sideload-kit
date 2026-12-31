"""Core rule 2: an API without a handler STOPS emulation, however it was registered."""
import pytest
from slk.emu import Emu, BUILTIN

BASE = 0x10000000
API = 'kernel32.dll!CreateRemoteThread'          # deliberately has no built-in handler


def _caller(mode: str) -> tuple[Emu, int]:
    """Emu holding: call [slot] ; mov eax,0x1337 ; ret. Returns (emu, fake pointer in the slot)."""
    e = Emu(mode=mode)
    slot = BASE + 0x40
    if mode == 'x64':    # sub rsp,28h / call [rip+x] / mov eax,1337h / add rsp,28h / ret
        code = bytes.fromhex('4883ec28') + b'\xff\x15' + (slot - (BASE + 10)).to_bytes(4, 'little')
        code += bytes.fromhex('b837130000 4883c428 c3')
    else:                # call [abs32] / mov eax,1337h / ret
        code = b'\xff\x15' + slot.to_bytes(4, 'little') + bytes.fromhex('b837130000 c3')
    e.map_image(code.ljust(0x80, b'\x90'), BASE)
    p = e.fake_ptr(API); e.wrptr(slot, p)
    return e, p


@pytest.mark.parametrize('mode', ['x64', 'x86'])
@pytest.mark.parametrize('register', ['on_many', 'on', 'none'])
def test_api_without_handler_stops(mode, register):
    assert API.split('!')[1] not in BUILTIN
    e, p = _caller(mode)
    if register == 'on_many': e.on_many({p: API})
    elif register == 'on': e.on(p, API)
    r = e.run_function(BASE)
    assert e.unhandled == API and API in e.stop_reason()
    assert e.calls == []                          # never reported as served
    assert r != 0x1337                            # code after the call did not run


@pytest.mark.parametrize('mode', ['x64', 'x86'])
def test_explicit_return_zero_is_still_allowed(mode):
    e, p = _caller(mode)
    e.on(p, API, lambda em: em.ret(0))
    assert e.run_function(BASE) == 0x1337
    assert e.calls == [API] and e.unhandled is None and e.stop_reason() is None


def test_stop_reason_reports_faults_and_is_reset():
    e = Emu(); e.map_image(bytes.fromhex('488b01c3').ljust(0x10, b'\x90'), BASE)     # mov rax,[rcx] ; ret
    e.run_function(BASE, [0x1000])
    assert 'unmapped 0x1000' in e.stop_reason()
    e.run_function(BASE, [e.HEAP])
    assert e.stop_reason() is None
