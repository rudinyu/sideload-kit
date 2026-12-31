"""Shared fixtures: hand-built x64 and x86 DLLs written once per session (see fixtures/pe_writer.py)."""
import os, sys
import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for p in (ROOT, os.path.dirname(os.path.abspath(__file__))):   # repo root for `slk`, tests/ for `fixtures`
    if p not in sys.path: sys.path.insert(0, p)

from fixtures.pe_writer import build_x64_fixture, build_x86_fixture, Fixture   # noqa: E402
from slk.pe_load import PEImage                              # noqa: E402
from slk.emu import Emu, BUILTIN                             # noqa: E402


@pytest.fixture(scope='session')
def fx64() -> Fixture:
    """The x64 fixture (bytes + RVAs), built once."""
    return build_x64_fixture()


@pytest.fixture(scope='session')
def fx64_path(tmp_path_factory, fx64) -> str:
    """Path of the x64 fixture written as 'fixture.dll' (name matches its export module name)."""
    return fx64.write(tmp_path_factory.mktemp('fx') / 'fixture.dll')


@pytest.fixture(scope='session')
def pe64(fx64_path) -> PEImage:
    """PEImage over the x64 fixture file."""
    return PEImage(fx64_path)


@pytest.fixture(scope='session')
def fx86() -> Fixture:
    """The x86 (PE32) fixture (bytes + RVAs), built once."""
    return build_x86_fixture()


@pytest.fixture(scope='session')
def fx86_path(tmp_path_factory, fx86) -> str:
    """Path of the x86 fixture written as 'fixture32.dll'."""
    return fx86.write(tmp_path_factory.mktemp('fx32') / 'fixture32.dll')


@pytest.fixture(scope='session')
def pe86(fx86_path) -> PEImage:
    """PEImage over the x86 fixture file."""
    return PEImage(fx86_path)


def bind_iat(e: Emu, pe: PEImage) -> dict[int, str]:
    """Make IAT calls of a *file-mapped* image land on Python handlers.

    Emu._hook matches the address being *executed*, and `call [rip+X]` executes whatever the
    IAT slot holds. On disk the slot holds the hint/name RVA (not a code address), so we write a
    distinct fake pointer into each slot and register the built-in handler on that pointer.
    (`on_many(pe.iat_values())` is the memory-dump equivalent, where slots already hold pointers.)
    Slots are written at the Emu's pointer width (8 bytes x64, 4 bytes x86).
    Returns {fake_ptr: 'dll!name'}."""
    out = {}
    for slot_va, name in pe.iat_map().items():
        p = e.fake_ptr(name)
        e.wrptr(slot_va, p)
        e.on(p, name, BUILTIN.get(name.split('!')[-1]))
        out[p] = name
    return out
