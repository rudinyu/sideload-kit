"""Shared fixtures: a hand-built x64 DLL written once per session (see fixtures/pe_writer.py)."""
import os, sys
import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for p in (ROOT, os.path.dirname(os.path.abspath(__file__))):   # repo root for `slk`, tests/ for `fixtures`
    if p not in sys.path: sys.path.insert(0, p)

from fixtures.pe_writer import build_x64_fixture, Fixture   # noqa: E402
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


def bind_iat(e: Emu, pe: PEImage) -> dict[int, str]:
    """Make IAT calls of a *file-mapped* image land on Python handlers.

    Emu._hook matches the address being *executed*, and `call [rip+X]` executes whatever the
    IAT slot holds. On disk the slot holds the hint/name RVA (not a code address), so we write a
    distinct fake pointer into each slot and register the built-in handler on that pointer.
    (`on_many(pe.iat_values())` is the memory-dump equivalent, where slots already hold pointers.)
    Returns {fake_ptr: 'dll!name'}."""
    out = {}
    for slot_va, name in pe.iat_map().items():
        p = e.fake_ptr(name)
        e.wr64(slot_va, p)
        e.on(p, name, BUILTIN.get(name.split('!')[-1]))
        out[p] = name
    return out
