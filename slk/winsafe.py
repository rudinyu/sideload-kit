"""What Windows needs so that handling samples there stays safe. Everything is harmless on other systems.

Windows looks for programs and DLLs in the current directory, which here is often a folder of samples, and
it runs a file by its extension. So: external tools are taken from PATH by full path, the current directory
leaves the DLL search order, and files extracted from images get a name that cannot be double-clicked.
"""
from __future__ import annotations
import os, sys

WINDOWS = os.name == 'nt'
_RESERVED = {'CON', 'PRN', 'AUX', 'NUL', 'CONIN$', 'CONOUT$', *(f'{d}{n}' for d in ('COM', 'LPT') for n in '0123456789¹²³')}


def harden() -> None:
    """Call before loading native libraries. On Windows: takes the current directory out of the DLL search
    order and makes redirected output UTF-8. Everywhere: a character the terminal cannot show (a sample's
    file name) is printed as an escape instead of ending the run."""
    if WINDOWS:
        import ctypes
        ctypes.windll.kernel32.SetDllDirectoryW('')
    for s in (sys.stdout, sys.stderr):
        if not hasattr(s, 'reconfigure'): continue
        if WINDOWS and not s.isatty(): s.reconfigure(encoding='utf-8')
        s.reconfigure(errors='backslashreplace')


def find_tool(name: str) -> str | None:
    """Full path of an external program found on PATH, or None. Relative PATH entries and the current
    directory are never searched (shutil.which and CreateProcess do search it on Windows)."""
    here = os.path.normcase(os.path.realpath(os.getcwd()))
    for d in os.environ.get('PATH', '').split(os.pathsep):
        d = d.strip('"')
        if not os.path.isabs(d) or os.path.normcase(os.path.realpath(d)) == here: continue
        p = os.path.join(d, name + ('.exe' if WINDOWS else ''))
        if os.path.isfile(p) and os.access(p, os.X_OK): return p
    return None


def disk_name(name: str) -> str:
    """The name an extracted file gets on disk. On Windows '_' is appended so that nothing runs it."""
    return name + '_' if WINDOWS else name


def reserved(name: str) -> bool:
    """True for names Windows treats as devices (NUL, com1.txt, ...), whatever the extension."""
    return name.split('.')[0].rstrip(' ').upper() in _RESERVED
