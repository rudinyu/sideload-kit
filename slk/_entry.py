"""Entry point of the installed `slk` command: restart under `python -I`, then run the CLI.

Isolated mode keeps PYTHONPATH, the user site directory and the current directory (often a folder of
samples) from supplying modules. Only sys and os, which the interpreter has already loaded, are
imported before the restart. (A PYTHONPATH that replaces the slk package itself cannot be caught here.)
"""
import os, sys


def _run_and_wait(argv: list) -> int:
    """Windows has no real exec (the caller would get its prompt back early and lose the exit status), so
    run a child and wait. Only the interpreter's own folders stay importable for `import subprocess`."""
    base = os.path.normcase(os.path.abspath(sys.base_prefix)) + os.sep
    sys.path[:] = [p for p in sys.path if p and (os.path.normcase(os.path.abspath(p)) + os.sep).startswith(base)]
    import subprocess
    p = subprocess.Popen(argv)
    while True:
        try: return p.wait()
        except KeyboardInterrupt: pass              # Ctrl+C reaches the child too; let it finish


def cli() -> None:
    """Run the CLI, isolated. A user-site install is invisible to -I, so say so instead of failing oddly."""
    if not sys.flags.isolated:
        user = getattr(sys.modules.get('site'), 'USER_SITE', None)
        if user and os.path.abspath(__file__).startswith(os.path.abspath(user) + os.sep):
            raise SystemExit('slk: installed in the user site directory, which isolated mode ignores; '
                             'use `uv tool install` or `pipx install`')
        argv = [sys.executable, '-I', '-m', 'slk', *sys.argv[1:]]
        if os.name == 'nt': raise SystemExit(_run_and_wait(argv))
        os.execv(sys.executable, argv)
    from .__main__ import main
    main()
