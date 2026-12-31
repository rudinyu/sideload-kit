"""Entry point of the installed `slk` command: restart under `python -I`, then run the CLI.

Isolated mode keeps PYTHONPATH, the user site directory and the current directory (often a folder of
samples) from supplying modules. Only sys and os, which the interpreter has already loaded, are
imported before the restart. (A PYTHONPATH that replaces the slk package itself cannot be caught here.)
"""
import os, sys


def cli() -> None:
    """Run the CLI, isolated. A user-site install is invisible to -I, so say so instead of failing oddly."""
    if not sys.flags.isolated:
        user = getattr(sys.modules.get('site'), 'USER_SITE', None)
        if user and os.path.abspath(__file__).startswith(os.path.abspath(user) + os.sep):
            raise SystemExit('slk: installed in the user site directory, which isolated mode ignores; '
                             'use `uv tool install` or `pipx install`')
        os.execv(sys.executable, [sys.executable, '-I', '-m', 'slk', *sys.argv[1:]])
    from .__main__ import main
    main()
