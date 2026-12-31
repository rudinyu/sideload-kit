"""The Agent Skill shipped with slk (slk/skills/sideload-analysis/SKILL.md): print it or install a copy.

The format is the open one from agentskills.io, so no vendor is assumed. Agents without skill support can
read the output of `slk skill` instead.
"""
from __future__ import annotations
import os

NAME = 'sideload-analysis'
SHARED_DIR = '~/.agents/skills'         # the cross-client convention
PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'skills', NAME, 'SKILL.md')


def text() -> str:
    """The whole SKILL.md."""
    with open(PATH, encoding='utf-8') as f: return f.read()


def install(skills_dir: str = SHARED_DIR, force: bool = False) -> str:
    """Copy the skill to skills_dir/sideload-analysis/SKILL.md and say what happened. A copy with other
    content (older, or edited by the user) raises FileExistsError unless force is set."""
    dst = os.path.join(os.path.expanduser(skills_dir), NAME, 'SKILL.md')
    old = None
    if os.path.exists(dst):
        with open(dst, encoding='utf-8') as f: old = f.read()
    if old == text(): return f'already up to date: {dst}'
    if old is not None and not force: raise FileExistsError(f'{dst} exists and differs; use --force to replace it')
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    with open(dst, 'w', encoding='utf-8') as f: f.write(text())
    return ('installed: ' if old is None else 'replaced: ') + dst
