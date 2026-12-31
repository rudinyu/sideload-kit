"""The shipped Agent Skill: valid against the open spec, vendor-neutral, and in step with the real CLI."""
import os, re, subprocess, sys
import pytest
from slk import skill

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TEXT = skill.text()
_, FRONT, BODY = TEXT.split('---\n', 2)
META = dict(l.split(': ', 1) for l in FRONT.strip().splitlines())


def _help(*args):
    return subprocess.run([sys.executable, '-I', os.path.join(ROOT, 'slk-cli.py'), *args, '--help'], capture_output=True, encoding='utf-8').stdout


def test_frontmatter_follows_the_spec():
    assert set(META) <= {'name', 'description', 'license', 'compatibility', 'metadata', 'allowed-tools'}
    assert META['name'] == os.path.basename(os.path.dirname(skill.PATH)) and re.fullmatch(r'[a-z0-9]+(-[a-z0-9]+)*', META['name'])
    assert 0 < len(META['description']) <= 1024 and len(META['compatibility']) <= 500
    for v in META.values(): assert ': ' not in v and ' #' not in v and v[0] not in '`"\'[{&*!|>%@-'      # plain YAML scalars


def test_no_vendor_is_assumed():
    assert not re.search(r'claude|codex|gemini|copilot|cursor|chatgpt|openai|anthropic', TEXT, re.I)


def test_every_command_in_the_skill_exists():
    used = set(re.findall(r'(?:^|`)slk ([a-z][a-z-]+)', BODY, re.M))
    assert {'analyze', 'decompile', 'container'} <= used
    known = set(re.search(r'\{([a-z,-]+)\}', _help()).group(1).split(','))
    assert used <= known, used - known
    assert '--fast' in _help('analyze') and '--emu' in _help('strings')
    for c in ('decompile', 'strings', 'crypto', 'xrefs', 'apihash'): assert '--mapped' in _help(c) and '--base' in _help(c)


def test_install(tmp_path):
    dst = tmp_path / 's' / 'sideload-analysis' / 'SKILL.md'
    assert skill.install(str(tmp_path / 's')).startswith('installed') and dst.read_text(encoding='utf-8') == TEXT
    assert skill.install(str(tmp_path / 's')).startswith('already')
    dst.write_text('my edits', encoding='utf-8')
    with pytest.raises(FileExistsError, match='--force'): skill.install(str(tmp_path / 's'))
    assert dst.read_text(encoding='utf-8') == 'my edits'
    assert skill.install(str(tmp_path / 's'), force=True).startswith('replaced') and dst.read_text(encoding='utf-8') == TEXT


def test_cli_prints_it():
    r = subprocess.run([sys.executable, '-I', os.path.join(ROOT, 'slk-cli.py'), 'skill'], capture_output=True, encoding='utf-8')
    assert r.stdout == TEXT
