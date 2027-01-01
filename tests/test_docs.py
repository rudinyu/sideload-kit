"""docs/how-to-use*.md: both languages show the same commands, and those commands parse."""
import os, re
from slk import __main__ as cli, detect, explain, rea, skill
import pytest

DOCS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'docs')
EN, ZH = (open(os.path.join(DOCS, f), encoding='utf-8').read() for f in ('how-to-use.md', 'how-to-use.zh-TW.md'))
blocks = lambda s: re.findall(r'^```\w*\n(.*?)^```', s, re.S | re.M)


def test_both_languages_match():
    assert blocks(EN) == blocks(ZH) and len(blocks(EN)) >= 8
    assert len(re.findall('^## ', EN, re.M)) == len(re.findall('^## ', ZH, re.M))
    assert re.findall(r'^\| (`[^|]+`) \|', EN, re.M) == re.findall(r'^\| (`[^|]+`) \|', ZH, re.M)


def test_commands_parse(monkeypatch, tmp_path):
    """Every documented slk command gets past argparse; the work itself is stubbed out."""
    monkeypatch.chdir(tmp_path); (tmp_path / 'allow.txt').write_text('')
    class Ran(Exception): pass
    def ran(*a, **k): raise Ran
    for obj, name in ((cli, 'analyze'), (cli, 'scan_files'), (detect, 'merge'), (cli, 'PEImage'), (skill, 'install'), (explain, 'explain'), (rea, 'build_image')): monkeypatch.setattr(obj, name, ran)
    cmds = [l.split()[1:] for b in blocks(EN) for l in b.splitlines() if l.startswith('slk ')]
    assert len(cmds) >= 10
    for c in cmds:
        monkeypatch.setattr(cli.sys, 'argv', ['slk', *c])
        if c == ['--version']:
            with pytest.raises(SystemExit) as e: cli.main()
            assert e.value.code == 0
        else:
            with pytest.raises(Ran): cli.main()
