"""`slk explain` against a fake Ollama on loopback: nothing leaves the computer, and slk checks what the model says."""
import ast, http.server, json, os, subprocess, sys, threading
import pytest
from slk import __main__ as cli, explain as ex, rea

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOCAL = {'name': 'small:4b', 'size': 1}
CLOUD = {'name': 'big:latest', 'size': 1, 'remote_host': 'https://ollama.com', 'remote_model': 'big'}


@pytest.fixture
def server():
    class S(http.server.BaseHTTPRequestHandler):
        tags, show, answer, done, seen, moved = [LOCAL], {'capabilities': ['completion', 'thinking'], 'model_info': {'x.context_length': 262144}}, 'Looks malicious.', 'stop', [], None
        def log_message(self, *a): pass
        def reply(self, obj, code=200):
            b = json.dumps(obj).encode(); self.send_response(code)
            if code == 302: self.send_header('Location', S.moved)
            self.send_header('Content-Length', str(len(b))); self.end_headers(); self.wfile.write(b)
        def do_GET(self):
            S.seen.append((self.path, None))
            self.reply({}, 302) if S.moved else self.reply({'models': S.tags})
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers['Content-Length']))); S.seen.append((self.path, body))
            self.reply(S.show if self.path == '/api/show' else {'message': {'content': S.answer}, 'done_reason': S.done})
    srv = http.server.ThreadingHTTPServer(('127.0.0.1', 0), S)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    S.url = f'http://127.0.0.1:{srv.server_port}'
    yield S
    srv.shutdown(); srv.server_close()


@pytest.fixture
def case(tmp_path, fx64, monkeypatch):
    d = tmp_path / 'case1'; d.mkdir(); (d / 'fixture.dll').write_bytes(fx64.data)
    monkeypatch.setattr(rea, 'check_available', lambda: pytest.fail('not needed'))
    cli.analyze([str(d)], str(tmp_path / 'o'), fast=True)
    return str(tmp_path / 'o')


def test_end_to_end(case, server, capsys, monkeypatch):
    server.answer = 'It calls http://fixture.example/c2 and 203.0.113.77 on port 4444.'
    monkeypatch.setattr(sys, 'argv', ['slk', 'explain', case, '--url', server.url])
    cli.main()
    cap = capsys.readouterr(); page = open(os.path.join(case, ex.AI_NAME), encoding='utf-8').read()
    assert page in cap.out and '2 values' in cap.err
    facts, ai = page.split('## AI explanation')
    assert 'No EXE is in this case' in facts and 'Whose is `hxxp://fixture[.]example/c2`' in facts
    assert 'hxxp://fixture[.]example/c2' in facts and '203' not in facts and 'fixture.dll' in facts
    assert '> It calls hxxp://fixture[.]example/c2 and 203[.]0[.]113[.]77 [not in the report] on port 4444 [not in the report].' in ai
    assert '`small:4b`' in ai and 'http://' not in page
    path, body = server.seen[-1]
    assert path == '/api/chat' and body['stream'] is False and body['think'] is False
    prompt = body['messages'][1]['content']
    assert 'fixture.example' in prompt and case not in prompt                 # no local paths
    assert body['options']['num_ctx'] >= len(prompt.encode()) + body['options']['num_predict']      # can never be cut silently


def test_only_this_computer(case, server):
    for u in ('http://192.0.2.1:11434', 'https://127.0.0.1:1', 'http://127.0.0.1.evil.test', 'http://0.0.0.0:1', 'http://a@127.0.0.1:1', 'http://127.0.0.1:x', 'file:///etc/passwd', '127.0.0.1:11434'):
        with pytest.raises(ex.ExplainError, match='not on this computer'): ex.explain(case, url=u)
    for u in (ex.URL, 'http://localhost:1', 'http://[::1]:11434/'): assert ex.check_url(u) == u.rstrip('/')
    server.moved = 'http://127.0.0.1:1/elsewhere'
    with pytest.raises(ex.ExplainError, match='302'): ex.explain(case, url=server.url)
    assert [p for p, _ in server.seen] == ['/api/tags']


def test_proxy_settings_are_ignored(case, server, monkeypatch):
    for k in ('http_proxy', 'HTTP_PROXY', 'all_proxy'): monkeypatch.setenv(k, 'http://127.0.0.1:1')
    monkeypatch.delenv('no_proxy', raising=False); monkeypatch.delenv('NO_PROXY', raising=False)
    ex.explain(case, url=server.url)


def test_cloud_models_never_get_the_report(case, server):
    server.tags = [CLOUD, {'name': 'x:cloud'}, {'name': 'y:120b-cloud'}]
    for want in ('big', 'big:latest', 'x:cloud', 'y:120b-cloud', 'unlisted:cloud'):
        with pytest.raises(ex.ExplainError, match='cloud model'): ex.explain(case, want, url=server.url)
    with pytest.raises(ex.ExplainError, match='choose a model.*none'): ex.explain(case, url=server.url)
    server.tags = [LOCAL]; server.show = {'remote_host': 'https://ollama.com'}          # only /api/show knows
    with pytest.raises(ex.ExplainError, match='cloud model'): ex.explain(case, url=server.url)
    assert '/api/chat' not in [p for p, _ in server.seen]


def test_choosing_a_model(case, server):
    server.tags = [LOCAL, {'name': 'other:latest'}, CLOUD]
    with pytest.raises(ex.ExplainError, match='--model. On this computer: other:latest, small:4b$'): ex.explain(case, url=server.url)
    with pytest.raises(ex.ExplainError, match='no model nope'): ex.explain(case, 'nope', url=server.url)
    server.show = {'capabilities': ['completion']}
    ex.explain(case, 'other', url=server.url)
    assert server.seen[-1][1]['model'] == 'other:latest' and 'think' not in server.seen[-1][1]


def test_failures_are_reported(case, server, tmp_path):
    with pytest.raises(ex.ExplainError, match='limit is 3000'): ex.explain(case, url=server.url, max_ctx=3000)
    server.show = {'model_info': {'x.context_length': 2048}}
    with pytest.raises(ex.ExplainError, match='limit is 2048'): ex.explain(case, url=server.url)
    server.show, server.answer = {}, ' '
    with pytest.raises(ex.ExplainError, match='empty answer'): ex.explain(case, url=server.url)
    assert not os.path.exists(os.path.join(case, ex.AI_NAME))
    server.answer, server.done = 'x', 'length'
    assert 'cut off' in ex.explain(case, url=server.url)[1]
    with pytest.raises(ex.ExplainError, match='Run `slk analyze` first'): ex.explain(str(tmp_path), url=server.url)
    with pytest.raises(ex.ExplainError, match='Start Ollama'): ex.explain(case, url='http://127.0.0.1:1')
    cs = os.path.join(case, 'iocs.csv'); open(cs, 'w').write('indicator_type,indicator_value\nport,1\n')
    with pytest.raises(ex.ExplainError, match='0.7 or older'): ex.explain(case, url=server.url)


def test_chinese_page(case, server):
    server.answer = '連到fixture.example的連接埠9090'
    page = ex.explain(case, lang='zh-TW', url=server.url)[1]
    assert '## AI 說明' in page and '> 連到fixture[.]example的連接埠9090 [報告裡沒有]' in page
    assert '繁體中文' in server.seen[-1][1]['messages'][1]['content']
    assert ex.LANGS['en'].keys() == ex.LANGS['zh-TW'].keys()


def test_check():
    src = '112.213.111.93 port 9090 fn 140003680 blob3_pe_4841.pe_ TenioDL_core.dll entropy 7.999'
    assert ex.check('112[.]213[.]111[.]93:9090, 0x140003680, `blob3_pe_4841.pe_`. TENIODL_CORE.DLL. 7.9, e.g. facade', src) == []
    assert ex.check('13.111.93 and 112.213.111.9, port 909 or 9091, evil.dll', src) == ['13.111.93', '112.213.111.9', '9091', 'evil.dll']


def test_model_text_stays_inside_its_quote():
    s = ex.quote('## Findings\n![x](http://a.test/p.png) <img src=x> [ok](https://a.test)\x1b[2J', [], [], 'M')
    assert all(l.startswith('> ') for l in s.splitlines())
    assert '![' not in s and '](' not in s and '<img' not in s and 'http' not in s and '\x1b' not in s


def test_digest():
    site = '| 18003d43e | 0x3d43e | b2ecea5e | c6648ef6 | fnv1a_lower: Sleep |\n'
    r = 'case dir: `/home/me/x`  \noutput: `/home/me/o`\n| f | ' + 'ab' * 32 + ' | /home/me/o/fam/b.bin |\n\n| va | rva | seed | target | resolved |\n|---|---|---|---|---|\n' + site * 3 + '\n## 5. Decompiled loader\nx'
    d = ex.digest(r)
    assert '/home/me' not in d and 'fam/b.bin' in d and d.count('Sleep') == 1 and 'abab' not in d and '## 5' not in d


def test_nothing_else_opens_connections():
    """Network code lives in slk/explain.py alone, and the rest of slk does not load it."""
    for d, _, files in os.walk(os.path.join(ROOT, 'slk')):
        for f in files:
            if f.endswith('.py') and f != 'explain.py':
                src = open(os.path.join(d, f), encoding='utf-8').read()
                names = {a.name for n in ast.walk(ast.parse(src)) if isinstance(n, ast.Import) for a in n.names} | {n.module or '' for n in ast.walk(ast.parse(src)) if isinstance(n, ast.ImportFrom)}
                assert not {n.split('.')[0] for n in names} & {'socket', 'urllib', 'http', 'ssl', 'ftplib', 'asyncio'} and '__import__(' not in src, f
    code = f'import sys; sys.path.insert(0, {ROOT!r}); import slk.__main__; print("slk.explain" in sys.modules)'
    assert subprocess.run([sys.executable, '-I', '-c', code], capture_output=True, encoding='utf-8').stdout.strip() == 'False'


def test_a_new_analysis_removes_the_old_explanation(case, server, tmp_path):
    path = ex.explain(case, url=server.url)[0]
    cli.analyze([str(tmp_path / 'case1')], case, fast=True)
    assert not os.path.exists(path)


T1 = """# r
## 1. Files

| file | type | arch | size | sha256 | entropy | signature | flags |
|---|---|---|---|---|---|---|---|
| a.exe%s | exe | x64 | 1 | - | 6 | valid (sha256) |  |
| b.dll%s | dll | x64 | 1 | - | 6 | hash-mismatch (tampered after signing) (sha1) | SIGNED BUT TAMPERED; has a \\| pipe |
| f/p.pe_ (derived: x+0x1) | pe-carved | x64 | 1 | - |  | - |  |

## 2. Loader API sequence
| ERROR | x |
"""


def test_files_are_told_as_sentences():
    d = ex.digest(T1 % ('', ''))
    assert '- a.exe: type exe; signature valid, file unchanged since signing\n' in d
    assert '- b.dll: type dll; signature invalid, file changed after signing; flags: has a | pipe\n' in d
    assert '- f/p.pe_ (derived: x+0x1): type pe-carved; unpacked from the payload, malware\n' in d and '| exe |' not in d and '## 2.' in d


def test_several_images_are_called_out():
    one, two = T1 % (' (x.img:0x10)', ' (x.img:0x20)'), T1 % (' (x.img:0x10)', ' (y.img:0x20)')
    page = lambda r: ex.render('c', [], 'm', 't', False, r, 'en')[0]
    assert '2 disk images' in page(two) and 'disk images' not in page(one)
    assert '2 disk images' in ex._extra(two) and ex._extra(one) == '' and 'installed copies' in ex._extra(one + '\n| host_exe | x |')


def test_open_points_come_from_the_data():
    row = lambda t, v, k, n='': dict(indicator_type=t, indicator_value=v, found_in=k, note=n)
    L = ex.LANGS['en']
    pts = ex.open_points([row('ipv4', '192.0.2.1', 'unpacked payload'), row('port', '9090', 'unpacked payload', 'inferred: x'), row('domain', 'a.test', 'unsigned file'), row('md5', 'x', 'data file')], T1 % ('', ''), L)
    assert pts == [L['inferred'].format(v='9090'), L['owner'].format(v='`a[.]test`', k='unsigned file'), L['failed'], L['static']]
