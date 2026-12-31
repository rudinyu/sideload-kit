"""Markdown + IOC CSV writers."""
import csv, io
def md_table(rows, cols):
    out = ['| ' + ' | '.join(cols) + ' |', '|' + '---|' * len(cols)]
    for r in rows: out.append('| ' + ' | '.join(str(r.get(c, '')) for c in cols) + ' |')
    return '\n'.join(out)
def triage_md(recs):
    rows = [dict(file=r['file'], type=r.get('type'), size=r['size'], sha256=r['sha256'], entropy=r['entropy'],
                 signature=r.get('signature', {}).get('status', '-'), flags='; '.join(r['flags'])) for r in recs]
    return md_table(rows, ['file', 'type', 'size', 'sha256', 'entropy', 'signature', 'flags'])
def ioc_csv(rows, path):
    with open(path, 'w', newline='') as f:
        w = csv.DictWriter(f, fieldnames=['indicator_type', 'indicator_value', 'package', 'source', 'handling', 'note'])
        w.writeheader(); [w.writerow(r) for r in rows]
