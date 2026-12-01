import base64, html, re, subprocess, tempfile
from pathlib import Path

# README.md -> README.pdf: minimal Markdown to HTML, then headless Edge prints it.
# Usage: python docs/scripts/readme_to_pdf.py
ROOT = Path(__file__).resolve().parents[2]
IMG = ROOT / 'docs' / 'img'
EDGE = 'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe'
FIGS = ['arch.png', 'decrypt-flow.png']
NL = chr(10)
CSS = ('@page{size:A4;margin:16mm}'
       'body{font:10.5pt/1.65 Microsoft YaHei,SimHei,sans-serif;color:#1f2937}'
       'h1{font-size:22pt;border-bottom:2px solid #3b6fd8;padding-bottom:4px}'
       'h2{font-size:15pt;margin-top:22px;border-bottom:1px solid #d1d5db;break-after:avoid}'
       'h3{font-size:12.5pt;break-after:avoid}'
       'code{font-family:Consolas,Microsoft YaHei,monospace;background:#f3f4f6;padding:0 3px;border-radius:3px;font-size:9.5pt}'
       'pre{background:#f3f4f6;padding:8px 10px;border-radius:4px;white-space:pre-wrap;word-break:break-all;font:9pt/1.5 Consolas,Microsoft YaHei,monospace;break-inside:avoid}'
       'table{border-collapse:collapse;width:100%;margin:8px 0;font-size:9.5pt}'
       'th,td{border:1px solid #d1d5db;padding:4px 7px;text-align:left;vertical-align:top}'
       'th{background:#e8f0fe}tr{break-inside:avoid}tr:first-child{break-after:avoid}td:first-child,th:first-child{white-space:nowrap}'
       '.fig{text-align:center;break-inside:avoid}.fig img{max-width:100%;max-height:230mm}')


def inline(t):
    t = html.escape(t, quote=False)
    t = re.sub('`([^`]+)`', lambda m: '<code>' + m.group(1) + '</code>', t)
    return re.sub('[*][*]([^*]+)[*][*]', lambda m: '<b>' + m.group(1) + '</b>', t)


def is_ol(s):
    return re.match('[0-9]+[.] ', s) is not None


def convert(md):
    out, lines, i, fig = [], md.split(NL), 0, 0
    while i < len(lines):
        l = lines[i]
        if l.startswith('```'):
            lang, buf = l[3:].strip(), []
            i += 1
            while not lines[i].startswith('```'):
                buf.append(lines[i])
                i += 1
            i += 1
            if lang == 'mermaid':
                data = base64.b64encode((IMG / FIGS[fig]).read_bytes()).decode()
                fig += 1
                out.append("<p class='fig'><img src='data:image/png;base64,%s'></p>" % data)
            else:
                out.append('<pre>' + html.escape(NL.join(buf)) + '</pre>')
            continue
        h = re.match('(#+) (.*)', l)
        if h:
            n = len(h.group(1))
            out.append('<h%d>%s</h%d>' % (n, inline(h.group(2)), n))
            i += 1
            continue
        if l.startswith('|'):
            rows = []
            while i < len(lines) and lines[i].startswith('|'):
                rows.append([c.strip() for c in lines[i].strip()[1:-1].split('|')])
                i += 1
            t = '<tr>' + ''.join('<th>' + inline(c) + '</th>' for c in rows[0]) + '</tr>'
            for r in rows[2:]:
                t += '<tr>' + ''.join('<td>' + inline(c) + '</td>' for c in r) + '</tr>'
            out.append('<table>' + t + '</table>')
            continue
        if l.startswith('- ') or is_ol(l):
            ul = l.startswith('- ')
            items = []
            while i < len(lines) and (lines[i].startswith('- ') if ul else is_ol(lines[i])):
                items.append('<li>' + inline(re.sub('^(- |[0-9]+[.] )', '', lines[i])) + '</li>')
                i += 1
            tag = 'ul' if ul else 'ol'
            out.append('<%s>%s</%s>' % (tag, ''.join(items), tag))
            continue
        if not l.strip():
            i += 1
            continue
        buf = [l]
        i += 1
        while i < len(lines) and lines[i].strip() and not lines[i].startswith(('#', '|', '- ', '```')) and not is_ol(lines[i]):
            buf.append(lines[i])
            i += 1
        out.append('<p>' + inline(' '.join(buf)) + '</p>')
    return NL.join(out)


def main():
    body = convert((ROOT / 'README.md').read_text(encoding='utf-8'))
    doc = '<!doctype html><html lang=zh-CN><meta charset=utf-8><title>文件加密解密工具</title><style>' + CSS + '</style><body>' + body
    out = ROOT / 'README.pdf'
    with tempfile.TemporaryDirectory() as d:
        f = Path(d) / 'readme.html'
        f.write_text(doc, encoding='utf-8')
        subprocess.run([EDGE, '--headless', '--disable-gpu', '--no-pdf-header-footer', '--print-to-pdf=' + str(out), f.as_uri()], check=True, timeout=120)
    print(out, out.stat().st_size)


main()
