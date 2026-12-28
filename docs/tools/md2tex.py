import re, sys
src = open(sys.argv[1], encoding='utf-8').read().split('\n')

def esc(t):
    # escape LaTeX specials in prose (not inside code)
    t = t.replace('\\', r'\textbackslash{}')
    for a, b in [('&', r'\&'), ('%', r'\%'), ('#', r'\#'), ('$', r'\$'), ('_', r'\_'), ('{', r'\{'), ('}', r'\}'), ('~', r'\textasciitilde{}'), ('^', r'\textasciicircum{}')]:
        t = t.replace(a, b)
    return t

def sym(t):
    return t.replace('∥', r'$\parallel$').replace('∅', r'$\emptyset$').replace('∈', r'$\in$')

def code_inline(t, brk=True):
    t = t.replace('\\|', '|')
    t = esc(t).replace('|', r'\textbar{}' + (r'\allowbreak{}' if brk else ''))
    if brk:
        t = t.replace(r'\_', r'\_\allowbreak{}').replace('/', r'/\allowbreak{}').replace('-', r'-\allowbreak{}')
    return r'\texttt{' + sym(t) + '}'

def inline(t, brk=True):
    # split on backtick code first
    parts = re.split(r'(`[^`]*`)', t)
    out = []
    for p in parts:
        if p.startswith('`') and p.endswith('`') and len(p) >= 2:
            out.append(code_inline(p[1:-1], brk))
        else:
            p = p.replace(r'\|', '|')
            p = esc(p)
            p = sym(p)
            p = re.sub(r'"([^"]+)"', r"``\1''", p)
            p = re.sub(r'\*\*(.+?)\*\*', r'\\textbf{\1}', p)
            p = re.sub(r'(?<![\w\\])\*(?!\s)(.+?)(?<!\s)\*(?!\w)', r'\\emph{\1}', p)
            out.append(p)
    return ''.join(out)

tex = []
i = 0
title = None; subtitle = None; byline = None
# title block: first '# ', then bold line, then byline
while i < len(src) and not src[i].startswith('# '): i += 1
title = src[i][2:].strip(); i += 1
while i < len(src) and not src[i].strip(): i += 1
subtitle = src[i].strip().strip('*'); i += 1
# subtitle may span two lines
if i < len(src) and src[i].strip() and not src[i].startswith('#'):
    subtitle += ' ' + src[i].strip().strip('*'); i += 1
while i < len(src) and not src[i].strip(): i += 1
byline = src[i].strip(); i += 1

def flush_para(buf):
    if buf:
        tex.append(inline(' '.join(x.strip() for x in buf)) + '\n')
        buf.clear()

buf = []
while i < len(src):
    line = src[i]
    if line.startswith('```'):
        flush_para(buf)
        i += 1; block = []
        while i < len(src) and not src[i].startswith('```'):
            block.append(src[i]); i += 1
        i += 1
        tex.append(r'\begin{Verbatim}[commandchars=\\\{\},fontsize=\footnotesize]')
        for b in block:
            b = b.replace('\\', '\\textbackslash{}').replace('{', '\\{').replace('}', '\\}')
            b = b.replace('∥', r'\(\parallel\)').replace('∅', r'\(\emptyset\)').replace('∈', r'\(\in\)')
            tex.append(b)
        tex.append(r'\end{Verbatim}' + '\n')
        continue
    if line.startswith('### '):
        flush_para(buf)
        tex.append(r'\subsection*{' + inline(line[4:].strip()) + '}\n'); i += 1; continue
    if line.startswith('## '):
        flush_para(buf)
        h = line[3:].strip()
        tex.append(r'\section*{' + inline(h) + '}\n'); i += 1; continue
    if line.startswith('|'):
        flush_para(buf)
        rows = []
        while i < len(src) and src[i].startswith('|'):
            rows.append(src[i]); i += 1
        header = [c.strip() for c in re.split(r'(?<!\\)\|', rows[0])[1:-1]]
        body = [[c.strip() for c in re.split(r'(?<!\\)\|', r)[1:-1]] for r in rows[2:]]
        n = len(header)
        colspec = '>{\\raggedright\\arraybackslash}p{0.16\\textwidth} >{\\raggedright\\arraybackslash}X >{\\raggedright\\arraybackslash}X' if n == 3 else ' '.join(['>{\\raggedright\\arraybackslash}X'] * n)
        tex.append(r'{\small\begin{tabularx}{\textwidth}{' + colspec + '}')
        tex.append(r'\toprule')
        tex.append(' & '.join(r'\textbf{' + inline(c) + '}' for c in header) + r' \\')
        tex.append(r'\midrule')
        for r in body:
            tex.append(' & '.join(inline(c, True) for c in r) + r' \\' + '\n' + r'\addlinespace[3pt]')
        tex.append(r'\bottomrule')
        tex.append(r'\end{tabularx}}' + '\n')
        continue
    m = re.match(r'^(\d+)\. (.*)', line)
    if m or line.startswith('- '):
        flush_para(buf)
        env = 'enumerate' if m else 'itemize'
        tex.append(r'\begin{' + env + '}')
        while i < len(src):
            l = src[i]
            mm = re.match(r'^(\d+)\. (.*)', l)
            if (env == 'enumerate' and mm) or (env == 'itemize' and l.startswith('- ')):
                item = [mm.group(2) if mm else l[2:]]
                i += 1
                while i < len(src) and src[i].startswith('  ') and src[i].strip():
                    item.append(src[i].strip()); i += 1
                tex.append(r'\item ' + inline(' '.join(item)))
            else:
                break
        tex.append(r'\end{' + env + '}' + '\n')
        continue
    if not line.strip():
        flush_para(buf); i += 1; continue
    buf.append(line); i += 1
flush_para(buf)

doc = r'''\documentclass[11pt,a4paper]{article}
\usepackage{fontspec}
\setmainfont{Palatino}
\setmonofont{Menlo}[Scale=0.82]
\usepackage[margin=2.3cm]{geometry}
\usepackage{amsmath,amssymb}
\usepackage{tabularx,booktabs}
\usepackage{fancyvrb}
\usepackage{enumitem}
\setlist{itemsep=2pt,topsep=4pt}
\usepackage{microtype}
\usepackage{array}
\emergencystretch=2em
\usepackage[hidelinks]{hyperref}
\setlength{\parindent}{0pt}
\setlength{\parskip}{6pt}
\usepackage{titlesec}
\titleformat{\section}{\large\bfseries}{}{0pt}{}
\titleformat{\subsection}{\normalsize\bfseries}{}{0pt}{}
\titlespacing*{\subsection}{0pt}{10pt}{2pt}
\titlespacing*{\section}{0pt}{14pt}{4pt}
\begin{document}
\begin{center}
{\LARGE\bfseries @@TITLE@@}\\[6pt]
{\large @@SUBTITLE@@}\\[8pt]
{@@BYLINE@@}
\end{center}
\vspace{6pt}
BODY
\end{document}
'''
doc = doc.replace('@@SUBTITLE@@', inline(subtitle)).replace('@@TITLE@@', inline(title)).replace('@@BYLINE@@', inline(byline)).replace('BODY', '\n'.join(tex))
open(sys.argv[2], 'w', encoding='utf-8').write(doc)
print('tex written', len(tex), 'blocks')
