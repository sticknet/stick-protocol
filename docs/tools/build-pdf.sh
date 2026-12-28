#!/bin/sh
# Builds docs/stick-protocol-v2.pdf from docs/stick-protocol-v2.md with XeLaTeX (fonts: Palatino, Menlo).
set -e
here=$(cd "$(dirname "$0")" && pwd)
out=$(mktemp -d)
python3 "$here/md2tex.py" "$here/../stick-protocol-v2.md" "$out/stick-protocol-v2.tex"
cd "$out"
xelatex -interaction=nonstopmode -halt-on-error stick-protocol-v2.tex >/dev/null
xelatex -interaction=nonstopmode -halt-on-error stick-protocol-v2.tex >/dev/null
cp stick-protocol-v2.pdf "$here/../stick-protocol-v2.pdf"
echo "wrote $here/../stick-protocol-v2.pdf"
