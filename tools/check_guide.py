"""Check this repository's Markdown conventions without running tutorial commands."""
import ast
import collections
import json
from pathlib import Path
import re
import subprocess
import sys
import unicodedata
import xml.etree.ElementTree as ET


def anchor(heading):
    return ''.join(ch for ch in heading.lower().replace(' ', '-')
                   if ch in '-_' or ch.isalnum() or unicodedata.category(ch).startswith('M'))


def check(path):
    errors = []
    headings = set()
    links = []
    counts = collections.Counter()
    fence = None
    for number, line in enumerate(path.read_text(encoding='utf-8').splitlines(), 1):
        if fence is not None:
            if line.strip() == '```':
                kind, start, body = fence
                source = '\n'.join(body) + '\n'
                counts[kind or 'plain'] += 1
                try:
                    if kind in {'bash', 'sh'}:
                        # Syntax check only. Commands in the guide are never executed.
                        proc = subprocess.run(['bash', '--noprofile', '--norc', '-n'],
                                              input=source, text=True, capture_output=True, timeout=10)
                        if proc.returncode:
                            raise ValueError(proc.stderr.strip())
                    elif kind == 'python':
                        ast.parse(source)
                    elif kind == 'json':
                        json.loads(source)
                    elif kind == 'xml':
                        ET.fromstring(source)
                except (ValueError, SyntaxError, ET.ParseError, OSError, subprocess.TimeoutExpired) as exc:
                    errors.append(f'{start}: invalid {kind} example: {exc}')
                fence = None
            else:
                fence[2].append(line)
            continue
        if line.startswith('```'):
            fence = (line[3:].strip(), number, [])
            continue
        match = re.match(r'^#{1,6} (.+)$', line)
        if match:
            key = anchor(match.group(1))
            if key in headings:
                errors.append(f'{number}: duplicate heading anchor: {key}')
            headings.add(key)
        for ref in re.findall(r'\]\((#[^ )]+|(?:tools/|GUIDE\.md|README\.md)[^ )]*)\)', line):
            links.append((number, ref))
    if fence is not None:
        errors.append(f'{fence[1]}: unclosed fence')
    for number, ref in links:
        if ref.startswith('#') and ref[1:] not in headings:
            errors.append(f'{number}: missing anchor {ref}')
        elif not ref.startswith('#') and not (path.parent / ref.split('#', 1)[0]).is_file():
            errors.append(f'{number}: missing local file {ref}')
    return errors, counts, len(headings), len(links)


def main():
    path = Path(__file__).resolve().parents[1] / 'GUIDE.md'
    errors, counts, headings, links = check(path)
    if errors:
        for error in errors:
            print(error, file=sys.stderr)
        return 1
    print(f'PASS GUIDE.md: {headings} headings, {links} local links, {sum(counts.values())} fenced blocks; '
          f'{counts["sh"] + counts["bash"]} shell syntax, {counts["python"]} Python syntax, {counts["json"]} JSON, {counts["xml"]} XML checks')
    return 0


if __name__ == '__main__':
    sys.exit(main())
