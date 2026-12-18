# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
from pathlib import Path
import re
import sys

RESERVED = set('and array as asm begin case class const constructor destructor dispinterface div do downto else end except exports file finalization finally for function goto if implementation in inherited initialization inline interface is label library mod nil not object of or out packed procedure program property raise record repeat resourcestring set shl shr string then threadvar to try type unit until uses var while with xor'.split())


def strip_noncode(source):
    result = list(source)
    i = 0
    mode = ''
    while i < len(source):
        if not mode:
            if source.startswith('//', i):
                result[i:i+2] = '  '
                i += 2
                mode = 'line'
                continue
            if source.startswith('(*', i):
                result[i:i+2] = '  '
                i += 2
                mode = 'block'
                continue
            if source[i] == '{':
                result[i] = ' '
                mode = 'brace'
                i += 1
                continue
            if source[i] == "'":
                result[i] = ' '
                mode = 'quote'
                i += 1
                continue
        elif mode == 'line':
            if source[i] == '\n':
                mode = ''
            else:
                result[i] = ' '
            i += 1
            continue
        elif mode == 'block':
            if source.startswith('*)', i):
                result[i:i+2] = '  '
                i += 2
                mode = ''
                continue
            if source[i] != '\n':
                result[i] = ' '
            i += 1
            continue
        elif mode == 'brace':
            if source[i] == '}':
                mode = ''
            if source[i] != '\n':
                result[i] = ' '
            i += 1
            continue
        else:
            if source.startswith("''", i):
                result[i:i+2] = '  '
                i += 2
                continue
            if source[i] == "'":
                mode = ''
            if source[i] != '\n':
                result[i] = ' '
            i += 1
            continue
        i += 1
    return ''.join(result)


def check(root):
    issues = []
    interface_dependencies = {}
    for path in sorted(root.rglob('*.pas')) + sorted(root.rglob('*.dpr')):
        content = strip_noncode(path.read_text(encoding='utf-8-sig'))
        relative = path.relative_to(root)
        line = lambda start: content.count('\n', 0, start) + 1
        header = re.search(r'(?im)^\s*(unit|program)\s+([\w.]+)\s*;', content)
        if header:
            for segment in header.group(2).split('.'):
                if segment.casefold() in RESERVED:
                    issues.append(f'{relative}:{line(header.start())}: reserved identifier in unit/program name: {segment}')
        implementation = re.search(r'(?im)^\s*implementation\b', content)
        interface_dependencies[path.stem.casefold()] = set() if path.suffix == '.pas' else None
        seen = {'interface': set(), 'implementation': set()}
        for match in re.finditer(r'(?i)\buses\s+([^;]*);', content):
            where = 'implementation' if implementation and match.start() > implementation.start() else 'interface'
            names = []
            for entry in match.group(1).split(','):
                name = re.split(r'(?i)\s+in\s+', entry.strip(), maxsplit=1)[0].strip().casefold()
                if name:
                    names.append(name)
            for name in names:
                if where == 'interface' and path.suffix == '.pas':
                    interface_dependencies[path.stem.casefold()].add(name)
                if name in seen[where]:
                    issues.append(f'{relative}:{line(match.start())}: duplicate uses in {where}: {name}')
                if where == 'implementation' and name in seen['interface']:
                    issues.append(f'{relative}:{line(match.start())}: redundant interface/implementation uses: {name}')
                seen[where].add(name)
        for match in re.finditer(r'(?i)\b(?:procedure|function)\s+([a-z_]\w*)\s*(?=[(;:])', content):
            if match.group(1).casefold() in RESERVED:
                issues.append(f'{relative}:{line(match.start())}: reserved method identifier: {match.group(1)}')
        for match in re.finditer(r'(?im)^\s*([a-z_]\w*)\s*=\s*\(([^;]*?)\)\s*;', content):
            for entry in match.group(2).split(','):
                value = entry.split('=', 1)[0].strip().casefold()
                if value in RESERVED:
                    issues.append(f'{relative}:{line(match.start())}: reserved enum identifier: {value}')
        for match in re.finditer(r'(?im)^\s*([a-z_]\w*)\s*:\s*[a-z_]\w*', content):
            if match.group(1).casefold() in RESERVED:
                issues.append(f'{relative}:{line(match.start())}: reserved field or variable identifier: {match.group(1)}')
    visited = set()
    visiting = set()

    def visit(name, chain):
        if name in visiting:
            issues.append('circular interface uses: ' + ' -> '.join(chain[chain.index(name):]))
            return
        if name in visited:
            return
        visiting.add(name)
        for dependency in interface_dependencies[name]:
            if dependency in interface_dependencies and interface_dependencies[dependency] is not None:
                visit(dependency, chain + [dependency])
        visiting.remove(name)
        visited.add(name)

    for name, value in interface_dependencies.items():
        if value is not None:
            visit(name, [name])
    return issues


if __name__ == '__main__':
    root = Path(__file__).resolve().parents[1]
    issues = check(root)
    if issues:
        print('\n'.join(issues))
        sys.exit(1)
    print('PASS: Delphi reserved identifiers and interface/implementation uses rules')
