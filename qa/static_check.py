# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
from pathlib import Path
from delphi_rules_check import check as check_delphi_rules, strip_noncode
import re
import sys

root = Path(__file__).resolve().parents[1]
sources = list((root / 'NativeProcesses' / 'src').glob('*.pas')) + list((root / 'NativeTrace' / 'src').glob('*.pas'))
names = {}
errors = []
for path in sources:
    content = path.read_text(encoding='utf-8-sig')
    match = re.search(r'(?im)^\s*unit\s+([\w.]+)\s*;', content)
    if not match:
        errors.append(f'unit declaration missing: {path.name}')
        continue
    unit = match.group(1)
    if unit.casefold() in names:
        errors.append(f'duplicate unit: {unit}')
    names[unit.casefold()] = path
    if unit.casefold() != path.stem.casefold():
        errors.append(f'unit name differs from file: {unit} / {path.name}')
    if not re.search(r'\bend\.\s*$', content):
        errors.append(f'unit terminator missing: {path.name}')
for path in list(root.rglob('*.pas')) + list(root.rglob('*.dpr')):
    content = strip_noncode(path.read_text(encoding='utf-8-sig'))
    for section in re.findall(r'(?is)\buses\s+(.+?);', content):
        for dep in re.findall(r'\b(?:NativeProcesses|NativeTrace)\.[A-Za-z_][\w.]*', section):
            if dep.casefold() not in names:
                errors.append(f'unresolved internal use: {path.relative_to(root)} -> {dep}')
build = (root / 'build.ps1').read_text(encoding='utf-8-sig')
tests = set(re.findall(r"'([A-Za-z0-9]+Tests)'", build))
actual_tests = {x.stem for x in (root / 'tests').glob('*Tests.dpr')}
missing = actual_tests - tests
extra = tests - actual_tests
if missing:
    errors.append(f'tests not in build.ps1: {sorted(missing)}')
if extra:
    errors.append(f'build.ps1 references missing tests: {sorted(extra)}')
samples = set(re.findall(r"Build 'samples\\([^']+\.dpr)'", build))
for sample in samples:
    if not (root / 'samples' / Path(sample.replace('\\', '/'))).is_file():
        errors.append(f'build.ps1 references missing sample: {sample}')
errors.extend(check_delphi_rules(root))
print(f'Source units: {len(sources)}')
print(f'Test programs: {len(actual_tests)}')
print(f'Samples in build: {len(samples)}')
if errors:
    print('\n'.join(errors))
    sys.exit(1)
print('PASS: static unit dependencies, Delphi source rules, build targets and file terminators')
