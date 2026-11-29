#!/usr/bin/python3
# SPDX-License-Identifier: 0BSD

"""Validate hwids/json/*.json and hwids/hwid2json.py filtering rules."""

from collections import defaultdict
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from uuid import UUID

GUID_RE = re.compile(
    r'\{([0-9a-f]{8}-[0-9a-f]{4}-[0-5][0-9a-f]{3}-[089ab][0-9a-f]{3}-[0-9a-f]{12})\}\s*<-\s*(.*)',
    re.I,
)
CHID_ROW_RE = re.compile(
    r'^\s*(11|12|13|14)\s+[A-Za-z-]+\s+([0-9a-f]{8}-[0-9a-f]{4}-[0-5][0-9a-f]{3}-[089ab][0-9a-f]{3}-[0-9a-f]{12})\s*$',
    re.I,
)
BROAD_RE = re.compile(
    r'^(?:#\d+\s+)?(Manufacturer \+ EnclosureKind|Manufacturer \+ Family|Manufacturer|Manufacturer \+ BiosVendor|Manufacturer \+ BaseboardManufacturer \+ BaseboardProduct)$'
)
GLOBAL_BROAD_RE = re.compile(
    r'^(?:#\d+\s+)?(Manufacturer \+ EnclosureKind|Manufacturer|Manufacturer \+ BiosVendor)$'
)
EMPTY_SKU_RE = re.compile(
    r'^(?:#\d+\s+)?(Manufacturer \+ ProductSku|Manufacturer \+ ProductSku \+ BaseboardManufacturer \+ BaseboardProduct)$'
)
EMPTY_SKU_ONLY_RE = re.compile(r'^(?:#\d+\s+)?Manufacturer \+ ProductSku$')


def parse_txt_broad_ids(txt_dir: Path) -> tuple[dict[str, dict[str, str]], dict[str, tuple[str, str]]]:
    per_stem: dict[str, dict[str, str]] = {}
    global_bad: dict[str, tuple[str, str]] = {}

    for path in sorted(txt_dir.glob('*.txt')):
        stem = path.stem
        local_bad: dict[str, str] = {}
        sku_empty = False
        for line in path.read_text(encoding='utf-8').splitlines():
            if line.startswith('Computer Information'):
                sku_empty = False
                continue
            if line.startswith('ProductSku:'):
                sku_empty = not line.split(':', 1)[1].strip()
                continue
            cm = CHID_ROW_RE.match(line)
            if cm:
                level, guid = cm.group(1), cm.group(2).lower()
                label = f'chid type {level}'
                local_bad[guid] = label
                if level in ('12', '14'):
                    global_bad[guid] = (path.name, label)
                continue
            m = GUID_RE.search(line)
            if not m:
                continue
            guid = m.group(1).lower()
            desc = m.group(2).strip()
            if BROAD_RE.match(desc):
                local_bad[guid] = desc
                if GLOBAL_BROAD_RE.match(desc):
                    global_bad[guid] = (path.name, desc)
            elif sku_empty and EMPTY_SKU_RE.match(desc):
                label = f'{desc} (empty ProductSku)'
                local_bad[guid] = label
                if EMPTY_SKU_ONLY_RE.match(desc):
                    global_bad[guid] = (path.name, label)
        per_stem[stem] = local_bad

    return per_stem, global_bad


def check_hwid2json(hwids_dir: Path) -> list[str]:
    errors: list[str] = []
    hwid2json = hwids_dir / 'hwid2json.py'
    sample_txt = (
        'Computer Information\n'
        '--------------------\n'
        'Manufacturer: Example\n'
        'Family: TestFam\n'
        'ProductName: TestProd\n'
        'ProductSku: \n'
        'BaseboardManufacturer: Example\n'
        'BaseboardProduct: Board1\n'
        'Hardware IDs\n'
        '------------\n'
        '{11111111-1111-5111-8111-111111111111}\t<- #5   Manufacturer + Family + ProductName\n'
        '{22222222-2222-5222-8222-222222222222}\t<- #6   Manufacturer + ProductSku + BaseboardManufacturer + BaseboardProduct\n'
        '{33333333-3333-5333-8333-333333333333}\t<- #7   Manufacturer + ProductSku\n'
        '{44444444-4444-5444-8444-444444444444}\t<- #11  Manufacturer + Family\n'
        '{55555555-5555-5555-8555-555555555555}\t<- #12  Manufacturer + EnclosureKind\n'
        '{66666666-6666-5666-8666-666666666666}\t<- #13  Manufacturer + BaseboardManufacturer + BaseboardProduct\n'
        '{77777777-7777-5777-8777-777777777777}\t<- #14  Manufacturer\n'
        '  14 M----------- 88888888-8888-5888-8888-888888888888\n'
    )
    with tempfile.TemporaryDirectory() as td:
        in_dir = Path(td) / 'txt'
        out_dir = Path(td) / 'json'
        in_dir.mkdir()
        out_dir.mkdir()
        (in_dir / 'sample.txt').write_text(sample_txt, encoding='utf-8')
        subprocess.run(
            [sys.executable, str(hwid2json), str(in_dir), str(out_dir)],
            check=True,
        )
        out = json.loads((out_dir / 'sample.json').read_text(encoding='utf-8'))
        expected = ['11111111-1111-5111-8111-111111111111']
        if out.get('hwids') != expected:
            errors.append(
                f'hwid2json.py self-test failed: got {out.get("hwids")}, expected {expected}'
            )
    return errors


def main() -> int:
    hwids_dir = Path(__file__).resolve().parent
    json_dir = hwids_dir / 'json'
    txt_dir = hwids_dir / 'txt'

    errors: list[str] = check_hwid2json(hwids_dir)
    per_stem_bad, global_bad = parse_txt_broad_ids(txt_dir)
    by_guid: dict[str, list[str]] = defaultdict(list)

    json_files = sorted(json_dir.glob('*.json'))
    if not json_files:
        errors.append(f'No JSON files found in {json_dir}')

    for path in json_files:
        try:
            data = json.loads(path.read_text(encoding='utf-8'))
        except Exception as exc:
            errors.append(f'{path.name}: invalid JSON ({exc})')
            continue

        if not isinstance(data, dict):
            errors.append(f'{path.name}: top-level value must be a JSON object')
            continue
        if data.get('type') != 'devicetree':
            errors.append(f'{path.name}: type must be "devicetree"')
        if not isinstance(data.get('name'), str) or not data['name'].strip():
            errors.append(f'{path.name}: missing or empty "name"')
        compat = data.get('compatible')
        if not isinstance(compat, str) or not compat.strip() or compat == 'FIXME!':
            errors.append(f'{path.name}: missing or placeholder "compatible"')

        hwids = data.get('hwids')
        if not isinstance(hwids, list) or not hwids:
            errors.append(f'{path.name}: "hwids" must be a non-empty list')
            continue

        seen: set[str] = set()
        local_bad = per_stem_bad.get(path.stem, {})
        for raw in hwids:
            if not isinstance(raw, str):
                errors.append(f'{path.name}: non-string HWID {raw!r}')
                continue
            try:
                parsed = str(UUID(raw))
            except ValueError:
                errors.append(f'{path.name}: invalid UUID {raw!r}')
                continue
            if raw != parsed:
                errors.append(f'{path.name}: non-canonical UUID {raw!r} (expected {parsed})')
            if parsed in seen:
                errors.append(f'{path.name}: duplicate HWID {parsed}')
                continue
            seen.add(parsed)
            by_guid[parsed].append(path.name)

            if parsed in local_bad:
                errors.append(
                    f'{path.name}: contains broad/ambiguous HWID {parsed} ({local_bad[parsed]})'
                )
            elif parsed in global_bad:
                src, label = global_bad[parsed]
                errors.append(
                    f'{path.name}: contains broad HWID {parsed} ({label}, seen in {src})'
                )

    shared = {g: files for g, files in sorted(by_guid.items()) if len(files) > 1}
    if shared:
        prefix = '::warning::' if os.environ.get('GITHUB_ACTIONS') == 'true' else 'WARNING: '
        print(f'{prefix}{len(shared)} HWID(s) appear in multiple hwids/json/*.json files:')
        for guid, files in shared.items():
            print(f'  {guid}: {", ".join(files)}')

    if errors:
        for err in errors:
            print(f'ERROR: {err}', file=sys.stderr)
        return 1

    print(f'Validated {len(json_files)} HWID JSON files with zero errors.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
