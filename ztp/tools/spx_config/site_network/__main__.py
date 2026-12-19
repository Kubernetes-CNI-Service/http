"""Run one immutable Web job in a background subprocess."""
import argparse
import hashlib
import json
from pathlib import Path

from openpyxl.utils.exceptions import InvalidFileException
import yaml

from .engine import compile_site
from .design import write_workbook
from .inputs import check_workbook
from .model import Report, Site, ValidationFailure
from .render import render_site


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('operation', choices=('validate', 'generate'))
    parser.add_argument('root', type=Path)
    parser.add_argument('site')
    args = parser.parse_args()
    site = Site(args.root, args.site)
    report = Report(site.name)
    source = {}
    devices = []
    try:
        plan = site.workbook.parent / 'plan.json'
        if plan.is_file() and not site.workbook.exists():
            write_workbook(json.loads(plan.read_text(encoding='utf-8')), site.workbook)
        source = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(site.workbook.parent.iterdir())}
        check_workbook(site.workbook)
        compiled = compile_site(site, report)
        devices = [{'hostname': d['Hostname'], 'group': d['Group']} for d in compiled.devices]
        if args.operation == 'generate':
            render_site(compiled, site.root / 'result')
    except ValidationFailure:
        pass
    except (ValueError, KeyError, TypeError, RecursionError, InvalidFileException, yaml.YAMLError) as error:
        message = str(error) if isinstance(error, (ValueError, InvalidFileException)) else type(error).__name__
        report.error('SITE_INPUT', message)
    document = {**report.as_dict(), 'devices': devices, 'inputs_sha256': source}
    (site.root / 'site-report.json').write_text(json.dumps(document, indent=2, ensure_ascii=False), encoding='utf-8')
    return 0 if report.ok else 2


if __name__ == '__main__':
    raise SystemExit(main())
