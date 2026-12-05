import re
import sys
from dataclasses import dataclass
from typing import Optional
from . import reader, layout, identities

USAGE = 'usage: python3 -B -m ff_factor_file_check [--daily FILE] [--tol-annual X] [--tol-daily X] FILE...'
FOOTER = 'not checked: whether the data are right, SMB, HML, RMW, CMA and Mom annual definitions, other library files'

@dataclass
class Report:
    name: str
    findings: list

def check_bytes(data: bytes, name: str, tol_annual: str = '0.06', daily: Optional[bytes] = None, tol_daily: str = '0.5') -> Report:
    parsed = layout.parse(reader.read(data))
    findings = parsed.findings + identities.annual(parsed, tol_annual)
    if daily is not None:
        daily_parsed = layout.parse(reader.read(daily))
        findings += identities.daily(parsed, daily_parsed, tol_daily)
    return Report(name, sorted(findings, key=lambda f: f.line))

def render(report):
    lines = ['%s:%d %s %s: %s\n' % (report.name, f.line, f.check, f.severity, f.message) for f in report.findings]
    counts = [sum(f.severity == severity for f in report.findings) for severity in ('error', 'warning', 'info')]
    return ''.join(lines) + '%s: errors %d, warnings %d, info %d\n' % (report.name, *counts)

def main(argv, stdout=None, stderr=None):
    if stdout is None: stdout = sys.stdout
    if stderr is None: stderr = sys.stderr
    options = {}; files = []; i = 0; error = None
    while i < len(argv):
        arg = argv[i]
        if arg in ('-h', '--help'):
            stdout.write(USAGE + '\n'); return 0
        if arg in ('--daily', '--tol-annual', '--tol-daily'):
            if arg in options: error = arg + ' given twice'; break
            if i + 1 >= len(argv) or argv[i+1].startswith('-'): error = arg + ' needs a value'; break
            options[arg] = argv[i+1]; i += 2
            if arg != '--daily' and not re.fullmatch(r'[0-9]+(\.[0-9]+)?', options[arg]):
                error = arg + ' must be a number like 0.06'; break
            continue
        if arg.startswith('-'): error = 'unknown option ' + arg; break
        files.append(arg); i += 1
    if error is None and not files: error = 'give at least one FILE'
    if error is None and '--daily' in options and len(files) != 1: error = '--daily needs exactly one FILE'
    if error:
        stderr.write(USAGE + '\nerror: ' + error + '\n'); return 2
    code = 0; reports = []; daily_data = None
    def load(path):
        try:
            with open(path, 'rb') as handle: data = handle.read(reader.MAX_BYTES + 1)
            reader.read(data)
            return data
        except OSError: raise reader.InputError('cannot read the file')
    if '--daily' in options:
        try: daily_data = load(options['--daily'])
        except reader.InputError as exc:
            stderr.write('error: %s: %s\n' % (options['--daily'], exc)); code = 2
    for path in files:
        try:
            data = load(path)
            reports.append(check_bytes(data, path, options.get('--tol-annual', '0.06'), daily_data, options.get('--tol-daily', '0.5')))
        except reader.InputError as exc:
            stderr.write('error: %s: %s\n' % (path, exc)); code = 2
    if daily_data is not None:
        reports.append(check_bytes(daily_data, options['--daily'], options.get('--tol-annual', '0.06')))
    for report in reports:
        stdout.write(render(report))
        if code != 2 and any(f.severity == layout.ERROR for f in report.findings): code = 1
    if reports: stdout.write(FOOTER + '\n')
    return code


def main_cli() -> int:
    return main(sys.argv[1:])
