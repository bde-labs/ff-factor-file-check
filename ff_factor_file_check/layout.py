import re
from datetime import date
from decimal import Decimal
from dataclasses import dataclass, field
from typing import List

ERROR = 'error'
WARNING = 'warning'
INFO = 'info'

@dataclass(frozen=True)
class Finding:
    line: int
    check: str
    severity: str
    message: str

@dataclass
class Row:
    key: str
    line: int
    raw: list
    values: list
    valid: bool = False
    first: bool = False

@dataclass
class Table:
    kind: str
    columns: list
    header: int
    rows: list = field(default_factory=list)

@dataclass
class Layout:
    tables: list = field(default_factory=list)
    findings: list = field(default_factory=list)
    no_header: bool = False

def plural(n, word):
    return '%d %s%s' % (n, word, '' if n == 1 else 's')

_NUMBER_RE = re.compile(r'-?[0-9]+(?:\.[0-9]+)?')
_DECIMAL_OR_NEG_RE = re.compile(r'(?:-[0-9]+(?:\.[0-9]+)?|[0-9]+\.[0-9]+)')

def _is_numeric_only_comma_line(line):
    if not line.startswith(','):
        return False
    raw = [x.strip(' ') for x in line.split(',')[1:]]
    return (bool(raw) and all(_NUMBER_RE.fullmatch(v) is not None for v in raw)
            and any(_DECIMAL_OR_NEG_RE.fullmatch(v) is not None for v in raw))

def _is_missing_key_data_row(parts, columns):
    if len(parts) < 2 or not columns or parts[0].strip(' '):
        return False
    raw = [v.strip(' ') for v in parts[1:]]
    if raw == columns:
        return False
    return any(_NUMBER_RE.fullmatch(v) is not None and v not in columns for v in raw)

def _is_malformed_data_row(parts, columns):
    if _is_missing_key_data_row(parts, columns):
        return True
    if len(parts) < 2 or not columns:
        return False
    key = parts[0].strip(' ')
    raw = [v.strip(' ') for v in parts[1:]]
    numeric = all(_NUMBER_RE.fullmatch(v) is not None for v in raw)
    if numeric and len(raw) == len(columns):
        return True
    if ' ' in key or '\t' in key:
        return False
    if key and any(ch.isdigit() for ch in key) and (numeric or len(raw) == len(columns)):
        return True
    return False

def parse(text):
    result = Layout(); findings = result.findings; tables = result.tables
    def add(line, check, severity, message):
        findings.append(Finding(line, check, severity, message))
    endings = ('mixed (%d CRLF, %d LF)' % (text.crlf, text.lf) if text.crlf and text.lf else
               'CRLF' if text.crlf else 'LF' if text.lf else 'none')
    add(0, 'line-endings', INFO, 'line endings: ' + endings)
    lines = text.lines
    first = next((i for i, line in enumerate(lines)
                  if line.startswith(',') and not _is_numeric_only_comma_line(line)), None)
    preamble = lines if first is None else lines[:first]
    match = re.search(r'created (?:by )?using the (\d{6}) CRSP database', '\n'.join(preamble))
    add(0, 'database', INFO, 'database: ' + (match.group(1) if match else 'none'))
    if any('Missing data are indicated by -99.99 or -999.' in line for line in preamble):
        add(0, 'missing-note', INFO, 'the preamble says missing data are -99.99 or -999')
    if first is None:
        add(0, 'no-header', ERROR, 'no header line (a line starting with a comma)'); result.no_header = True; return result
    last = next((i for i in range(len(lines)-1, -1, -1) if lines[i].strip(' \t')), -1)
    columns = []; first_columns = None; header = 0; current = None; title = False; open_title = False
    for i in range(first, len(lines)):
        line = lines[i]; number = i + 1; stripped = line.strip(' ')
        if not line.strip(' \t'):
            continue
        if open_title and stripped == 'January-December':
            open_title = False; continue
        open_title = False
        if line.startswith(','):
            parts = line.split(',')
            if _is_missing_key_data_row(parts, columns):
                add(number, 'bad-key', ERROR, 'key is missing (expected 4, 6 or 8 digits)')
                continue
            columns = [x.strip(' ') for x in parts[1:]]; header = number; current = None
            seen = set()
            for j, col in enumerate(columns, 1):
                if not col: add(number, 'header', ERROR, 'column %d has no name' % j)
                elif col in seen: add(number, 'header', ERROR, 'column name %s appears twice' % col)
                seen.add(col)
            if first_columns is None: first_columns = columns[:]; first_header = number
            elif columns != first_columns: add(number, 'header-differs', WARNING, 'header differs from the first header on line %d' % first_header)
            continue
        if re.fullmatch(r'Annual Factors:? *(January-December)?', stripped):
            title = True; current = None; open_title = 'January-December' not in stripped; continue
        if i == last and line.startswith('Copyright'): continue
        parts = line.split(','); keypart = parts[0]
        if re.fullmatch(r' *[0-9]+ *', keypart):
            key = keypart.strip(' '); kind = {4:'annual', 6:'monthly', 8:'daily'}.get(len(key))
            if kind is None:
                add(number, 'bad-key', ERROR, 'key %s is not 4, 6 or 8 digits' % key); continue
            if current is None or current.kind != kind:
                current = Table(kind, columns[:], header); tables.append(current)
                if kind == 'annual' and not title: add(number, 'annual-title', WARNING, "annual rows start without an 'Annual Factors' title")
                title = False
            raw = [v.strip(' ') for v in parts[1:]]; values = []
            if len(raw) != len(columns):
                add(number, 'row-length', ERROR, 'row has %s; the header has %s' % (plural(len(raw), 'value'), plural(len(columns), 'column')))
                values = [None] * len(columns)
            else:
                for j, value in enumerate(raw):
                    name = columns[j] or 'column %d' % (j+1); parsed = None
                    if not re.fullmatch(r'-?[0-9]{1,9}(\.[0-9]{1,9})?', value):
                        add(number, 'not-a-number', ERROR, "%s value '%s' is not a plain number (up to 9 digits on each side of the point)" % (name, value))
                    else:
                        parsed = Decimal(value)
                        if parsed in (Decimal('-99.99'), Decimal('-999')):
                            add(number, 'missing-code', WARNING, '%s value %s is a missing-data code, not a return' % (name, value)); parsed = None
                        else:
                            if not re.fullmatch(r'-?[0-9]+\.[0-9]{2}', value): add(number, 'format', WARNING, '%s value %s does not have exactly two decimals' % (name, value))
                            if parsed <= -100: add(number, 'too-low', ERROR, '%s value %s is -100 or less' % (name, value)); parsed = None
                    values.append(parsed)
            current.rows.append(Row(key, number, raw, values)); continue
        if _is_malformed_data_row(parts, columns):
            bad = keypart.strip(' ')
            message = 'key is missing (expected 4, 6 or 8 digits)' if not bad else 'key %s is not 4, 6 or 8 digits' % bad
            add(number, 'bad-key', ERROR, message); continue
        add(number, 'stray-line', WARNING, 'line is not a header, a data row, an annual title or a Copyright line')
    if not tables: add(0, 'tables', INFO, 'no data rows')
    for table in tables:
        add(0, 'tables', INFO, '%s table: %s, %s to %s (header line %d)' % (table.kind, plural(len(table.rows), 'row'), table.rows[0].key, table.rows[-1].key, table.header))
    seen_by_kind = {'annual': {}, 'monthly': {}, 'daily': {}}
    for table in tables:
        seen = {}; kind_seen = seen_by_kind[table.kind]; largest = None; saturdays = []
        for row in table.rows:
            key = row.key; day = None
            if table.kind == 'monthly' and not 1 <= int(key[4:]) <= 12:
                add(row.line, 'bad-key', ERROR, 'key %s is not a real month (YYYYMM)' % key); continue
            if table.kind == 'daily':
                try: day = date(int(key[:4]), int(key[4:6]), int(key[6:]))
                except ValueError:
                    add(row.line, 'bad-key', ERROR, 'key %s is not a real date (YYYYMMDD)' % key); continue
            row.valid = True
            if key in kind_seen:
                add(row.line, 'duplicate-key', ERROR, 'key %s appears again (first on line %d)' % (key, kind_seen[key].line))
            else:
                row.first = True; kind_seen[key] = row
            if key in seen:
                continue
            seen[key] = row
            if day and day.weekday() == 5: saturdays.append(day)
            if day and day.weekday() == 6: add(row.line, 'sunday', WARNING, 'key %s is a Sunday' % key)
            if largest is not None and key < largest: add(row.line, 'order', ERROR, 'key %s comes after %s; keys must increase' % (key, largest))
            if largest is None or key > largest: largest = key
        keys = sorted(seen)
        if table.kind in ('monthly', 'annual'):
            for low, high in zip(keys, keys[1:]):
                gap = (int(high[:4]) - int(low[:4])) * (12 if table.kind == 'monthly' else 1)
                if table.kind == 'monthly': gap += int(high[4:]) - int(low[4:])
                if gap > 1:
                    unit = 'month' if table.kind == 'monthly' else 'year'
                    add(seen[high].line, unit + '-gap', ERROR, '%s missing between %s and %s' % (plural(gap-1, unit), low, high))
        if table.kind == 'daily':
            message = plural(len(saturdays), 'Saturday date') + ' in the daily table'
            if saturdays: message += ', the last ' + saturdays[-1].isoformat()
            add(0, 'saturdays', INFO, message)
    if last < 0 or not lines[last].startswith('Copyright'): add(0, 'copyright', INFO, 'no Copyright line at the end')
    return result
