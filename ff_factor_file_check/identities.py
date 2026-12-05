from decimal import Decimal, localcontext, ROUND_HALF_UP
from .layout import Finding, INFO, WARNING, plural

def compound(values):
    product = Decimal(1)
    for value in values:
        product *= 1 + value / 100
    return (product - 1) * 100

def show6(value):
    with localcontext() as ctx:
        ctx.rounding = ROUND_HALF_UP
        return format(value, '.6f')

def show3(value):
    with localcontext() as ctx:
        ctx.rounding = ROUND_HALF_UP
        return format(value, '.3f')

def has_columns(*tables):
    return all('RF' in t.columns and 'Mkt-RF' in t.columns for t in tables)

def first_rows(table):
    return {r.key: r for r in table.rows if r.valid and r.first}

def value(table, row, column):
    return row.values[table.columns.index(column)]

def compare(kind, target, sources, target_table, source_table, tolerance, findings, maxima):
    rf = [value(source_table, row, 'RF') for row in sources]
    market = [value(source_table, row, 'Mkt-RF') for row in sources]
    target_rf = value(target_table, target, 'RF'); target_market = value(target_table, target, 'Mkt-RF')
    computed_rf = compound(rf) if all(v is not None for v in rf) else None
    computed_market = (compound([m+r for m, r in zip(market, rf)]) - computed_rf
                       if computed_rf is not None and all(v is not None for v in market) else None)
    compared = False
    for col, stated, computed in [('RF', target_rf, computed_rf), ('Mkt-RF', target_market, computed_market)]:
        if stated is None or computed is None: continue
        compared = True; diff = abs(stated - computed)
        if col not in maxima or diff > maxima[col][0]: maxima[col] = (diff, target.key)
        if diff > Decimal(tolerance):
            raw = target.raw[target_table.columns.index(col)]
            prefix = ('annual' if kind == 'annual' else 'monthly') + ' ' + col + ' for ' + target.key + ' is ' + raw + '; '
            period = 'monthly' if kind == 'annual' else 'daily'
            if col == 'RF':
                count = 'twelve monthly' if kind == 'annual' else '%d daily' % len(sources)
                detail = 'the %s RF values compound to ' % count
            else: detail = 'the compounded %s market return minus the compounded RF is ' % period
            message = prefix + detail + show6(computed) + '; difference ' + show3(diff) + ' is over ' + tolerance
            findings.append(Finding(target.line, kind + ('-rf' if col == 'RF' else '-mkt'), WARNING, message))
    return compared

def max_finding(kind, count, maxima):
    unit = 'year' if kind == 'annual' else 'month'
    if not count: message = '%s identities: no %s could be compared' % (kind, unit)
    else:
        message = '%s identities over %s' % (kind, plural(count, unit))
        for col in ('RF', 'Mkt-RF'):
            if col in maxima:
                diff, key = maxima[col]; message += ', largest %s difference %s (%s)' % (col, show3(diff), key)
    return Finding(0, kind + '-max', INFO, message)

def annual(layout, tolerance):
    if layout.no_header: return []
    monthly = [t for t in layout.tables if t.kind == 'monthly']; yearly = [t for t in layout.tables if t.kind == 'annual']
    if not monthly: return []
    reason = ('more than one monthly table' if len(monthly) > 1 else 'no annual table' if not yearly else
              'more than one annual table' if len(yearly) > 1 else
              'no Mkt-RF and RF columns' if not has_columns(monthly[0], yearly[0]) else None)
    if reason: return [Finding(0, 'identities-skipped', INFO, 'annual identities not checked: ' + reason)]
    m, y = monthly[0], yearly[0]; months = first_rows(m); findings = []; maxima = {}; count = 0
    for row in y.rows:
        if not row.valid or not row.first: continue
        keys = [row.key + '%02d' % n for n in range(1, 13)]
        if all(k in months for k in keys):
            count += compare('annual', row, [months[k] for k in keys], y, m, tolerance, findings, maxima)
    findings.append(max_finding('annual', count, maxima)); return findings

def daily(layout, daily_layout, tolerance):
    if layout.no_header: return []
    monthly = [t for t in layout.tables if t.kind == 'monthly']; days = [t for t in daily_layout.tables if t.kind == 'daily']
    reason = ('the file has no monthly tables' if not monthly else 'the file has several monthly tables' if len(monthly)>1 else
              'the daily file has no daily tables' if not days else 'the daily file has several daily tables' if len(days)>1 else
              'no Mkt-RF and RF columns' if not has_columns(monthly[0], days[0]) else None)
    if reason: return [Finding(0, 'identities-skipped', INFO, 'daily identities not checked: ' + reason)]
    m, d = monthly[0], days[0]; months = first_rows(m); grouped = {}
    for row in d.rows:
        if row.valid and row.first: grouped.setdefault(row.key[:6], []).append(row)
    findings = []; maxima = {}; count = 0
    for key in sorted(months.keys() & grouped.keys()):
        count += compare('daily', months[key], grouped[key], m, d, tolerance, findings, maxima)
    for keys, side in [(sorted(months.keys() - grouped.keys()), 'monthly'), (sorted(grouped.keys() - months.keys()), 'daily')]:
        if keys: findings.append(Finding(0, 'months-unmatched', INFO, '%s only in the %s file, %s to %s' % (plural(len(keys), 'month'), side, keys[0], keys[-1])))
    findings.append(max_finding('daily', count, maxima)); return findings
