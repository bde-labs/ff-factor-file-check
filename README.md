# ff-factor-file-check

Check a saved research-factor CSV for layout, keys, values, and annual identities.

[![Checks](https://github.com/bde-labs/ff-factor-file-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/ff-factor-file-check/actions/workflows/checks.yml) ![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue) ![Zero Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen) ![MIT License](https://img.shields.io/badge/license-MIT-green)

## Quickstart

Run directly with `uvx` or install with `pipx` (Python 3.9+, zero dependencies):

```sh
# Run without installing
uvx --from git+https://github.com/bde-labs/ff-factor-file-check ff-factor-file-check path/to/monthly.csv

# Or install as a CLI command
pipx install git+https://github.com/bde-labs/ff-factor-file-check
ff-factor-file-check path/to/monthly.csv

# Or clone the repository and run on a bundled sample
git clone https://github.com/bde-labs/ff-factor-file-check.git && cd ff-factor-file-check
python3 -B -m ff_factor_file_check samples/monthly_clean.csv
```

The bundled made-up monthly sample exits 0:

```
samples/monthly_clean.csv:0 line-endings info: line endings: LF
samples/monthly_clean.csv:0 database info: database: 200112
samples/monthly_clean.csv:0 tables info: monthly table: 12 rows, 200101 to 200112 (header line 5)
samples/monthly_clean.csv:0 tables info: annual table: 1 row, 2001 to 2001 (header line 20)
samples/monthly_clean.csv:0 annual-max info: annual identities over 1 year, largest RF difference 0.000 (2001), largest Mkt-RF difference 0.003 (2001)
samples/monthly_clean.csv: errors 0, warnings 0, info 5
not checked: whether the data are right, SMB, HML, RMW, CMA and Mom annual definitions, other library files
```

An offline checker for a saved research-factor CSV file in the layout of a public academic factor data library.

Engineering demo. The sample files hold made-up numbers only. This is not investment advice. A clean result does not mean the data are right.

## Use

    python3 -B -m ff_factor_file_check [--daily FILE] [--tol-annual X] [--tol-daily X] FILE...

Download your own copy of a file from the library page and follow the page's terms. The tool never connects to the network and writes no files. Python 3.9 or later, standard library only.

`--daily FILE` compares one monthly FILE with a daily file. `--tol-annual` (default 0.06) and `--tol-daily` (default 0.5) set the tolerances in percentage points.

## What it checks

- Layout: line endings, the CRSP database named in the preamble, header lines, row lengths, the annual title (on one line or two), the Copyright line at the end.
- Keys: YYYYMM months with no gap, YYYY years with no gap, YYYYMMDD real dates in order, no repeated key. Saturday dates are counted, not refused (early daily rows fall on Saturdays). Sunday dates are a warning.
- Values: two decimals, the missing-data codes -99.99 and -999, values of -100 or less, and values that are not plain numbers (at most 9 digits on each side of the point).
- Identities: the annual RF and Mkt-RF against the compounded monthly values, and (with `--daily`) the monthly RF and Mkt-RF against the compounded daily values. Other columns are not tested.

The tolerances are rounding margins measured on one release of the library files. The library does not publish them.

## Output

One line per finding, `<file>:<line> <check-id> <severity>: <message>`, where line 0 means the whole file. Then `<file>: errors N, warnings N, info N`, and at the end one `not checked:` line.

Exit 0: no error. Exit 1: at least one error. Exit 2: a file could not be checked, or the command line is wrong.

## Not checked

Whether the data are right; how the annual SMB, HML, RMW, CMA and Mom values are built; other library files.

## Contributing

Bug reports and sanitized fixtures are welcome. Open an [issue](https://github.com/bde-labs/ff-factor-file-check/issues) or start a [discussion](https://github.com/bde-labs/ff-factor-file-check/discussions). Run `bash check` from the repository root to verify all tests offline.
