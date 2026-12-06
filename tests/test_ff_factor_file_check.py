import io
import os
import unittest
from decimal import Decimal
from typing import List, Optional

from ff_factor_file_check import cli, layout, reader
from ff_factor_file_check.identities import compound, show6

HERE = os.path.dirname(os.path.abspath(__file__))
SAMPLES = os.path.join(os.path.dirname(HERE), "samples")

MKT = "1.00 -2.00 3.00 0.50 -1.50 2.50 0.00 -3.00 4.00 1.00 -0.50 2.00".split()
SMB = "0.20 -0.10 0.30 0.00 0.10 -0.20 0.40 0.10 -0.30 0.20 0.00 0.10".split()
HML = "-0.50 0.40 0.10 0.20 -0.30 0.00 0.30 -0.20 0.10 0.40 -0.10 0.20".split()


def clean_lines() -> List[str]:
    lines = [
        "This file was created using the 200112 CRSP database.",
        "The numbers in this file are made up for tests.",
        "The annual RF is compounded from the monthly RF.",
        "",
        ",Mkt-RF,SMB,HML,RF",
    ]
    for i in range(12):
        lines.append("2001%02d,%7s,%7s,%7s,%7s" % (i + 1, MKT[i], SMB[i], HML[i], "0.30"))
    lines += ["", " Annual Factors: January-December ", ",Mkt-RF,SMB,HML,RF",
              "  2001,   7.20,   0.80,   0.60,   3.66", "", "Copyright 2001 Example"]
    return lines


def build(lines: List[str], ending: str = "\r\n") -> bytes:
    return (ending.join(lines) + ending).encode("latin-1")


def month_line(key: str) -> int:
    """1-based line number of a monthly row in clean_lines()."""
    return 5 + int(key[4:])


def daily_lines(rows: List[str]) -> List[str]:
    return ["This file was created by using the 200112 CRSP database.", "", ",Mkt-RF,SMB,HML,RF"] + rows + [
        "", "Copyright 2001 Example"]


def findings(data: bytes, daily: Optional[bytes] = None, tol_annual: str = "0.06",
             tol_daily: str = "0.5") -> List[layout.Finding]:
    return cli.check_bytes(data, "f.csv", tol_annual, daily, tol_daily).findings


def checks(found: List[layout.Finding], severity: Optional[str] = None) -> List[str]:
    return [f.check for f in found if severity is None or f.severity == severity]


def above_info(found: List[layout.Finding]) -> List[layout.Finding]:
    return [f for f in found if f.severity != layout.INFO]


def replace(lines: List[str], old: str, new: str) -> List[str]:
    out = [new if line == old else line for line in lines]
    assert out != lines, old
    return out


def run(argv: List[str]):
    out, err = io.StringIO(), io.StringIO()
    code = cli.main(argv, out, err)
    return code, out.getvalue(), err.getvalue()


def sample(name: str) -> str:
    return os.path.join(SAMPLES, name)


class ReaderTests(unittest.TestCase):
    def assertRefused(self, data: bytes, message: str) -> None:
        with self.assertRaises(reader.InputError) as caught:
            reader.read(data)
        self.assertEqual(str(caught.exception), message)

    def test_empty_file_refused(self):
        self.assertRefused(b"", "empty file")

    def test_too_large_refused(self):
        self.assertRefused(b"a" * (reader.MAX_BYTES + 1), "larger than 16777216 bytes")

    def test_nul_byte_refused(self):
        self.assertRefused(b",RF\r\n200101,\x000.30\r\n", "NUL byte at offset 12")

    def test_control_bytes_refused(self):
        self.assertRefused(b",RF\x01\r\n", "control byte 0x01 at offset 3")
        self.assertRefused(b",RF\x7f\r\n", "control byte 0x7f at offset 3")
        self.assertRefused(b",RF\x85\r\n", "control byte 0x85 at offset 3")

    def test_lone_cr_refused(self):
        self.assertRefused(b",RF\r200101,0.30\r\n", "CR not followed by LF at offset 3")
        self.assertRefused(b",RF\r\n200101,0.30\r", "CR not followed by LF at offset 16")

    def test_latin1_and_tab_accepted(self):
        text = reader.read(b"Caf\xe9\tnote\r\n,RF\r\n200101,0.30")
        self.assertEqual(text.lines, ["Café\tnote", ",RF", "200101,0.30"])
        self.assertEqual((text.crlf, text.lf), (2, 0))


class LayoutTests(unittest.TestCase):
    def test_clean_monthly_file(self):
        report = cli.check_bytes(build(clean_lines()), "clean.csv")
        self.assertEqual(cli.render(report), (
            "clean.csv:0 line-endings info: line endings: CRLF\n"
            "clean.csv:0 database info: database: 200112\n"
            "clean.csv:0 tables info: monthly table: 12 rows, 200101 to 200112 (header line 5)\n"
            "clean.csv:0 tables info: annual table: 1 row, 2001 to 2001 (header line 20)\n"
            "clean.csv:0 annual-max info: annual identities over 1 year, largest RF difference 0.000 (2001), "
            "largest Mkt-RF difference 0.003 (2001)\n"
            "clean.csv: errors 0, warnings 0, info 5\n"))

    def test_lf_line_endings(self):
        found = findings(build(clean_lines(), "\n"))
        self.assertIn(layout.Finding(0, "line-endings", "info", "line endings: LF"), found)
        self.assertEqual(above_info(found), [])

    def test_mixed_line_endings(self):
        data = build(clean_lines()).replace(b"200103,", b"200103,", 1)
        data = data.replace(b"\r\n200104,", b"\n200104,")
        found = findings(data)
        self.assertIn(layout.Finding(0, "line-endings", "info", "line endings: mixed (22 CRLF, 1 LF)"), found)

    def test_database_by_using_form(self):
        lines = replace(clean_lines(), "This file was created using the 200112 CRSP database.",
                        "This file was created by using the 202609 CRSP database.")
        self.assertIn(layout.Finding(0, "database", "info", "database: 202609"), findings(build(lines)))

    def test_database_none(self):
        lines = replace(clean_lines(), "This file was created using the 200112 CRSP database.", "Made-up file.")
        self.assertIn(layout.Finding(0, "database", "info", "database: none"), findings(build(lines)))

    def test_missing_note(self):
        lines = clean_lines()
        lines.insert(3, "Missing data are indicated by -99.99 or -999.")
        found = findings(build(lines))
        self.assertIn(layout.Finding(0, "missing-note", "info",
                                     "the preamble says missing data are -99.99 or -999"), found)
        self.assertNotIn("missing-note", checks(findings(build(clean_lines()))))

    def test_no_header(self):
        found = findings(build(["Made-up file.", "200101,   0.30"]))
        self.assertEqual(found, [
            layout.Finding(0, "line-endings", "info", "line endings: CRLF"),
            layout.Finding(0, "database", "info", "database: none"),
            layout.Finding(0, "no-header", "error", "no header line (a line starting with a comma)"),
        ])

    def test_header_empty_and_duplicate_names(self):
        found = findings(build([",Mkt-RF,,RF,RF", "200101,1.00,0.10,0.30,0.30"]))
        self.assertIn(layout.Finding(1, "header", "error", "column 2 has no name"), found)
        self.assertIn(layout.Finding(1, "header", "error", "column name RF appears twice"), found)

    def test_header_differs(self):
        lines = clean_lines()
        lines[19] = ",Mkt-RF,SMB,HML,RF,Extra"
        lines[20] = "  2001,   7.20,   0.80,   0.60,   3.66,   0.00"
        found = findings(build(lines))
        self.assertIn(layout.Finding(20, "header-differs", "warning",
                                     "header differs from the first header on line 5"), found)

    def test_row_length(self):
        lines = replace(clean_lines(), "200104,   0.50,   0.00,   0.20,   0.30", "200104,   0.50,   0.00,   0.20")
        found = findings(build(lines))
        self.assertIn(layout.Finding(9, "row-length", "error", "row has 3 values; the header has 4 columns"), found)
        self.assertIn(layout.Finding(0, "annual-max", "info", "annual identities: no year could be compared"),
                      found)

    def test_bad_key_length(self):
        lines = clean_lines()
        lines.insert(17, "20011,   0.10,   0.10,   0.10,   0.30")
        found = findings(build(lines))
        self.assertIn(layout.Finding(18, "bad-key", "error", "key 20011 is not 4, 6 or 8 digits"), found)
        self.assertEqual(checks(above_info(found)), ["bad-key"])

    def test_malformed_key_on_data_shaped_row(self):
        for bad_row, bad_key in (
            ("2001O1,1.00,0.30", "2001O1"),
            ("2001-01,1.00,0.30", "2001-01"),
            ("2001 01,1.00,0.30", "2001 01"),
            ("2001\t01,1.00,0.30", "2001\t01"),
            ("BADKEY,1.00,0.30", "BADKEY"),
        ):
            found = findings(build([",Mkt-RF,RF", bad_row]))
            self.assertIn(layout.Finding(2, "bad-key", "error", "key %s is not 4, 6 or 8 digits" % bad_key), found)
            self.assertEqual(checks(above_info(found)), ["bad-key"])
        # Free-form notes with commas remain stray-line warnings.
        found_note = findings(build([",Mkt-RF,RF", "200101,1.00,0.30", "Note: values, in percent, rounded"]))
        self.assertEqual(checks(above_info(found_note)), ["stray-line"])

    def test_truncated_numeric_key_row_without_comma(self):
        found = findings(build([",Mkt-RF,RF", "200101,1.00,0.30", "200102"]))
        self.assertIn(layout.Finding(3, "row-length", "error", "row has 0 values; the header has 2 columns"), found)
        self.assertEqual(checks(above_info(found)), ["row-length"])
        # Trailing spaces and bare bad-length keys are handled consistently too.
        found_bad = findings(build([",Mkt-RF,RF", "200101,1.00,0.30", "  20011  "]))
        self.assertIn(layout.Finding(3, "bad-key", "error", "key 20011 is not 4, 6 or 8 digits"), found_bad)
        self.assertEqual(checks(above_info(found_bad)), ["bad-key"])

    def test_missing_key_data_row_not_treated_as_header(self):
        found = findings(build([",Mkt-RF,RF", "200101,1.00,0.30", ",1.00,0.30", "200103,1.00,0.30"]))
        self.assertIn(layout.Finding(3, "bad-key", "error", "key is missing (expected 4, 6 or 8 digits)"), found)
        self.assertIn(layout.Finding(4, "month-gap", "error", "1 month missing between 200101 and 200103"), found)
        self.assertEqual(checks(above_info(found)), ["bad-key", "month-gap"])
        self.assertEqual(checks(found).count("tables"), 1)
        # Missing key with leading spaces, wrong length, or mixed integer/invalid cells also triggers bad-key.
        for bad_row in ("   ,1.00,0.30", ",1.00", ",1.00,abc", ",1,2", ",1,abc", "   ,1,abc", ",abc,1", ",1,abc,0.30"):
            found_row = findings(build([",Mkt-RF,RF", "200101,1.00,0.30", bad_row]))
            self.assertIn(layout.Finding(3, "bad-key", "error", "key is missing (expected 4, 6 or 8 digits)"),
                          found_row, bad_row)
            self.assertEqual(checks(above_info(found_row)), ["bad-key"], bad_row)
        # Missing-key row with integer + invalid cell does not split the table or skip identity checks.
        found_mid = findings(build([",Mkt-RF,RF", "200101,1.00,0.30", ",1,abc", "200103,1.00,0.30"]))
        self.assertIn(layout.Finding(3, "bad-key", "error", "key is missing (expected 4, 6 or 8 digits)"), found_mid)
        self.assertIn(layout.Finding(4, "month-gap", "error", "1 month missing between 200101 and 200103"), found_mid)
        self.assertEqual(checks(above_info(found_mid)), ["bad-key", "month-gap"])
        self.assertEqual(checks(found_mid).count("tables"), 1)
        # A numeric-only comma row with no header in the file triggers no-header rather than acting as header.
        found_no_hdr = findings(build([",1.00,0.30", "200102,1.00,0.30"]))
        self.assertEqual(checks(above_info(found_no_hdr)), ["no-header"])

    def test_stray_line(self):
        lines = clean_lines()
        lines.insert(10, "a note inside the table")
        found = findings(build(lines))
        self.assertIn(layout.Finding(11, "stray-line", "warning",
                                     "line is not a header, a data row, an annual title or a Copyright line"), found)
        self.assertEqual(checks(above_info(found)), ["stray-line"])

    def test_title_forms(self):
        for title in (["Annual Factors:", "January-December "], ["Annual Factors"], ["  Annual Factors:  "]):
            lines = clean_lines()
            lines[18:19] = title
            found = findings(build(lines))
            self.assertEqual(above_info(found), [], title)
            self.assertEqual(checks(found).count("tables"), 2, title)

    def test_january_december_alone_is_stray(self):
        lines = replace(clean_lines(), " Annual Factors: January-December ", "January-December")
        found = findings(build(lines))
        self.assertEqual(checks(above_info(found)), ["stray-line", "annual-title"])

    def test_annual_rows_without_title(self):
        lines = clean_lines()
        del lines[18]
        found = findings(build(lines))
        self.assertIn(layout.Finding(20, "annual-title", "warning",
                                     "annual rows start without an 'Annual Factors' title"), found)

    def test_copyright_not_last_is_stray(self):
        lines = clean_lines()
        lines.insert(10, "Copyright 2001 Example")
        found = findings(build(lines))
        self.assertEqual(checks(above_info(found)), ["stray-line"])
        self.assertEqual(checks(found).count("tables"), 2)

    def test_line_endings_none(self):
        found = findings(b",RF")
        self.assertIn(layout.Finding(0, "line-endings", "info", "line endings: none"), found)

    def test_blank_line_inside_split_title(self):
        lines = clean_lines()
        lines[18:19] = ["Annual Factors:", "", "January-December"]
        self.assertEqual(above_info(findings(build(lines))), [])

    def test_no_copyright(self):
        lines = clean_lines()[:-1]
        found = findings(build(lines))
        self.assertIn(layout.Finding(0, "copyright", "info", "no Copyright line at the end"), found)
        self.assertEqual(above_info(found), [])

    def test_no_data_rows(self):
        found = findings(build([",Mkt-RF,RF", "", "Copyright 2001 Example"]))
        self.assertIn(layout.Finding(0, "tables", "info", "no data rows"), found)
        self.assertEqual(above_info(found), [])


class SequenceTests(unittest.TestCase):
    def test_month_gap(self):
        lines = [line for line in clean_lines() if not line.startswith("200106,")]
        found = findings(build(lines))
        self.assertIn(layout.Finding(11, "month-gap", "error", "1 month missing between 200105 and 200107"), found)
        self.assertIn(layout.Finding(0, "annual-max", "info", "annual identities: no year could be compared"),
                      found)

    def test_month_gap_plural(self):
        lines = [line for line in clean_lines() if line[:6] not in ("200105", "200106")]
        self.assertIn(layout.Finding(10, "month-gap", "error", "2 months missing between 200104 and 200107"),
                      findings(build(lines)))

    def test_duplicate_month(self):
        lines = clean_lines()
        lines.insert(10, lines[9])
        found = findings(build(lines))
        self.assertIn(layout.Finding(11, "duplicate-key", "error", "key 200105 appears again (first on line 10)"),
                      found)
        self.assertEqual(checks(above_info(found)), ["duplicate-key"])

    def test_duplicate_key_across_repeated_headers(self):
        found = findings(build([",Mkt-RF,RF", "200101,1.00,0.30", ",Mkt-RF,RF", "200101,2.00,0.30"]))
        self.assertIn(layout.Finding(4, "duplicate-key", "error", "key 200101 appears again (first on line 2)"), found)
        self.assertEqual(checks(above_info(found)), ["duplicate-key"])
        found_daily = findings(build([",Mkt-RF,RF", "20010102,1.00,0.01", ",Mkt-RF,RF", "20010102,2.00,0.01"]))
        self.assertIn(layout.Finding(4, "duplicate-key", "error", "key 20010102 appears again (first on line 2)"),
                      found_daily)
        # Cross-table duplicate retains per-table sequence bookkeeping for gaps and ordering.
        found_gap = findings(build([",Mkt-RF,RF", "200101,1.00,0.30", ",Mkt-RF,RF", "200101,2.00,0.30", "200103,1.00,0.30"]))
        self.assertEqual(checks(above_info(found_gap)), ["duplicate-key", "month-gap"])
        self.assertIn(layout.Finding(5, "month-gap", "error", "1 month missing between 200101 and 200103"), found_gap)
        found_order = findings(build([",Mkt-RF,RF", "200103,1.00,0.30", ",Mkt-RF,RF", "200103,2.00,0.30", "200101,1.00,0.30"]))
        self.assertIn("duplicate-key", checks(above_info(found_order)))
        self.assertIn("order", checks(above_info(found_order)))
        self.assertIn(layout.Finding(5, "order", "error", "key 200101 comes after 200103; keys must increase"), found_order)

    def test_bad_month(self):
        lines = clean_lines()
        lines.insert(17, "200113,   0.10,   0.10,   0.10,   0.30")
        found = findings(build(lines))
        self.assertIn(layout.Finding(18, "bad-key", "error", "key 200113 is not a real month (YYYYMM)"), found)

    def test_order(self):
        lines = clean_lines()
        lines[6], lines[7] = lines[7], lines[6]
        found = findings(build(lines))
        self.assertIn(layout.Finding(8, "order", "error", "key 200102 comes after 200103; keys must increase"),
                      found)

    def test_no_false_gap_after_order(self):
        lines = clean_lines()
        lines[6], lines[7] = lines[7], lines[6]
        found = findings(build(lines))
        self.assertEqual(checks(above_info(found)), ["order"])

    def test_year_gap(self):
        lines = clean_lines()
        lines.insert(21, "  2003,   1.00,   0.10,   0.10,   1.00")
        found = findings(build(lines))
        self.assertIn(layout.Finding(22, "year-gap", "error", "1 year missing between 2001 and 2003"), found)

    def test_daily_bad_date(self):
        found = findings(build(daily_lines(["20010230,   0.10,   0.10,   0.10,   0.01"])))
        self.assertIn(layout.Finding(4, "bad-key", "error", "key 20010230 is not a real date (YYYYMMDD)"), found)

    def test_daily_saturday_counted(self):
        rows = ["%s,   0.10,   0.10,   0.10,   0.01" % key for key in ("20010106", "20010108", "20010109")]
        found = findings(build(daily_lines(rows)))
        self.assertIn(layout.Finding(0, "saturdays", "info",
                                     "1 Saturday date in the daily table, the last 2001-01-06"), found)
        self.assertEqual(above_info(found), [])

    def test_daily_no_saturday(self):
        found = findings(build(daily_lines(["20010108,   0.10,   0.10,   0.10,   0.01"])))
        self.assertIn(layout.Finding(0, "saturdays", "info", "0 Saturday dates in the daily table"), found)
        self.assertNotIn("identities-skipped", checks(found))

    def test_daily_sunday(self):
        found = findings(build(daily_lines(["20010107,   0.10,   0.10,   0.10,   0.01"])))
        self.assertIn(layout.Finding(4, "sunday", "warning", "key 20010107 is a Sunday"), found)

    def test_duplicate_sunday_warned_once(self):
        row = "20010107,   0.10,   0.10,   0.10,   0.01"
        found = findings(build(daily_lines([row, row])))
        self.assertEqual(checks(above_info(found)), ["sunday", "duplicate-key"])


class ValueTests(unittest.TestCase):
    def one(self, value: str, column: str = "HML") -> List[layout.Finding]:
        if column == "HML":
            row = "200104,   0.50,   0.00,%7s,   0.30" % value
        else:
            row = "200104,%7s,   0.00,   0.20,   0.30" % value
        return findings(build(replace(clean_lines(), "200104,   0.50,   0.00,   0.20,   0.30", row)))

    def test_missing_code_99_99(self):
        found = self.one("-99.99")
        self.assertIn(layout.Finding(9, "missing-code", "warning",
                                     "HML value -99.99 is a missing-data code, not a return"), found)
        self.assertEqual(checks(above_info(found)), ["missing-code"])

    def test_missing_code_999(self):
        found = self.one("-999")
        self.assertIn(layout.Finding(9, "missing-code", "warning",
                                     "HML value -999 is a missing-data code, not a return"), found)
        self.assertEqual(checks(above_info(found)), ["missing-code"])

    def test_missing_code_skips_market_identity_only(self):
        found = self.one("-99.99", column="Mkt-RF")
        self.assertIn(layout.Finding(0, "annual-max", "info",
                                     "annual identities over 1 year, largest RF difference 0.000 (2001)"), found)

    def test_too_low(self):
        found = self.one("-100.50")
        self.assertIn(layout.Finding(9, "too-low", "error", "HML value -100.50 is -100 or less"), found)
        self.assertIn(layout.Finding(9, "too-low", "error", "HML value -100.00 is -100 or less"),
                      self.one("-100.00"))
        self.assertEqual(checks(above_info(self.one("-99.98"))), [])

    def test_format(self):
        found = self.one("1.5")
        self.assertIn(layout.Finding(9, "format", "warning", "HML value 1.5 does not have exactly two decimals"),
                      found)
        self.assertEqual(checks(above_info(self.one("2"))), ["format"])

    def test_not_a_number(self):
        for text in ("abc", "", "1e3", "+1.00", ".50", "1,0", "1234567890.00", "1.0000000001"):
            found = self.one(text)
            if text == "1,0":
                self.assertEqual(checks(above_info(found)), ["row-length"], text)
                continue
            self.assertIn(layout.Finding(9, "not-a-number", "error", "HML value '%s' is not a plain number "
                                         "(up to 9 digits on each side of the point)" % text), found)
            self.assertEqual(checks(above_info(found)), ["not-a-number"], text)


    def test_nine_digits_accepted(self):
        self.assertEqual(checks(above_info(self.one("123456789.00"))), [])
        self.assertEqual(checks(above_info(self.one("1.123456789"))), ["format"])

    def test_empty_column_name_in_value_message(self):
        found = findings(build([",Mkt-RF,", "200101,   1.00,    abc"]))
        self.assertIn(layout.Finding(2, "not-a-number", "error", "column 2 value 'abc' is not a plain number "
                                     "(up to 9 digits on each side of the point)"), found)

    def test_huge_values_do_not_crash(self):
        lines = clean_lines()
        for i in range(12):
            lines[5 + i] = "2001%02d,%s,   0.10,   0.10,%s" % (i + 1, "999999999.99", "999999999.99")
        found = findings(build(lines))
        self.assertEqual(checks(above_info(found)), ["annual-rf", "annual-mkt"])
        self.assertTrue(above_info(found)[0].message.startswith(
            "annual RF for 2001 is 3.66; the twelve monthly RF values compound to 1000001199880659868226534054"))
        daily = daily_lines(["20010102,999999999.99,   0.10,   0.10,999999999.99"])
        found = findings(short_monthly(), daily=build(daily))
        self.assertEqual(checks(above_info(found)), ["daily-rf", "daily-mkt"])


class AnnualIdentityTests(unittest.TestCase):
    def annual(self, row: str, tol: str = "0.06") -> List[layout.Finding]:
        return findings(build(replace(clean_lines(), "  2001,   7.20,   0.80,   0.60,   3.66", row)), tol_annual=tol)

    def test_compounded_values(self):
        self.assertEqual(show6(compound([Decimal("0.30")] * 12)), "3.659998")
        market = compound([Decimal(m) + Decimal("0.30") for m in MKT]) - compound([Decimal("0.30")] * 12)
        self.assertEqual(show6(market), "7.203245")

    def test_annual_rf_within(self):
        self.assertEqual(above_info(self.annual("  2001,   7.20,   0.80,   0.60,   3.71")), [])

    def test_annual_rf_over(self):
        found = self.annual("  2001,   7.20,   0.80,   0.60,   3.73")
        self.assertEqual(above_info(found), [layout.Finding(
            21, "annual-rf", "warning",
            "annual RF for 2001 is 3.73; the twelve monthly RF values compound to 3.659998; "
            "difference 0.070 is over 0.06")])

    def test_annual_mkt_within(self):
        self.assertEqual(above_info(self.annual("  2001,   7.25,   0.80,   0.60,   3.66")), [])

    def test_annual_mkt_over(self):
        found = self.annual("  2001,   7.27,   0.80,   0.60,   3.66")
        self.assertEqual(above_info(found), [layout.Finding(
            21, "annual-mkt", "warning",
            "annual Mkt-RF for 2001 is 7.27; the compounded monthly market return minus the compounded RF is "
            "7.203245; difference 0.067 is over 0.06")])

    def test_tolerance_is_inclusive(self):
        self.assertEqual(above_info(self.annual("  2001,   7.20,   0.80,   0.60,   3.73", tol="0.070002")), [])
        self.assertEqual(checks(above_info(self.annual("  2001,   7.20,   0.80,   0.60,   3.73", tol="0.07"))),
                         ["annual-rf"])

    def test_incomplete_year_skipped(self):
        lines = clean_lines()
        for month in range(1, 11):
            lines.insert(17 + month - 1, "2002%02d,   1.00,   0.10,   0.10,   0.30" % month)
        found = findings(build(lines))
        self.assertEqual(above_info(found), [])
        lines.insert(32, "  2002,  10.00,   1.00,   1.00,   3.00")
        found = findings(build(lines))
        self.assertEqual(above_info(found), [])
        self.assertIn(layout.Finding(0, "annual-max", "info",
                                     "annual identities over 1 year, largest RF difference 0.000 (2001), "
                                     "largest Mkt-RF difference 0.003 (2001)"), found)

    def test_skipped_without_rf_columns(self):
        lines = [",Mom", "200101,   1.00", "", "Annual Factors:", "January-December ", ",Mom", "  2001,   1.00"]
        found = findings(build(lines))
        self.assertIn(layout.Finding(0, "identities-skipped", "info",
                                     "annual identities not checked: no Mkt-RF and RF columns"), found)

    def test_skipped_without_annual_table(self):
        found = findings(build(clean_lines()[:17]))
        self.assertIn(layout.Finding(0, "identities-skipped", "info",
                                     "annual identities not checked: no annual table"), found)

    def test_skipped_with_two_annual_tables(self):
        lines = clean_lines()
        lines[21:21] = ["", " Annual Factors: January-December ", ",Mkt-RF,SMB,HML,RF",
                        "  2002,   7.20,   0.80,   0.60,   3.66"]
        found = findings(build(lines))
        self.assertIn(layout.Finding(0, "identities-skipped", "info",
                                     "annual identities not checked: more than one annual table"), found)

    def test_skipped_with_two_monthly_tables(self):
        lines = clean_lines()
        lines[17:17] = ["", ",Mkt-RF,SMB,HML,RF", "200101,   1.00,   0.20,  -0.50,   0.30"]
        found = findings(build(lines))
        self.assertIn(layout.Finding(0, "identities-skipped", "info",
                                     "annual identities not checked: more than one monthly table"), found)


DAILY = daily_lines(["20010102,   1.00,   0.10,   0.10,   0.01",
                     "20010103,  -0.50,   0.10,   0.10,   0.01",
                     "20010104,   0.25,   0.10,   0.10,   0.01"])


def short_monthly(mkt: str = "0.75", rf: str = "0.03") -> bytes:
    return build([",Mkt-RF,SMB,HML,RF", "200101,%7s,   0.10,   0.10,%7s" % (mkt, rf),
                  "200102,   1.00,   0.10,   0.10,   0.03", "", "Copyright 2001 Example"])


class DailyIdentityTests(unittest.TestCase):
    def test_daily_compound_values(self):
        rf = compound([Decimal("0.01")] * 3)
        market = compound([Decimal("1.01"), Decimal("-0.49"), Decimal("0.26")]) - rf
        self.assertEqual((show6(rf), show6(market)), ("0.030003", "0.746387"))

    def test_daily_within(self):
        found = findings(short_monthly(), daily=build(DAILY))
        self.assertEqual(above_info(found), [])
        self.assertIn(layout.Finding(0, "daily-max", "info",
                                     "daily identities over 1 month, largest RF difference 0.000 (200101), "
                                     "largest Mkt-RF difference 0.004 (200101)"), found)

    def test_daily_mkt_over(self):
        found = findings(short_monthly(mkt="1.40"), daily=build(DAILY))
        self.assertEqual(above_info(found), [layout.Finding(
            2, "daily-mkt", "warning",
            "monthly Mkt-RF for 200101 is 1.40; the compounded daily market return minus the compounded RF is "
            "0.746387; difference 0.654 is over 0.5")])

    def test_daily_rf_over(self):
        found = findings(short_monthly(rf="0.60"), daily=build(DAILY), tol_daily="0.5")
        self.assertEqual(checks(above_info(found)), ["daily-rf"])
        self.assertEqual(above_info(found)[0].message,
                         "monthly RF for 200101 is 0.60; the 3 daily RF values compound to 0.030003; "
                         "difference 0.570 is over 0.5")

    def test_months_unmatched(self):
        daily = DAILY[:6] + ["20010201,   0.10,   0.10,   0.10,   0.01", "20010301,   0.10,   0.10,   0.10,   0.01"]
        found = findings(build([",Mkt-RF,SMB,HML,RF", "200101,   0.75,   0.10,   0.10,   0.03",
                                "200104,   0.10,   0.10,   0.10,   0.03"]), daily=build(daily))
        self.assertIn(layout.Finding(0, "months-unmatched", "info", "1 month only in the monthly file, "
                                     "200104 to 200104"), found)
        self.assertIn(layout.Finding(0, "months-unmatched", "info", "2 months only in the daily file, "
                                     "200102 to 200103"), found)

    def test_daily_skipped_reasons(self):
        two_daily = DAILY[:6] + ["", ",Mkt-RF,SMB,HML,RF", "20010105,   0.10,   0.10,   0.10,   0.01"]
        two_monthly = build([",Mkt-RF,SMB,HML,RF", "200101,   0.75,   0.10,   0.10,   0.03", "",
                             ",Mkt-RF,SMB,HML,RF", "200102,   0.75,   0.10,   0.10,   0.03"])
        cases = [
            (build(daily_lines(["20010102,   0.10,   0.10,   0.10,   0.01"])), build(DAILY),
             "the file has no monthly tables"),
            (two_monthly, build(DAILY), "the file has several monthly tables"),
            (short_monthly(), build(two_daily), "the daily file has several daily tables"),
            (short_monthly(), build([",Mom", "20010102,   0.10"]), "no Mkt-RF and RF columns"),
        ]
        for monthly, daily, reason in cases:
            self.assertIn(layout.Finding(0, "identities-skipped", "info", "daily identities not checked: " + reason),
                          findings(monthly, daily=daily), reason)

    def test_daily_skipped_without_daily_table(self):
        found = findings(short_monthly(), daily=build(clean_lines()))
        self.assertIn(layout.Finding(0, "identities-skipped", "info",
                                     "daily identities not checked: the daily file has no daily tables"), found)


class CliTests(unittest.TestCase):
    def expected(self, name: str) -> str:
        with open(sample(name), encoding="utf-8") as handle:
            return handle.read()

    def test_clean_sample_exit_0(self):
        code, out, err = run([sample("monthly_clean.csv")])
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(out, self.expected("monthly_clean.expected").replace("samples/", SAMPLES + "/"))

    def test_daily_sample(self):
        code, out, err = run(["--daily", sample("daily_short.csv"), sample("monthly_short.csv")])
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(out, self.expected("daily_pair.expected").replace("samples/", SAMPLES + "/"))

    def test_error_sample_exit_1(self):
        code, out, err = run([sample("monthly_errors.csv")])
        self.assertEqual((code, err), (1, ""))
        self.assertEqual(out, self.expected("monthly_errors.expected").replace("samples/", SAMPLES + "/"))

    def test_tolerance_option(self):
        code, out, _ = run(["--tol-annual", "0.5", sample("monthly_errors.csv")])
        self.assertEqual(code, 1)
        self.assertNotIn("annual-rf", out)

    def test_missing_file_exit_2(self):
        missing = sample("no-such-file.csv")
        code, out, err = run([missing])
        self.assertEqual((code, out), (2, ""))
        self.assertEqual(err, "error: %s: cannot read the file\n" % missing)

    def test_empty_file_exit_2(self):
        code, out, err = run([sample("empty.csv")])
        self.assertEqual((code, out), (2, ""))
        self.assertEqual(err, "error: %s: empty file\n" % sample("empty.csv"))

    def test_exit_2_wins_over_1(self):
        code, out, err = run([sample("monthly_errors.csv"), sample("empty.csv")])
        self.assertEqual(code, 2)
        self.assertIn("errors 2", out)
        self.assertTrue(out.endswith(cli.FOOTER + "\n"))

    def test_daily_file_unreadable_exit_2(self):
        code, out, err = run(["--daily", sample("empty.csv"), sample("monthly_clean.csv")])
        self.assertEqual(code, 2)
        self.assertEqual(err, "error: %s: empty file\n" % sample("empty.csv"))
        self.assertNotIn("daily", out.replace("monthly", ""))

    def test_usage_errors(self):
        cases = {
            (): "give at least one FILE",
            ("--json", "a.csv"): "unknown option --json",
            ("--daily", "d.csv", "a.csv", "b.csv"): "--daily needs exactly one FILE",
            ("--tol-annual", "-1", "a.csv"): "--tol-annual needs a value",
            ("--tol-annual", "1.", "a.csv"): "--tol-annual must be a number like 0.06",
            ("--tol-daily", "x", "a.csv"): "--tol-daily must be a number like 0.06",
            ("--tol-daily", "1", "--tol-daily", "2", "a.csv"): "--tol-daily given twice",
            ("a.csv", "--daily"): "--daily needs a value",
            ("--daily", "--tol-annual", "a.csv"): "--daily needs a value",
        }
        for argv, message in cases.items():
            code, out, err = run(list(argv))
            self.assertEqual((code, out), (2, ""), argv)
            self.assertEqual(err, cli.USAGE + "\nerror: " + message + "\n", argv)

    def test_help(self):
        self.assertEqual(run(["--help"]), (0, cli.USAGE + "\n", ""))

    def test_render_summary_line(self):
        report = cli.Report("x.csv", [layout.Finding(3, "format", "warning", "m"), layout.Finding(0, "database",
                                                                                                "info", "d")])
        self.assertEqual(cli.render(report), "x.csv:3 format warning: m\nx.csv:0 database info: d\n"
                                             "x.csv: errors 0, warnings 1, info 1\n")


if __name__ == "__main__":
    unittest.main()
