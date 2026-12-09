import os
from datetime import date
from pathlib import Path
import tempfile
import unittest

from report import CAP, query, render, write_report

START = date(2025, 12, 31)
END = date(2026, 1, 2)


def row(ts, kind, value, clipped=0):
    return "\t".join([ts, "7331", "3139322e302e322e31", kind,
                      value.encode().hex(), str(clipped)])


class ReportTest(unittest.TestCase):
    def test_year_boundary_and_inert_evidence(self):
        data = "\n".join([row("2025-12-31 23:59:59", "connection", ""),
                          row("2026-01-01 00:00:03", "command", "<b>https://example.invalid</b>\u202e", 1)])
        page = render(data, START, END)
        self.assertIn("2025-12-31</th><td>1", page)
        self.assertIn("2026-01-01</th><td>0</td><td>0</td><td>0</td><td>1", page)
        self.assertIn("&lt;b&gt;https://example.invalid&lt;/b&gt;[U+202E] [truncated]", page)
        self.assertNotIn('href="http', page)
        self.assertIn('href="#s-7331"', page)
        self.assertIn('id="s-7331"', page)

    def test_boundaries(self):
        self.assertIn("0 events across 0 sessions", render("", START, END))
        with self.assertRaises(ValueError):
            render("x\n" * (CAP + 1), START, END)
        with self.assertRaises(ValueError):
            query(END, START)
        with self.assertRaises(ValueError):
            query(START, date(2026, 3, 1))
        with self.assertRaises(ValueError):
            render(row("2026-01-02", "command", ""), START, END)

    def test_private_output_and_no_overwrite(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.html"
            write_report(path, "first")
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
            with self.assertRaises(FileExistsError):
                write_report(path, "second")
            self.assertEqual(path.read_text(), "first")
            self.assertEqual(list(path.parent.iterdir()), [path])
