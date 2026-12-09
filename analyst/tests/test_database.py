"""Exercise the generated SELECT against fixtures using SQLite's MySQL aliases."""
from datetime import date
import sqlite3
import unittest
from pathlib import Path

from report import query


class DatabaseTest(unittest.TestCase):
    def test_query_counts_events_across_session_and_year_boundaries(self):
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        db.create_function("LEFT", 2, lambda s, n: s[:n])
        db.create_function("CHAR_LENGTH", 1, len)
        db.create_function("IF", 3, lambda condition, yes, no: yes if condition else no)
        fixture = Path(__file__).with_name("mysql.sql").read_text()
        db.executescript(fixture[fixture.index("CREATE TABLE"):fixture.index("CREATE USER")])
        db.execute("INSERT INTO input VALUES ('s1','2026-01-02 00:00:00','outside')")
        sql = query(date(2026, 1, 1), date(2026, 1, 2))
        select = sql.split("READ ONLY;\n")[1].split(";\nCOMMIT")[0]
        rows = db.execute(select.replace("LEFT(", '"LEFT"(')).fetchall()
        self.assertEqual([r[3] for r in rows], ["login accepted", "command"])
        self.assertEqual(bytes.fromhex(rows[1][4]).decode(), "<b>captured text</b>")
        self.assertEqual(rows[0][2], "192.0.2.1".encode().hex().upper())
