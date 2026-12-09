"""Build a private, offline report from Kippo-compatible MySQL tables."""
import argparse
from collections import Counter, defaultdict
from datetime import date, timedelta
from html import escape
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import unicodedata

CAP = 5000


def query(start, end):
    if not 0 < (end - start).days <= 31:
        raise ValueError("Choose a window of 1 to 31 days (end date exclusive).")
    # Only canonical Python dates enter SQL. Column and table names are fixed.
    window = f">= '{start.isoformat()}' AND {{col}} < '{end.isoformat()}'"
    parts = []
    for table, key, kind, detail in (
        ("sessions", "id", "'connection'", "''"),
        ("auth", "session", "IF(e.success = 1,'login accepted','login rejected')", "e.username"),
        ("input", "session", "'command'", "e.input"),
    ):
        source = "sessions e" if table == "sessions" else f"{table} e JOIN sessions s ON s.id=e.session"
        ip = "e.ip" if table == "sessions" else "s.ip"
        clock = "e.starttime" if table == "sessions" else "e.timestamp"
        parts.append(f"""SELECT {clock} AS ts, HEX(e.{key}) AS sid,
            HEX(LEFT(COALESCE({ip},''),64)) AS addr, {kind} AS kind,
            HEX(LEFT(COALESCE({detail},''),512)) AS detail,
            COALESCE(CHAR_LENGTH({detail}),0)>512 AS clipped
            FROM {source} WHERE {clock} {window.format(col=clock)}""")
    return ("SET SESSION time_zone='+00:00';\nSTART TRANSACTION READ ONLY;\n"
            + "\nUNION ALL\n".join(parts)
            + f"\nORDER BY ts,sid,kind,detail LIMIT {CAP + 1};\nCOMMIT;\n")


def decode(field):
    value = bytes.fromhex(field).decode("utf-8", errors="replace")
    return "".join(c if unicodedata.category(c) not in {"Cc", "Cf", "Zl", "Zp"}
                   else f"[U+{ord(c):04X}]" for c in value)


def render(data, start, end):
    sessions = defaultdict(list)
    addresses = defaultdict(set)
    by_day = defaultdict(set)
    counts = Counter()
    rows = data.splitlines()
    if len(rows) > CAP:
        raise ValueError("Window exceeds 5,000 events. Choose a shorter window.")
    for row in rows:
        ts, sid, addr, kind, detail, clipped = row.split("\t")
        if not re.fullmatch(r"[0-9A-Fa-f]{2,256}", sid) or kind not in (
                "connection", "login accepted", "login rejected", "command"):
            raise ValueError("Unexpected database row.")
        day = date.fromisoformat(ts[:10])
        if not start <= day < end:
            raise ValueError("Event outside selected window.")
        ip = decode(addr)
        sessions[sid].append((ts, kind, decode(detail) + (" [truncated]" if clipped == "1" else "")))
        addresses[ip].add(sid)
        by_day[day].add(sid)
        counts[day, kind] += 1

    html = ['<!doctype html><html lang="en"><meta charset="utf-8">',
            '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; base-uri \'none\'; form-action \'none\'">',
            '<title>Honeypot session review</title><main><h1>Honeypot session review</h1>',
            f'<p>{start} to {end} (exclusive), UTC. {len(rows)} events across {len(sessions)} sessions.</p>',
            '<h2>Daily activity</h2><table><thead><tr><th>Date</th><th>Connections</th><th>Accepted logins</th>'
            '<th>Rejected logins</th><th>Commands</th><th>Active sessions</th></tr></thead><tbody>']
    day = start
    while day < end:
        numbers = [counts[day, k] for k in ("connection", "login accepted", "login rejected", "command")]
        links = [f'<a href="#s-{sid}">{escape(decode(sid))}</a>' for sid in sorted(by_day[day])]
        html.append(f'<tr><th>{day}</th>' + ''.join(f'<td>{n}</td>' for n in numbers)
                    + '<td>' + ', '.join(links) + '</td></tr>')
        day += timedelta(days=1)
    html.append('</tbody></table><h2>Source IP index</h2><ul>')
    for ip, keys in sorted(addresses.items()):
        links = [f'<a href="#s-{sid}">{escape(decode(sid))}</a>' for sid in sorted(keys)]
        html.append(f'<li>{escape(ip)}: ' + ', '.join(links) + '</li>')
    html.append('</ul><h2>Session timelines</h2>')
    for sid, events in sessions.items():
        html.append(f'<section id="s-{sid}"><h3>{escape(decode(sid))}</h3><ol>')
        for ts, kind, detail in events:
            html.append(f'<li>{escape(ts)} {kind} <code>{escape(detail)}</code></li>')
        html.append('</ol></section>')
    return '\n'.join(html + ['</main></html>'])


def write_report(path, html):
    # Complete the file before publishing. Hard-link creation rejects existing paths.
    temp = tempfile.NamedTemporaryFile(dir=path.parent, delete=False)
    try:
        with temp:
            temp.write(html.encode("utf-8"))
        os.link(temp.name, path)
    finally:
        os.unlink(temp.name)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--defaults-file", required=True, type=Path)
    parser.add_argument("--database", required=True)
    parser.add_argument("--start", required=True, type=date.fromisoformat)
    parser.add_argument("--end", required=True, type=date.fromisoformat)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    try:
        settings = args.defaults_file.resolve(strict=True)
        meta = settings.stat()
        if not stat.S_ISREG(meta.st_mode) or meta.st_mode & 0o077 or meta.st_uid != os.getuid():
            raise ValueError("Use an owner-only MySQL options file owned by your account.")
        if not re.fullmatch("[A-Za-z0-9_]+", args.database):
            raise ValueError("Use a database name containing letters, digits or underscores.")
        sql = query(args.start, args.end)
        result = subprocess.run(
            ["mysql", f"--defaults-file={settings}", "--protocol=SOCKET", "--local-infile=0",
             "--skip-reconnect", "--batch", "--raw", "--skip-column-names",
             "--default-character-set=utf8mb4", f"--database={args.database}"],
            input=sql, capture_output=True, text=True, encoding="utf-8", timeout=60, check=True)
        write_report(args.output, render(result.stdout, args.start, args.end))
    except subprocess.CalledProcessError:
        parser.exit(1, "Database query failed. Check socket, SELECT grants and schema.\n")
    except subprocess.TimeoutExpired:
        parser.exit(1, "Database query timed out. Choose a shorter window.\n")
    except (ValueError, OSError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
