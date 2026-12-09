# Offline honeypot session review

Run this tool on a trusted Linux analyst host with Python 3.10+ and the MySQL command-line client. It reads a local MySQL socket and writes one private HTML file. Open the file locally. The report needs no server, scripts, external fonts or network lookups. Do not publish the repository root or generated reports as a website.

## Database access

Use a read-only copy of the sensor database. Have the database administrator create a dedicated local account and grant only the columns below. Substitute your database and account names. No credentials belong in Git.

```sql
GRANT SELECT (id, ip, starttime) ON kippo.sessions TO 'kippo_report'@'localhost';
GRANT SELECT (session, timestamp, success, username) ON kippo.auth TO 'kippo_report'@'localhost';
GRANT SELECT (session, timestamp, input) ON kippo.input TO 'kippo_report'@'localhost';
```

Store the account settings in a private options file owned by the reporting user (mode 0600). Set the socket to the local server's socket path.

```ini
[client]
user=kippo_report
password=REPLACE_LOCALLY
socket=/var/run/mysqld/mysqld.sock
```

## Generate a report

Run from the repository root. Use a private output directory. The output filename must be new.

```bash
install -d -m 700 "$HOME/kippo-reports"
python3 analyst/report.py \
  --defaults-file "$HOME/.kippo-report.cnf" \
  --database kippo \
  --start 2026-12-01 \
  --end 2026-12-08 \
  --output "$HOME/kippo-reports/2026-12-01.html"
```

This example covers 1 to 7 December inclusive. Click a session ID in the daily summary or IP index to reach its timeline. Connections count session starts. Logins and commands count events inside the window, including activity in sessions that started earlier. Events sharing a timestamp have no verified sequence. The database session uses UTC. Historical DATETIME values must already represent UTC for the labels to be accurate.

## Security and operating limits

- Database input is untrusted. The report escapes HTML, displays control and text-direction characters visibly and generates only local session links. Captured URLs are plain text.
- The query excludes the password column. Captured commands can still contain passwords, tokens and personal information. Restrict access to the report and its backups.
- Use a trusted MySQL configuration and output directory. Local filesystem permissions protect files at rest against other unprivileged users. They provide no encryption.
- The report covers at most 31 days and 5,000 events. It rejects oversized results, caps each displayed command at 512 characters and marks truncation. Keep the source records for evidence. Index event timestamps and session join keys on a reporting replica if needed.
- A failed query, timeout or oversized result produces no report. Output files are published only after generation completes and have owner-only permissions.
- This release covers the three SQL tables above. It excludes TTY replay, CSV export, GeoIP and live monitoring. Compatibility with a specific Kippo or Cowrie installation requires checking the schema and reconciling totals on representative records.
- Before operational use, run the MySQL integration check, verify effective database grants, compare daily counts with your source, and obtain an independent security review. No percentage assurance is claimed.

## Run the local tests

```bash
PYTHONPATH=analyst python3 -m unittest discover -s analyst/tests -v
```

The GitHub Actions workflow also runs the CLI against a disposable MySQL database with column-level grants. Its SQL fixture is for a fresh test database only.
