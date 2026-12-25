# DFIR Workbench

An offline digital forensics and incident response (DFIR) portfolio project built with Python 3.9+ standard library only. Import normalized login and file-access CSV logs, reconstruct a UTC timeline, review automated rule matches alongside SHA-256 hashes and raw source records, attach analyst notes, and export a standalone HTML report.

No pip packages, cloud services, API keys, or internet connection are required..

## Quick start (offline)

Open `sample-report.html` directly in any web browser for an immediate offline demo of the synthetic sample case (7 events, 2 sources, 2 rule matches).

## Launch the desktop app

Extract `DFIR-Workbench-Final.zip` and open a terminal in the folder containing `app.py`.

**Windows (PowerShell or Command Prompt):**

```powershell
python app.py
# or, using the Windows Python Launcher:
py app.py
```

**macOS / Linux:**

```bash
python3 app.py
```

Tkinter (bundled with most Python installations) powers the desktop launcher.

### Desktop workflow

1. **Open or import a case** — click **Open sample case** or **Import CSV files…** (select all CSV files for a single case together).
2. **Review the active case** — the launcher shows the active case label, source filenames, and event/source/rule-match counts, and opens the report preview in your browser. Click **Open report preview in browser** anytime to reopen it with your latest notes.
3. **Add analyst notes** — human-authored commentary is labeled separately from automated rule matches in exported reports.
4. **Export HTML report…** — save a permanent standalone offline copy. Unsaved notes are protected with a Save / Discard / Cancel prompt when switching cases or closing the launcher, and failed imports preserve the active case and notes.

## Command-line interface (no Tkinter required)

Generate the same standalone report from the terminal using a fresh output filename each time:

**Windows:**

```powershell
python app.py samples/auth.csv samples/files.csv --output report.html
# Optional UTF-8 analyst notes:
python app.py samples/auth.csv samples/files.csv --notes notes.txt --output report.html
```

**macOS / Linux:**

```bash
python3 app.py samples/auth.csv samples/files.csv --output report.html
# Optional UTF-8 analyst notes:
python3 app.py samples/auth.csv samples/files.csv --notes notes.txt --output report.html
```

The CLI refuses to overwrite an existing output file so previous evidence exports cannot be clobbered accidentally.

## Run the test suite

**Windows:**

```powershell
python -m unittest -v
```

**macOS / Linux:**

```bash
python3 -m unittest -v
```

## Two-minute interview walkthrough

Use `sample-report.html` (or launch `app.py` → **Open sample case**):

1. **0:00 – 0:20 · Frame the problem & offline design**
   > "I built DFIR Workbench as a zero-dependency, offline triage tool in Python 3.9+. Analysts can load normalized CSV logs through a desktop launcher or CLI, inspect a UTC timeline, and hand off a single self-contained HTML report with zero external network requests."
2. **0:20 – 0:55 · Walk the findings (rule matches, not verdicts)**
   > "This synthetic sample has 7 events from 2 sources (`auth.csv` and `files.csv`) and triggers 2 automated rule matches. **F1 (Rule R1)** flags 3 failed logins for `lee` from `192.0.2.24` followed by a successful login at 09:04 UTC. **F2 (Rule R2)** links the `file_download` of `finance/forecast.xlsx` one minute later from the same account and IP. `ria`'s activity is preserved as unrelated context."
3. **0:55 – 1:30 · Prove forensic traceability & timezone handling**
   > "Click **S2-R1** in F2. It highlights the exact source record, keeps the original timestamp (`2026-01-15T14:35:00+05:30`) alongside its normalized UTC time (`09:05:00+00:00`), and provides a **Back to F2** link. In the **Source inventory**, each file carries its SHA-256 hash so we can verify the imported bytes. Back in the timeline, typing `forecast.xlsx` isolates 1 row; a non-matching term shows an empty state; clearing restores all 7 events."
4. **1:30 – 2:00 · State limitations & next SOC steps**
   > "Crucially, I separate automated rule matches from analyst conclusions. These logs show a sequence of events — failed logins, a success, and a download — they **cannot** identify who operated the account or prove the download was unauthorized. Next steps would be checking MFA/SSO telemetry, device/session IDs, user-agent/ASN context, confirming with `lee` or the file owner, and documenting chain of custody separately from the SHA-256 import hash."

## CSV input format

Supply UTF-8 CSV files with the exact five headers in `samples/auth.csv`:

| Column | Required | Notes |
| --- | --- | --- |
| `timestamp` | Yes | Timezone-aware ISO 8601 (e.g. `2026-01-15T09:01:00Z` or `2026-01-15T14:35:00+05:30`) |
| `account` | Yes | Exact account identifier |
| `source_ip` | Yes | Source IP string |
| `action` | Yes | One of `login_failed`, `login_success`, `file_read`, `file_download` |
| `resource` | For `file_*` | File path/name; may be blank for login events |

- Quote values that contain commas.
- Data record numbers start at **1** after the header row.
- Validation errors report the filename and data record number when available.

## Detection rules & forensic integrity

- **Integrity**: Each input file is hashed with SHA-256; byte-identical duplicate files are skipped. Original raw CSV field values are preserved alongside normalized UTC timestamps in the report. SHA-256 identifies imported bytes only; provenance and chain of custody must be documented separately.
- **Rule R1 (Repeated failures before login)**: Groups by exact `(account, source_ip)`. Flags a `login_success` preceded by at least 3 `login_failed` events within the previous 5 minutes, clearing failure history on each `login_success`.
- **Rule R2 (Download after flagged login)**: Links a `file_download` to the most recent flagged login (and its preceding failures) on the same `(account, source_ip)` within 10 minutes after that login. An intervening `login_success` resets the correlation.
- **Separation of rule output and analyst judgment**: Reports label findings as automated rule matches for review, display a scope-and-limitations notice, and render human-authored analyst notes in their own section (strictly HTML-escaped).
- **Local processing**: All parsing, correlation, and HTML generation run locally. Generated reports contain imported log data in plain text and make zero external network requests.

## Manual checks to run on your presentation laptop

Automated unit tests, Tkinter desktop-state tests, CLI exports, and Node-based HTML/JS verification have all been executed. Because Chrome remote debugging was unavailable in the build environment, run these quick visual checks in your own browser before the interview:

1. Open `sample-report.html` in Chrome/Edge/Firefox on a laptop screen; verify spacing, readability, evidence-link scrolling/highlighting, and **Print / Save PDF** layout.
2. Run `python app.py` (or `py app.py` / `python3 app.py`), click **Open sample case**, verify the window layout feels clean, type an analyst note, export to a new HTML file, close the app, and reopen the export to confirm the note persists offline.
3. Click **Import CSV files…**, load both files in `samples/`, then attempt importing an invalid CSV and confirm the error dialog names the file/record while keeping your active case and notes intact.
