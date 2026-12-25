# DFIR Workbench — Handoff & Final Checklist

The desktop launcher (`app.py`), CLI export, offline HTML report (`sample-report.html`), documentation (`README.md`), and regression suite (`test_workbench.py`) are complete and verified.

## Completed in this pass

- **Desktop UX (`DesktopApp`)**: Step-by-step layout (Open/Import, Active case overview, Analyst notes, Export), live active-case display with source list and counts, **Open report preview in browser** button, live unsaved-notes status, Export/Discard/Cancel protection when switching cases or closing, and active-case + notes preservation on failed imports.
- **CSV validation**: Clear error messages including filename and 1-based data record number for empty files, invalid UTF-8, header mismatches, malformed CSV quoting, missing required values, invalid timestamps/missing timezone, unknown actions, and missing file resources.
- **Investigation report**: Clear visual hierarchy (Findings, Analyst notes, Searchable UTC timeline, Source inventory, Source records), offline print stylesheet (restoring filtered rows when printing), clickable evidence badges with record highlighting and contextual **Back to F1/F2** links, helpful search empty state with **Clear filter** button and `Escape` shortcut, preserved raw CSV field values alongside UTC normalization notes, and explicit scope-and-limitations text distinguishing rule matches from analyst conclusions.
- **Verification**: 21 automated tests pass (rules, edge cases, malformed inputs, HTML escaping, evidence links, CLI flags, and Tkinter desktop workflow tests). Report HTML and embedded JavaScript were verified offline with zero external URLs.

## Manual checks remaining on your presentation laptop

Live Chrome inspection could not connect in the build environment because Chrome remote debugging was not active (`DevToolsActivePort` missing). Run these visual checks once on your laptop:

1. Open `sample-report.html` in your default browser at laptop width. Confirm 7 events, 2 sources, and 2 rule matches. Filter for `forecast.xlsx` (1 row), test a non-matching term (empty state), click **Clear filter** (all 7 rows return), follow **S2-R1** from F2, confirm highlighting and **Back to F2**, and check **Print / Save PDF** preview.
2. Run `python app.py` (Windows: `py app.py`, macOS/Linux: `python3 app.py`). Confirm the Tkinter window layout looks clean on your display DPI. Open the sample case, add a note, try switching/closing before exporting (verify prompt), export to a new HTML file, close, and reopen the export to confirm the note persists offline.
3. Click **Import CSV files…**, select both CSVs in `samples/`, then test importing an invalid CSV and confirm the active case and notes remain preserved.
