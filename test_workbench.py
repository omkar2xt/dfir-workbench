import hashlib
import re
import subprocess
import sys
import tempfile
import unittest
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from unittest import mock

from app import DesktopApp, ROOT, investigate, load, report


class InvestigationTests(unittest.TestCase):
    def setUp(self):
        self.paths = sorted((ROOT / "samples").glob("*.csv"))
        self.events, self.sources = load(self.paths)

    def test_sample_case(self):
        self.assertEqual(len(self.events), 7)
        self.assertEqual(len(self.sources), 2)
        findings = investigate(self.events)
        self.assertEqual([len(records) for _, records in findings], [4, 5])
        self.assertEqual(findings[1][1][-1].resource, "finance/forecast.xlsx")

    def test_duplicate_files(self):
        self.assertEqual(load(self.paths * 2), (self.events, self.sources))

    def test_string_paths_accepted(self):
        events, sources = load([str(p) for p in self.paths])
        self.assertEqual((events, sources), (self.events, self.sources))

    def test_unrelated_ip(self):
        self.events[-1] = replace(self.events[-1], ip="192.0.2.100")
        self.assertEqual(len(investigate(self.events)), 1)

    def test_expired_window(self):
        self.events[-1] = replace(self.events[-1], time=self.events[-2].time + timedelta(minutes=11))
        self.assertEqual(len(investigate(self.events)), 1)

    def test_new_session_resets_correlation(self):
        self.events.insert(-1, replace(self.events[-2], time=self.events[-2].time + timedelta(seconds=2)))
        self.assertEqual(len(investigate(self.events)), 1)

    def test_invalid_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.csv"
            path.write_text("name,account\nexample,test\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, r"bad\.csv: expected headers"):
                load([path])

    def test_invalid_empty_file_names_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "empty.csv"
            path.write_text("", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, r"empty\.csv: empty CSV file"):
                load([path])

    def test_invalid_utf8_names_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "binary.csv"
            path.write_bytes(b"\xff\xfe\x00\x00")
            with self.assertRaisesRegex(ValueError, r"binary\.csv: file is not valid UTF-8"):
                load([path])

    def test_invalid_record_reports_filename_and_number(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad_rows.csv"
            path.write_text(
                "timestamp,account,source_ip,action,resource\n"
                "2026-01-15T09:00:00Z,lee,192.0.2.24,login_failed,\n"
                "2026-01-15T09:01:00,lee,192.0.2.24,login_failed,\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, r"bad_rows\.csv, data record 2:.*timezone"):
                load([path])

    def test_missing_file_resource_reports_record(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "missing_res.csv"
            path.write_text(
                "timestamp,account,source_ip,action,resource\n"
                "2026-01-15T09:05:00Z,lee,192.0.2.24,file_download,\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, r"missing_res\.csv, data record 1: missing file resource"):
                load([path])

    def test_malformed_csv_reports_filename_and_record(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "broken_quote.csv"
            path.write_text(
                'timestamp,account,source_ip,action,resource\n'
                '2026-01-15T09:05:00Z,lee,192.0.2.24,file_read,"unclosed\n',
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, r"broken_quote\.csv, data record 1: malformed CSV"):
                load([path])

    def test_lowercase_z_timestamp_normalized_without_redundant_note(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "lower_z.csv"
            path.write_text(
                "timestamp,account,source_ip,action,resource\n"
                "2026-01-15T09:01:00z,lee,192.0.2.24,login_failed,\n",
                encoding="utf-8",
            )
            events, sources = load([path])
            html_out = report(events, sources)
            self.assertIn("2026-01-15T09:01:00z", html_out)
            self.assertNotIn("UTC: 2026-01-15T09:01:00+00:00", html_out)

    def test_analyst_text_is_escaped(self):
        result = report(self.events, self.sources, "<example>")
        self.assertIn("&lt;example&gt;", result)
        self.assertNotIn("<example>", result)

    def test_report_preserves_hashes_raw_values_and_links(self):
        result = report(self.events, self.sources, "Analyst review pending.")
        # Original non-UTC timestamp is preserved alongside UTC normalization note
        self.assertIn("2026-01-15T14:35:00+05:30", result)
        self.assertIn("UTC: 2026-01-15T09:05:00+00:00", result)
        # SHA-256 digests match the raw sample files
        for path in self.paths:
            expected_digest = hashlib.sha256(path.read_bytes()).hexdigest()
            self.assertIn(expected_digest, result)
        # Every internal evidence link resolves to a matching article id
        hrefs = set(re.findall(r'href="#(S\d+-R\d+)"', result))
        ids = set(re.findall(r'<article[^>]*id="(S\d+-R\d+)"', result))
        self.assertEqual(len(ids), 7)
        self.assertEqual(hrefs, ids)
        # Forensic scope language clearly separates rule matches from conclusions
        self.assertIn("Automated rule matches", result)
        self.assertIn("cannot identify who operated the account", result)
        self.assertIn("Back to findings", result)
        self.assertIn("No timeline events match", result)
        self.assertIn("Analyst review pending.", result)

    def test_empty_case_report(self):
        result = report([], [], "")
        self.assertIn("No events loaded", result)
        self.assertIn("No source files recorded.", result)
        self.assertIn("No source records available.", result)

    def test_cli_export_with_notes(self):
        with tempfile.TemporaryDirectory() as tmp:
            notes_path = Path(tmp) / "notes.txt"
            out_path = Path(tmp) / "out.html"
            notes_path.write_text("CLI note <checked S2-R1>", encoding="utf-8")
            proc = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "app.py"),
                    str(ROOT / "samples" / "auth.csv"),
                    str(ROOT / "samples" / "files.csv"),
                    "--notes",
                    str(notes_path),
                    "--output",
                    str(out_path),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            content = out_path.read_text(encoding="utf-8")
            self.assertIn("CLI note &lt;checked S2-R1&gt;", content)
            self.assertIn("S2-R1", content)

    def test_cli_rejects_existing_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "existing.html"
            out_path.write_text("keep", encoding="utf-8")
            proc = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "app.py"),
                    str(ROOT / "samples" / "auth.csv"),
                    "--output",
                    str(out_path),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertEqual(out_path.read_text(encoding="utf-8"), "keep")


class DesktopWorkflowTests(unittest.TestCase):
    def _make_app(self, tmp_dir):
        import tkinter as tk

        window = tk.Tk()
        window.withdraw()
        app = DesktopApp(window, tmp_dir)

        def cleanup():
            try:
                if window.winfo_exists():
                    window.destroy()
            except tk.TclError:
                pass

        self.addCleanup(cleanup)
        return app

    def test_failed_import_preserves_active_case_and_notes(self):
        try:
            import tkinter  # noqa: F401
        except ImportError:
            self.skipTest("Tkinter not available")
        with tempfile.TemporaryDirectory() as tmp:
            app = self._make_app(tmp)
            bad = Path(tmp) / "bad.csv"
            bad.write_text("timestamp,account,source_ip,action,resource\nbad,lee,192.0.2.24,login_failed,\n", encoding="utf-8")
            with mock.patch("app.webbrowser.open", return_value=True), \
                 mock.patch.object(app.messagebox, "showerror") as showerror:
                app.open_sample_case()
                app.notes.insert("1.0", "Keep this analyst note")
                app._update_notes_state()
                previous = app.current
                previous_label = app.active_label

                result = app.open_case([bad], label="Broken")
                self.assertFalse(result)
                self.assertIs(app.current, previous)
                self.assertEqual(app.active_label, previous_label)
                self.assertEqual(app.get_notes(), "Keep this analyst note")
                self.assertTrue(app.has_unsaved_notes())
                showerror.assert_called_once()
                err_msg = showerror.call_args[0][1]
                self.assertIn("bad.csv", err_msg)
                self.assertIn("data record 1", err_msg)
                self.assertIn("Active case preserved", err_msg)

    def test_unsaved_notes_protected_on_switch_and_close(self):
        try:
            import tkinter  # noqa: F401
        except ImportError:
            self.skipTest("Tkinter not available")
        with tempfile.TemporaryDirectory() as tmp:
            app = self._make_app(tmp)
            export_file = Path(tmp) / "exported.html"
            with mock.patch("app.webbrowser.open", return_value=True):
                app.open_sample_case()
                app.notes.insert("1.0", "Verified S2-R1 timestamp offset +05:30 -> 09:05 UTC.")
                app._update_notes_state()
                self.assertTrue(app.has_unsaved_notes())

                # Cancel switching cases keeps case & notes
                with mock.patch.object(app.messagebox, "askyesnocancel", return_value=None):
                    switched = app.open_sample_case()
                    self.assertFalse(switched)
                    self.assertIn("S2-R1", app.get_notes())

                # Cancel closing keeps window alive
                with mock.patch.object(app.messagebox, "askyesnocancel", return_value=None):
                    app.on_close()
                    self.assertTrue(app.window.winfo_exists())

                # Yes on close exports report then closes cleanly
                with mock.patch.object(app.messagebox, "askyesnocancel", return_value=True), \
                     mock.patch.object(app.filedialog, "asksaveasfilename", return_value=str(export_file)):
                    app.on_close()
                    self.assertTrue(export_file.exists())
                    exported_html = export_file.read_text(encoding="utf-8")
                    self.assertIn("Verified S2-R1 timestamp offset +05:30 -&gt; 09:05 UTC.", exported_html)
                    with self.assertRaises(Exception):
                        app.window.winfo_exists()

    def test_saved_notes_do_not_prompt_on_switch_and_preview_includes_notes(self):
        try:
            import tkinter  # noqa: F401
        except ImportError:
            self.skipTest("Tkinter not available")
        with tempfile.TemporaryDirectory() as tmp:
            app = self._make_app(tmp)
            export_file = Path(tmp) / "exported.html"
            with mock.patch("app.webbrowser.open", return_value=True):
                app.open_sample_case()
                app.notes.insert("1.0", "Checked with IAM team.")
                app._update_notes_state()
                self.assertTrue(app.open_preview())
                self.assertIn("Checked with IAM team.", app.preview_path.read_text(encoding="utf-8"))

                with mock.patch.object(app.filedialog, "asksaveasfilename", return_value=str(export_file)):
                    self.assertTrue(app.save_report())
                self.assertFalse(app.has_unsaved_notes())

                with mock.patch.object(app.messagebox, "askyesnocancel") as prompt:
                    self.assertTrue(app.open_sample_case())
                    prompt.assert_not_called()


if __name__ == "__main__":
    unittest.main()
