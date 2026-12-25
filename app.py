"""Local evidence timeline and report builder. Python 3.9+."""
import argparse
import csv
import hashlib
import html
import io
import tempfile
import webbrowser
from collections import Counter, deque
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent
FIELDS = "timestamp account source_ip action resource".split()
ACTIONS = {"login_failed", "login_success", "file_read", "file_download"}


@dataclass
class Event:
    time: datetime
    account: str
    ip: str
    action: str
    resource: str
    evidence: str
    source: str
    record: int
    raw: dict


def _parse_timestamp(value):
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    stamp = datetime.fromisoformat(text)
    if stamp.tzinfo is None or stamp.utcoffset() is None:
        raise ValueError("include timezone offset in timestamp")
    return stamp.astimezone(timezone.utc)


def load(paths):
    events, sources = [], []
    seen = set()
    for path in paths:
        src = Path(path)
        data = src.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        if digest in seen:
            continue
        seen.add(digest)
        try:
            text = data.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise ValueError(f"{src.name}: file is not valid UTF-8 ({exc.reason})") from exc
        sid = f"S{len(sources) + 1}"
        sources.append((sid, src.name, digest))
        rows = csv.DictReader(io.StringIO(text, newline=""), strict=True)
        try:
            fieldnames = rows.fieldnames
        except csv.Error as exc:
            raise ValueError(f"{src.name}: malformed CSV header ({exc})") from exc
        if not fieldnames:
            raise ValueError(f"{src.name}: empty CSV file; expected headers {', '.join(FIELDS)}")
        if set(fieldnames) != set(FIELDS) or len(fieldnames) != len(FIELDS):
            raise ValueError(
                f"{src.name}: expected headers {', '.join(FIELDS)} "
                f"(found {', '.join(fieldnames)})"
            )
        number = 0
        try:
            for number, row in enumerate(rows, 1):
                try:
                    if None in row or any(row[k] is None for k in FIELDS):
                        raise ValueError("wrong column count")
                    missing = [k for k in FIELDS[:-1] if not row[k].strip()]
                    if missing:
                        raise ValueError(f"missing required value ({', '.join(missing)})")
                    stamp = _parse_timestamp(row["timestamp"])
                    if row["action"] not in ACTIONS:
                        raise ValueError(
                            f"unknown action '{row['action']}' "
                            f"(expected {', '.join(sorted(ACTIONS))})"
                        )
                    if row["action"].startswith("file_") and not row["resource"].strip():
                        raise ValueError("missing file resource")
                except ValueError as exc:
                    raise ValueError(f"{src.name}, data record {number}: {exc}") from exc
                events.append(
                    Event(
                        stamp,
                        row["account"],
                        row["source_ip"],
                        row["action"],
                        row["resource"],
                        f"{sid}-R{number}",
                        sid,
                        number,
                        dict(row),
                    )
                )
        except csv.Error as exc:
            record_label = number + 1 if number else 1
            raise ValueError(f"{src.name}, data record {record_label}: malformed CSV ({exc})") from exc
    return sorted(events, key=lambda event: (event.time, event.source, event.record)), sources


def investigate(events):
    failures, findings = {}, []
    flagged_logins = {}
    for event in events:
        key = (event.account, event.ip)
        recent = failures.setdefault(key, deque())
        while recent and event.time - recent[0].time > timedelta(minutes=5):
            recent.popleft()
        if event.action == "login_failed":
            recent.append(event)
        elif event.action == "login_success":
            flagged_logins.pop(key, None)
            earlier = [e for e in recent if e.time < event.time]
            if len(earlier) >= 3:
                findings.append((f"{event.account}: successful login after {len(earlier)} failures "
                                 f"from {event.ip} within five minutes.", earlier + [event]))
                flagged_logins[key] = earlier + [event]
            recent.clear()
        elif event.action == "file_download" and key in flagged_logins:
            evidence = flagged_logins[key]
            elapsed = event.time - evidence[-1].time
            if timedelta(0) < elapsed <= timedelta(minutes=10):
                findings.append((f"{event.account}: download of {event.resource} within ten minutes "
                                 "of a flagged login from the same IP.", evidence + [event]))
    return findings


def escape(value):
    return html.escape(str(value), quote=True)


def _format_utc(stamp):
    return stamp.strftime("%Y-%m-%d %H:%M:%S UTC")


def _format_span(start, end):
    if start.date() == end.date():
        return f"{start.strftime('%Y-%m-%d %H:%M:%S')} – {end.strftime('%H:%M:%S UTC')}"
    return f"{_format_utc(start)} – {_format_utc(end)}"


def _describe_finding(message, evidence):
    if evidence and evidence[-1].action == "file_download":
        return "Rule R2", "Download after flagged login", message
    return "Rule R1", "Repeated failures before login", message


def _action_badge(action):
    safe = escape(action)
    css = {
        "login_failed": "badge-fail",
        "login_success": "badge-ok",
        "file_download": "badge-download",
        "file_read": "badge-neutral",
    }.get(action, "badge-neutral")
    return f'<span class="badge {css}">{safe}</span>'


def _plural(count, singular, plural=None):
    word = singular if count == 1 else (plural or f"{singular}s")
    return f"{count} {word}"


def report(events, sources, notes=""):
    findings = investigate(events)
    source_names = {sid: name for sid, name, _ in sources}
    source_counts = Counter(e.source for e in events)
    evidence_to_findings = {}
    for idx, (_, evidence) in enumerate(findings, 1):
        label = f"F{idx}"
        for ev in evidence:
            evidence_to_findings.setdefault(ev.evidence, []).append(label)

    if events:
        time_range = _format_span(events[0].time, events[-1].time)
    else:
        time_range = "No timestamps"

    def ref(ev, origin_id=None, origin_label=None):
        extra = ""
        if origin_id and origin_label:
            extra = (
                f' data-origin="{escape(origin_id)}"'
                f' data-origin-label="{escape(origin_label)}"'
            )
        title = escape(f"{ev.action} · {ev.time.isoformat()}")
        return (
            f'<a class="ev-link" href="#{escape(ev.evidence)}" title="{title}"{extra}>'
            f'{escape(ev.evidence)}</a>'
        )

    notes_clean = notes.strip()
    if notes_clean:
        notes_html = f'<div class="notes-body">{escape(notes_clean)}</div>'
        notes_tag = '<span class="section-tag tag-analyst">Analyst-authored</span>'
    else:
        notes_html = '<p class="muted">No analyst notes recorded for this report.</p>'
        notes_tag = '<span class="section-tag">Not yet recorded</span>'

    parts = [
        """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>DFIR Investigation Report</title>
<style>
:root{
  --bg:#f2f6f6;
  --surface:#ffffff;
  --surface-alt:#f7fafa;
  --ink:#1a2d30;
  --muted:#516669;
  --border:#d2dfdf;
  --border-strong:#b4c7c7;
  --brand:#0f383d;
  --brand-2:#174f54;
  --accent:#0b6e6d;
  --accent-soft:#e6f3f2;
  --warn-bg:#fff8e6;
  --warn-border:#d99a1e;
  --warn-ink:#6b4800;
  --fail-bg:#fdeceb;
  --fail-ink:#8f1d1d;
  --ok-bg:#e8f6ee;
  --ok-ink:#145a32;
  --dl-bg:#e7f2fb;
  --dl-ink:#0e4f7a;
  --neutral-bg:#eef2f3;
  --neutral-ink:#3c4f52;
  --selected-bg:#fff4cc;
  --selected-border:#c98200;
  --mono:ui-monospace,SFMono-Regular,Menlo,Consolas,"Liberation Mono",monospace;
  --sans:system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;
}
*{box-sizing:border-box}
html{scroll-behavior:smooth}
body{
  margin:0;
  font:15px/1.55 var(--sans);
  color:var(--ink);
  background:var(--bg);
}
a{color:var(--accent)}
a:focus-visible,button:focus-visible,input:focus-visible,.record-card:focus-visible{
  outline:2px solid var(--accent);
  outline-offset:2px;
}
code{
  font-family:var(--mono);
  font-size:0.9em;
  overflow-wrap:anywhere;
}
.page{
  max-width:1120px;
  margin:0 auto;
  padding:20px 20px 44px;
}
.report-header{
  background:linear-gradient(135deg,var(--brand) 0%,var(--brand-2) 100%);
  color:#fff;
  border-radius:12px;
  padding:22px 26px;
  border:1px solid #0b2c30;
  box-shadow:0 4px 18px rgba(15,56,61,0.12);
}
.header-top{
  display:flex;
  justify-content:space-between;
  align-items:flex-start;
  gap:16px;
  flex-wrap:wrap;
}
.eyebrow{
  font-size:11px;
  font-weight:700;
  letter-spacing:0.1em;
  text-transform:uppercase;
  color:#a8d5d3;
  margin:0 0 4px;
}
.report-header h1{
  margin:0;
  font-size:26px;
  line-height:1.2;
  letter-spacing:-0.01em;
}
.header-subtitle{
  margin:4px 0 0;
  color:#d6ebeb;
  font-size:14px;
}
.print-btn{
  background:rgba(255,255,255,0.14);
  color:#fff;
  border:1px solid rgba(255,255,255,0.3);
  border-radius:7px;
  padding:7px 14px;
  font:600 13px var(--sans);
  cursor:pointer;
}
.print-btn:hover{background:rgba(255,255,255,0.22)}
.kpi-strip{
  display:grid;
  grid-template-columns:repeat(4,minmax(0,1fr));
  gap:12px;
  margin-top:18px;
}
.kpi{
  background:rgba(255,255,255,0.09);
  border:1px solid rgba(255,255,255,0.18);
  border-radius:8px;
  padding:10px 12px;
}
.kpi-value{
  display:block;
  font-size:22px;
  font-weight:700;
  line-height:1.2;
}
.kpi-value.kpi-time{
  font-size:13px;
  font-family:var(--mono);
  padding-top:4px;
  line-height:1.4;
}
.kpi-label{
  font-size:12px;
  color:#cfe6e6;
}
.jump-nav{
  display:flex;
  flex-wrap:wrap;
  gap:8px;
  margin:14px 0 6px;
  padding:0;
}
.jump-nav a{
  text-decoration:none;
  font-size:13px;
  font-weight:600;
  color:var(--brand);
  background:var(--surface);
  border:1px solid var(--border);
  border-radius:999px;
  padding:5px 12px;
}
.jump-nav a:hover{
  background:var(--accent-soft);
  border-color:var(--accent);
}
.card{
  background:var(--surface);
  border:1px solid var(--border);
  border-radius:12px;
  padding:20px 24px;
  margin:14px 0;
  box-shadow:0 1px 4px rgba(15,56,61,0.04);
}
.section-head{
  display:flex;
  align-items:center;
  justify-content:space-between;
  gap:12px;
  flex-wrap:wrap;
  margin-bottom:12px;
  padding-bottom:10px;
  border-bottom:1px solid var(--border);
}
.section-head h2{
  margin:0;
  font-size:18px;
  line-height:1.3;
  color:var(--brand);
}
.section-tag{
  display:inline-block;
  font-size:11px;
  font-weight:700;
  letter-spacing:0.04em;
  text-transform:uppercase;
  padding:3px 9px;
  border-radius:999px;
  background:var(--neutral-bg);
  color:var(--neutral-ink);
  border:1px solid var(--border);
}
.tag-rule{
  background:var(--warn-bg);
  color:var(--warn-ink);
  border-color:#efd089;
}
.tag-analyst{
  background:var(--accent-soft);
  color:var(--brand);
  border-color:#a9d4d2;
}
.muted{color:var(--muted);font-size:14px;margin:0}
.finding-card{
  border:1px solid var(--border);
  border-left:4px solid var(--warn-border);
  border-radius:8px;
  background:var(--surface-alt);
  padding:14px 16px;
  margin:10px 0;
}
.finding-top{
  display:flex;
  align-items:center;
  gap:8px;
  flex-wrap:wrap;
  margin-bottom:6px;
}
.finding-id{
  font-family:var(--mono);
  font-size:12px;
  font-weight:700;
  color:var(--brand);
  background:#e2eeee;
  padding:2px 7px;
  border-radius:4px;
}
.finding-rule{
  font-size:12px;
  font-weight:700;
  color:var(--warn-ink);
}
.finding-title{
  font-weight:700;
  font-size:15px;
  margin:0 0 4px;
}
.finding-msg{
  margin:0 0 10px;
  color:var(--ink);
  font-size:14px;
}
.finding-evidence{
  display:flex;
  align-items:center;
  flex-wrap:wrap;
  gap:6px;
  font-size:12px;
  color:var(--muted);
}
.ev-link{
  display:inline-block;
  font-family:var(--mono);
  font-size:12px;
  font-weight:600;
  text-decoration:none;
  color:var(--accent);
  background:var(--accent-soft);
  border:1px solid #b3d8d6;
  border-radius:5px;
  padding:2px 7px;
  white-space:nowrap;
}
.ev-link:hover{
  background:var(--accent);
  color:#fff;
  border-color:var(--accent);
}
.scope-note{
  margin-top:14px;
  padding:11px 14px;
  background:var(--warn-bg);
  border:1px solid #efd089;
  border-radius:8px;
  font-size:13.5px;
  color:var(--warn-ink);
}
.scope-note strong{color:#4d3400}
.notes-body{
  white-space:pre-wrap;
  background:var(--surface-alt);
  border:1px solid var(--border);
  border-left:4px solid var(--accent);
  border-radius:6px;
  padding:12px 14px;
  font-size:14.5px;
  overflow-wrap:anywhere;
}
.toolbar{
  display:flex;
  align-items:center;
  gap:10px;
  flex-wrap:wrap;
  margin-bottom:10px;
}
.search-group{
  display:flex;
  align-items:center;
  gap:8px;
  flex:1 1 320px;
}
.search-label{
  font-size:13px;
  font-weight:600;
  white-space:nowrap;
}
#query{
  flex:1;
  min-width:180px;
  padding:7px 10px;
  font:14px var(--sans);
  color:var(--ink);
  background:#fff;
  border:1px solid var(--border-strong);
  border-radius:6px;
}
#query:focus{border-color:var(--accent)}
.btn-secondary{
  padding:7px 12px;
  font:600 13px var(--sans);
  color:var(--brand);
  background:#fff;
  border:1px solid var(--border-strong);
  border-radius:6px;
  cursor:pointer;
}
.btn-secondary:hover:not(:disabled){
  background:var(--accent-soft);
  border-color:var(--accent);
}
.btn-secondary:disabled{
  opacity:0.45;
  cursor:not-allowed;
}
#count{
  font-size:13px;
  font-weight:600;
  color:var(--muted);
  white-space:nowrap;
}
.legend{
  margin:0 0 8px;
  font-size:12.5px;
  color:var(--muted);
  display:flex;
  align-items:center;
  gap:8px;
}
.legend-swatch{
  display:inline-block;
  width:4px;
  height:14px;
  background:var(--warn-border);
  border-radius:2px;
  vertical-align:middle;
}
.table-wrap{
  overflow-x:auto;
  border:1px solid var(--border);
  border-radius:8px;
}
table{
  border-collapse:collapse;
  width:100%;
  font-size:13.5px;
  min-width:680px;
}
th{
  background:var(--surface-alt);
  color:var(--brand);
  font-size:12px;
  text-transform:uppercase;
  letter-spacing:0.04em;
  text-align:left;
  padding:9px 10px;
  border-bottom:1px solid var(--border-strong);
  white-space:nowrap;
}
td{
  padding:9px 10px;
  border-bottom:1px solid #e4ecec;
  vertical-align:middle;
}
tbody tr:last-child td{border-bottom:none}
tbody tr:hover{background:#f7fbfb}
tbody tr.in-finding td:first-child{
  box-shadow:inset 4px 0 0 var(--warn-border);
}
.mono-cell{font-family:var(--mono);font-size:12.5px;white-space:nowrap}
.resource-cell{font-family:var(--mono);font-size:12.5px;overflow-wrap:anywhere}
.badge{
  display:inline-block;
  font-family:var(--mono);
  font-size:12px;
  font-weight:600;
  padding:2px 8px;
  border-radius:999px;
  white-space:nowrap;
}
.badge-fail{background:var(--fail-bg);color:var(--fail-ink)}
.badge-ok{background:var(--ok-bg);color:var(--ok-ink)}
.badge-download{background:var(--dl-bg);color:var(--dl-ink)}
.badge-neutral{background:var(--neutral-bg);color:var(--neutral-ink)}
.empty-state{
  text-align:center;
  padding:26px 18px;
  margin-top:10px;
  border:1px dashed var(--border-strong);
  border-radius:8px;
  background:var(--surface-alt);
}
.empty-state p{margin:0 0 8px}
.empty-state .empty-title{font-weight:700;color:var(--brand);font-size:15px}
.source-grid{
  display:grid;
  grid-template-columns:repeat(auto-fit,minmax(280px,1fr));
  gap:12px;
}
.source-item{
  background:var(--surface-alt);
  border:1px solid var(--border);
  border-radius:8px;
  padding:12px 14px;
}
.source-head{
  display:flex;
  align-items:center;
  justify-content:space-between;
  gap:8px;
  margin-bottom:6px;
}
.hash-label{
  display:block;
  font-size:11px;
  font-weight:700;
  text-transform:uppercase;
  letter-spacing:0.05em;
  color:var(--muted);
  margin-bottom:2px;
}
.hash-value{
  display:block;
  font-family:var(--mono);
  font-size:12px;
  color:var(--ink);
  word-break:break-all;
}
.integrity-note{
  margin:12px 0 0;
  font-size:13px;
  color:var(--muted);
}
.record-card{
  border:1px solid var(--border);
  border-radius:8px;
  padding:12px 14px;
  margin:10px 0;
  background:#fff;
  scroll-margin-top:16px;
  transition:background-color 0.2s ease,border-color 0.2s ease;
}
.record-card:target,
.record-card.is-selected{
  background:var(--selected-bg);
  border-color:var(--selected-border);
  box-shadow:0 0 0 2px rgba(201,130,0,0.2);
}
.record-head{
  display:flex;
  align-items:center;
  justify-content:space-between;
  gap:10px;
  flex-wrap:wrap;
  margin-bottom:8px;
}
.record-meta{
  display:flex;
  align-items:center;
  gap:8px;
  flex-wrap:wrap;
  font-size:13px;
  color:var(--muted);
}
.record-id{
  font-family:var(--mono);
  font-size:13px;
  font-weight:700;
  color:#fff;
  background:var(--brand);
  padding:2px 8px;
  border-radius:5px;
}
.selected-pill{
  display:none;
  font-size:11px;
  font-weight:700;
  text-transform:uppercase;
  letter-spacing:0.04em;
  color:#6b4800;
  background:#ffe28a;
  border:1px solid #d99a1e;
  border-radius:999px;
  padding:1px 8px;
}
.record-card:target .selected-pill,
.record-card.is-selected .selected-pill{
  display:inline-block;
}
.record-links{
  display:flex;
  align-items:center;
  gap:10px;
  flex-wrap:wrap;
}
.back-link{
  font-size:12.5px;
  font-weight:600;
  text-decoration:none;
  color:var(--accent);
}
.back-link:hover{text-decoration:underline}
.field-grid{
  display:grid;
  grid-template-columns:repeat(auto-fit,minmax(175px,1fr));
  gap:8px 14px;
  margin:0;
}
.field-grid div{
  background:rgba(242,246,246,0.65);
  border:1px solid #e2ebeb;
  border-radius:6px;
  padding:6px 9px;
}
.record-card:target .field-grid div,
.record-card.is-selected .field-grid div{
  background:rgba(255,255,255,0.75);
  border-color:#e8cf86;
}
.field-grid dt{
  font-size:11px;
  font-weight:700;
  text-transform:uppercase;
  letter-spacing:0.04em;
  color:var(--muted);
  margin:0 0 2px;
}
.field-grid dd{
  margin:0;
  font-size:13px;
  overflow-wrap:anywhere;
}
.raw-empty::after{
  content:"(empty)";
  color:#718486;
  font-style:italic;
  font-family:var(--sans);
}
.tz-note{
  display:block;
  font-size:11.5px;
  color:var(--muted);
  margin-top:2px;
  font-family:var(--mono);
}
.print-only{display:none}
.report-footer{
  text-align:center;
  font-size:12.5px;
  color:var(--muted);
  margin-top:18px;
}
@media (max-width:720px){
  .page{padding:12px 12px 28px}
  .report-header{padding:18px}
  .card{padding:16px}
  .kpi-strip{grid-template-columns:repeat(2,minmax(0,1fr))}
}
@media print{
  @page{margin:12mm}
  body{background:#fff;font-size:11.5px;color:#111}
  .page{max-width:none;padding:0}
  .report-header{
    background:#fff !important;
    color:#111 !important;
    border:2px solid #1a2d30;
    box-shadow:none;
    padding:14px 16px;
  }
  .eyebrow,.header-subtitle,.kpi-label{color:#3c4f52 !important}
  .kpi{background:#f5f7f7;border:1px solid #ccd6d6}
  .print-btn,.jump-nav,.toolbar,.record-links,.empty-state{display:none !important}
  .print-only{display:block !important;font-size:11px;color:#444;margin:0 0 6px}
  .card{box-shadow:none;border:1px solid #bfcaca;padding:12px 14px;margin:10px 0;break-inside:auto}
  .section-head{margin-bottom:8px;padding-bottom:6px;break-after:avoid}
  h2{break-after:avoid}
  .finding-card,.record-card,.source-item{break-inside:avoid}
  .record-card:target,.record-card.is-selected{background:#fff;border-color:#bfcaca;box-shadow:none}
  .selected-pill{display:none !important}
  .table-wrap{overflow:visible;border:1px solid #bfcaca}
  table{min-width:0;font-size:10.5px}
  thead{display:table-header-group}
  tr{break-inside:avoid}
  #timeline tbody tr[hidden]{display:table-row !important}
  th,td{padding:5px 7px}
  .ev-link{border-color:#b4c7c7;color:#111;background:#fff}
  .scope-note{background:#fafafa;border-color:#999;color:#222}
  .field-grid{grid-template-columns:repeat(3,minmax(0,1fr));gap:5px 8px}
  .field-grid div{padding:4px 6px}
}
</style>
</head>
<body>
<div class="page">
<header class="report-header">
  <div class="header-top">
    <div>
      <p class="eyebrow">Offline Forensic Timeline</p>
      <h1>DFIR Investigation Report</h1>
      <p class="header-subtitle">Normalized UTC timeline, automated rule matches, and linked raw evidence records.</p>
    </div>
    <button type="button" class="print-btn" id="print-btn">Print / Save PDF</button>
  </div>
  <div class="kpi-strip">
""",
        f'    <div class="kpi"><span class="kpi-value">{len(events)}</span><span class="kpi-label">{_plural(len(events), "Event").split(" ", 1)[1]}</span></div>',
        f'    <div class="kpi"><span class="kpi-value">{len(sources)}</span><span class="kpi-label">{_plural(len(sources), "Source").split(" ", 1)[1]}</span></div>',
        f'    <div class="kpi"><span class="kpi-value">{len(findings)}</span><span class="kpi-label">{"Rule match" if len(findings) == 1 else "Rule matches"}</span></div>',
        f'    <div class="kpi"><span class="kpi-value kpi-time">{escape(time_range)}</span><span class="kpi-label">Observed window (UTC)</span></div>',
        """  </div>
</header>
<nav class="jump-nav" aria-label="Report sections">
  <a href="#findings">Findings</a>
  <a href="#notes">Analyst notes</a>
  <a href="#timeline-section">Timeline</a>
  <a href="#sources">Source inventory</a>
  <a href="#records">Source records</a>
</nav>
<main>
""",
        '<section class="card" id="findings">'
        '<div class="section-head"><h2>Findings</h2>'
        '<span class="section-tag tag-rule">Automated rule matches · Needs review</span></div>',
    ]

    if not findings:
        parts.append(
            '<p class="muted">No events matched the repeated-failure login rule '
            'or the subsequent file-download correlation rule.</p>'
        )
    else:
        for idx, (message, evidence) in enumerate(findings, 1):
            fid = f"finding-{idx}"
            flabel = f"F{idx}"
            rule_id, title, body = _describe_finding(message, evidence)
            links_html = " ".join(ref(ev, fid, flabel) for ev in evidence)
            parts.append(
                f'<div class="finding-card" id="{fid}">'
                f'<div class="finding-top">'
                f'<span class="finding-id">{flabel}</span>'
                f'<span class="finding-rule">{escape(rule_id)}</span>'
                f'<span class="section-tag">Automated match</span>'
                f'</div>'
                f'<p class="finding-title">{escape(title)}</p>'
                f'<p class="finding-msg">{escape(body)}</p>'
                f'<div class="finding-evidence"><span>Supporting evidence:</span> {links_html}</div>'
                f'</div>'
            )

    parts.append(
        '<div class="scope-note"><strong>Forensic scope &amp; limitations:</strong> '
        'Automated rule matches highlight event sequences for analyst review — they are not '
        'conclusions of compromise or unauthorized activity. Failed logins, a successful login, '
        'and a download alone cannot identify who operated the account or prove the download was '
        'unauthorized. Verify session ownership, authentication telemetry, and business context '
        'before recording a conclusion.</div>'
        '</section>'
    )

    parts.append(
        f'<section class="card" id="notes">'
        f'<div class="section-head"><h2>Analyst notes</h2>{notes_tag}</div>'
        f'<p class="muted" style="margin-bottom:10px">Human commentary entered at export time. '
        f'Keep observations grounded in linked evidence IDs and clearly separate hypotheses from confirmed facts.</p>'
        f'{notes_html}'
        f'</section>'
    )

    parts.append(
        '<section class="card" id="timeline-section">'
        '<div class="section-head"><h2>Searchable UTC timeline</h2>'
        '<span class="section-tag">Sorted chronologically</span></div>'
        '<div class="toolbar">'
        '<div class="search-group">'
        '<label class="search-label" for="query">Filter timeline</label>'
        '<input id="query" type="search" placeholder="Account, IP, action, resource, or evidence ID" autocomplete="off">'
        '<button type="button" class="btn-secondary" id="clear-query" disabled>Clear</button>'
        '</div>'
        '<output id="count" aria-live="polite"></output>'
        '</div>'
        f'<p class="print-only">Print view includes all {_plural(len(events), "event")} in UTC order.</p>'
    )

    if findings:
        parts.append(
            '<p class="legend"><span class="legend-swatch" aria-hidden="true"></span>'
            'Amber left border marks rows referenced by an automated rule match.</p>'
        )

    parts.append(
        '<div class="table-wrap"><table id="timeline">'
        '<thead><tr>'
        '<th>Time (UTC)</th><th>Account</th><th>Source IP</th>'
        '<th>Action</th><th>Resource</th><th>Evidence</th>'
        '</tr></thead><tbody>'
    )
    for ev in events:
        row_cls = ' class="in-finding"' if ev.evidence in evidence_to_findings else ""
        parts.append(
            f'<tr{row_cls}>'
            f'<td class="mono-cell">{escape(ev.time.isoformat())}</td>'
            f'<td>{escape(ev.account)}</td>'
            f'<td class="mono-cell">{escape(ev.ip)}</td>'
            f'<td>{_action_badge(ev.action)}</td>'
            f'<td class="resource-cell">{escape(ev.resource)}</td>'
            f'<td>{ref(ev)}</td>'
            f'</tr>'
        )
    parts.append('</tbody></table></div>')
    if not events:
        parts.append(
            '<div class="empty-state">'
            '<p class="empty-title">No events loaded</p>'
            '<p class="muted">Import CSV log files containing data records to populate the timeline.</p>'
            '</div>'
        )
    parts.append(
        '<div class="empty-state" id="empty-state" hidden>'
        '<p class="empty-title">No timeline events match &ldquo;<span id="empty-term"></span>&rdquo;</p>'
        '<p class="muted">Try searching by account, source IP, action (for example <code>file_download</code>), '
        'resource (for example <code>forecast.xlsx</code>), or evidence ID (for example <code>S2-R1</code>).</p>'
        '<button type="button" class="btn-secondary" id="empty-clear" style="margin-top:8px">Clear filter</button>'
        '</div>'
        '</section>'
    )

    parts.append(
        '<section class="card" id="sources">'
        '<div class="section-head"><h2>Source inventory</h2>'
        '<span class="section-tag">SHA-256 byte integrity</span></div>'
        '<div class="source-grid">'
    )
    if not sources:
        parts.append('<p class="muted">No source files recorded.</p>')
    for sid, name, digest in sources:
        count = source_counts.get(sid, 0)
        parts.append(
            f'<div class="source-item">'
            f'<div class="source-head"><strong>{escape(sid)} · {escape(name)}</strong>'
            f'<span class="section-tag">{_plural(count, "record")}</span></div>'
            f'<span class="hash-label">SHA-256</span>'
            f'<code class="hash-value">{escape(digest)}</code>'
            f'</div>'
        )
    parts.append(
        '</div>'
        '<p class="integrity-note">SHA-256 hashes identify the exact bytes imported into this report. '
        'Duplicate byte-identical files are skipped during import. Document provenance and chain of custody separately.</p>'
        '</section>'
    )

    parts.append(
        '<section class="card" id="records">'
        '<div class="section-head"><h2>Source records</h2>'
        '<span class="section-tag">Original CSV values preserved</span></div>'
    )
    if not events:
        parts.append('<p class="muted">No source records available.</p>')
    for ev in events:
        src_name = source_names.get(ev.source, ev.source)
        match_labels = evidence_to_findings.get(ev.evidence, [])
        match_pill = (
            f'<span class="section-tag tag-rule">In {escape(", ".join(match_labels))}</span>'
            if match_labels else ""
        )
        field_items = []
        for k, v in ev.raw.items():
            raw_cls = " raw-empty" if v == "" else ""
            tz_note = ""
            if k == "timestamp" and v.strip():
                raw_norm = v.strip()
                if raw_norm.endswith(("Z", "z")):
                    raw_norm = raw_norm[:-1] + "+00:00"
                utc_iso = ev.time.isoformat()
                if raw_norm != utc_iso:
                    tz_note = f'<span class="tz-note">UTC: {escape(utc_iso)}</span>'
            field_items.append(
                f'<div><dt>{escape(k)}</dt>'
                f'<dd><code class="{raw_cls.strip()}">{escape(v)}</code>{tz_note}</dd></div>'
            )
        parts.append(
            f'<article class="record-card" id="{escape(ev.evidence)}" tabindex="-1">'
            f'<div class="record-head">'
            f'<div class="record-meta">'
            f'<span class="record-id">{escape(ev.evidence)}</span>'
            f'<span>{escape(ev.source)} · {escape(src_name)} · data record {ev.record}</span>'
            f'{match_pill}'
            f'<span class="selected-pill">Selected</span>'
            f'</div>'
            f'<div class="record-links">'
            f'<a class="back-link back-findings" href="#findings">&#8593; Back to findings</a>'
            f'<a class="back-link" href="#timeline-section">&#8593; Timeline</a>'
            f'</div>'
            f'</div>'
            f'<dl class="field-grid">{"".join(field_items)}</dl>'
            f'</article>'
        )

    parts.append(
        """</section>
</main>
<footer class="report-footer">Generated locally by DFIR Workbench · No external network requests · All source values preserved as imported.</footer>
</div>
<script>
const query = document.querySelector('#query');
const clearBtn = document.querySelector('#clear-query');
const emptyState = document.querySelector('#empty-state');
const emptyTerm = document.querySelector('#empty-term');
const emptyClear = document.querySelector('#empty-clear');
const printBtn = document.querySelector('#print-btn');
const countOut = document.querySelector('#count');
const rows = Array.from(document.querySelectorAll('#timeline tbody tr'));
const records = Array.from(document.querySelectorAll('.record-card'));

function filterTimeline() {
    const raw = query.value;
    const term = raw.trim().toLowerCase();
    let visible = 0;
    for (const row of rows) {
        const matched = !term || Array.from(row.cells).some(cell => cell.textContent.toLowerCase().includes(term));
        row.hidden = !matched;
        if (matched) visible++;
    }
    countOut.textContent = 'Showing ' + visible + ' of ' + rows.length + ' ' + (rows.length === 1 ? 'event' : 'events');
    clearBtn.disabled = raw.length === 0;
    const showEmpty = rows.length > 0 && visible === 0;
    emptyState.hidden = !showEmpty;
    if (showEmpty) {
        emptyTerm.textContent = raw.trim();
    }
}

function resetFilter() {
    query.value = '';
    filterTimeline();
    query.focus();
}

function clearSelected() {
    for (const card of records) {
        card.classList.remove('is-selected');
    }
}

let lastOrigin = null;

function selectRecordByHash(originId, originLabel) {
    const hash = window.location.hash;
    if (!hash || hash.length < 2) return;
    const id = hash.slice(1);
    const target = document.getElementById(id);
    if (!target || !target.classList.contains('record-card')) return;
    if (!originId && lastOrigin && lastOrigin.targetId === id) {
        originId = lastOrigin.originId;
        originLabel = lastOrigin.originLabel;
    }
    clearSelected();
    target.classList.add('is-selected');
    const backLink = target.querySelector('.back-findings');
    if (backLink) {
        if (originId && originLabel) {
            backLink.setAttribute('href', '#' + originId);
            backLink.textContent = '\u2191 Back to ' + originLabel;
        } else {
            backLink.setAttribute('href', '#findings');
            backLink.textContent = '\u2191 Back to findings';
        }
    }
}

query.addEventListener('input', filterTimeline);
query.addEventListener('keydown', (event) => {
    if (event.key === 'Escape' && query.value) {
        event.preventDefault();
        resetFilter();
    }
});
clearBtn.addEventListener('click', resetFilter);
emptyClear.addEventListener('click', resetFilter);
printBtn.addEventListener('click', () => window.print());

for (const link of document.querySelectorAll('a.ev-link')) {
    link.addEventListener('click', () => {
        const href = link.getAttribute('href') || '';
        const targetId = href.startsWith('#') ? href.slice(1) : '';
        const target = targetId ? document.getElementById(targetId) : null;
        if (!target || !target.classList.contains('record-card')) return;
        const origin = link.dataset.origin || '';
        const originLabel = link.dataset.originLabel || '';
        lastOrigin = { targetId, originId: origin, originLabel };
        clearSelected();
        target.classList.add('is-selected');
        const backLink = target.querySelector('.back-findings');
        if (backLink) {
            if (origin && originLabel) {
                backLink.setAttribute('href', '#' + origin);
                backLink.textContent = '\u2191 Back to ' + originLabel;
            } else {
                backLink.setAttribute('href', '#findings');
                backLink.textContent = '\u2191 Back to findings';
            }
        }
    });
}

window.addEventListener('hashchange', () => selectRecordByHash());
filterTimeline();
selectRecordByHash();
</script>
</body>
</html>
"""
    )
    return "".join(parts)


def format_case_label(label, sources):
    names = ", ".join(name for _, name, _ in sources)
    if label:
        return f"{label} ({names})" if names else label
    return names or "Untitled case"


class DesktopApp:
    """Tkinter desktop launcher with active-case tracking and unsaved-notes protection."""

    def __init__(self, window, preview_dir):
        import tkinter as tk
        from tkinter import filedialog, messagebox, ttk

        self.tk = tk
        self.filedialog = filedialog
        self.messagebox = messagebox
        self.ttk = ttk
        self.window = window
        self.preview_path = Path(preview_dir) / "case.html"

        self.current = None
        self.active_label = ""
        self.saved_notes = ""

        window.title("DFIR Workbench")
        window.minsize(600, 620)
        window.protocol("WM_DELETE_WINDOW", self.on_close)

        container = ttk.Frame(window, padding=20)
        container.pack(fill="both", expand=True)

        header = ttk.Frame(container)
        header.pack(fill="x", pady=(0, 12))
        ttk.Label(header, text="DFIR Workbench", font=("TkDefaultFont", 20, "bold")).pack(anchor="w")
        ttk.Label(
            header,
            text="Offline login and file-access timeline builder for SOC triage.",
        ).pack(anchor="w", pady=(2, 0))

        # Step 1: Load evidence
        load_box = ttk.LabelFrame(container, text="1. Open or import a case", padding=12)
        load_box.pack(fill="x", pady=6)
        btn_row = ttk.Frame(load_box)
        btn_row.pack(fill="x")
        self.sample_button = ttk.Button(btn_row, text="Open sample case", command=self.open_sample_case)
        self.sample_button.pack(side="left", fill="x", expand=True, padx=(0, 6))
        self.import_button = ttk.Button(btn_row, text="Import CSV files…", command=self.prompt_import)
        self.import_button.pack(side="left", fill="x", expand=True, padx=(6, 0))
        ttk.Label(
            load_box,
            text="Select all UTF-8 CSV logs for a case together. Headers: timestamp, account, source_ip, action, resource.",
            wraplength=540,
        ).pack(anchor="w", pady=(8, 0))

        # Step 2: Active case overview
        case_box = ttk.LabelFrame(container, text="2. Active case", padding=12)
        case_box.pack(fill="x", pady=6)
        self.case_name_var = tk.StringVar(value="No case loaded yet")
        self.case_stats_var = tk.StringVar(value="Open the sample case or import CSV files to begin.")
        self.case_sources_var = tk.StringVar(value="")
        ttk.Label(case_box, textvariable=self.case_name_var, font=("TkDefaultFont", 10, "bold"), wraplength=540).pack(anchor="w")
        ttk.Label(case_box, textvariable=self.case_stats_var, wraplength=540).pack(anchor="w", pady=(3, 0))
        ttk.Label(case_box, textvariable=self.case_sources_var, wraplength=540).pack(anchor="w", pady=(2, 8))
        self.preview_button = ttk.Button(
            case_box,
            text="Open report preview in browser",
            command=self.open_preview,
            state="disabled",
        )
        self.preview_button.pack(fill="x")

        # Step 3: Analyst notes
        notes_box = ttk.LabelFrame(container, text="3. Analyst notes", padding=12)
        notes_box.pack(fill="both", expand=True, pady=6)
        ttk.Label(
            notes_box,
            text="Notes are included in exported reports and labeled separately from automated rule matches.",
            wraplength=540,
        ).pack(anchor="w", pady=(0, 6))
        notes_frame = ttk.Frame(notes_box)
        notes_frame.pack(fill="both", expand=True)
        self.notes = tk.Text(notes_frame, height=6, width=58, wrap="word", undo=True)
        scrollbar = ttk.Scrollbar(notes_frame, orient="vertical", command=self.notes.yview)
        self.notes.configure(yscrollcommand=scrollbar.set)
        self.notes.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")
        self.notes.bind("<KeyRelease>", self._on_notes_change)
        self.notes.bind("<<Paste>>", lambda _e: self.window.after_idle(self._update_notes_state))
        self.notes.bind("<<Cut>>", lambda _e: self.window.after_idle(self._update_notes_state))

        self.notes_state_var = tk.StringVar(value="Load a case to attach analyst notes.")
        ttk.Label(notes_box, textvariable=self.notes_state_var).pack(anchor="w", pady=(6, 0))

        # Step 4: Export
        export_box = ttk.LabelFrame(container, text="4. Export standalone report", padding=12)
        export_box.pack(fill="x", pady=6)
        self.save_button = ttk.Button(
            export_box,
            text="Export HTML report…",
            command=self.save_report,
            state="disabled",
        )
        self.save_button.pack(fill="x")
        self.export_path_var = tk.StringVar(value="Exports a single offline HTML file with notes, timeline, hashes, and records.")
        ttk.Label(export_box, textvariable=self.export_path_var, wraplength=540).pack(anchor="w", pady=(6, 0))

        # Status bar
        self.status_var = tk.StringVar(value="Ready — no case loaded.")
        ttk.Label(
            container,
            textvariable=self.status_var,
            relief="sunken",
            padding=(8, 5),
            wraplength=540,
        ).pack(fill="x", pady=(8, 0))

    def get_notes(self):
        return self.notes.get("1.0", "end-1c")

    def has_unsaved_notes(self):
        return self.current is not None and self.get_notes() != self.saved_notes

    def _on_notes_change(self, _event=None):
        self._update_notes_state()

    def _update_notes_state(self):
        if self.current is None:
            self.notes_state_var.set("Load a case to attach analyst notes.")
            return
        if self.has_unsaved_notes():
            self.notes_state_var.set("Unsaved analyst notes — export the report to keep them.")
        elif self.saved_notes.strip():
            self.notes_state_var.set("Analyst notes match the last exported report.")
        else:
            self.notes_state_var.set("No unsaved notes.")

    def _confirm_discard_or_export(self, action_label):
        if not self.has_unsaved_notes():
            return True
        choice = self.messagebox.askyesnocancel(
            "Unsaved analyst notes",
            f"You have unsaved analyst notes for:\n{self.active_label}\n\n"
            f"Export the report before {action_label}?\n"
            "• Yes: Export report first\n"
            "• No: Discard unsaved notes\n"
            "• Cancel: Stay on the current case",
        )
        if choice is None:
            return False
        if choice is True:
            return self.save_report()
        return True

    def open_sample_case(self):
        paths = sorted((ROOT / "samples").glob("*.csv"))
        if not paths:
            self.messagebox.showerror(
                "Sample case missing",
                f"No sample CSV files were found in:\n{ROOT / 'samples'}",
            )
            return False
        return self.open_case(paths, label="Sample case")

    def prompt_import(self):
        paths = self.filedialog.askopenfilenames(
            title="Select CSV log files for one case",
            filetypes=[("CSV logs", "*.csv"), ("All files", "*.*")],
        )
        if paths:
            return self.open_case(paths, label="Imported case")
        return False

    def open_case(self, paths, label=None):
        if not paths:
            return False
        try:
            events, sources = load([Path(p) for p in paths])
            preview_content = report(events, sources)
        except (ValueError, csv.Error, OSError) as exc:
            suffix = (
                f"\n\nActive case preserved: {self.active_label}"
                if self.current is not None
                else "\n\nNo case is currently loaded."
            )
            self.messagebox.showerror("Import failed", f"{exc}{suffix}")
            if self.current is not None:
                self.status_var.set(f"Import failed — kept active case: {self.active_label}")
            else:
                self.status_var.set("Import failed — no case loaded.")
            return False

        if not self._confirm_discard_or_export("switching cases"):
            self.status_var.set(f"Case switch cancelled — kept active case: {self.active_label}")
            return False

        try:
            self.preview_path.write_text(preview_content, encoding="utf-8")
        except OSError as exc:
            self.messagebox.showerror("Preview failed", f"Could not write preview file: {exc}")
            return False

        self.current = (events, sources)
        self.active_label = format_case_label(label, sources)
        self.saved_notes = ""
        self.notes.delete("1.0", "end")

        findings_count = len(investigate(events))
        self.case_name_var.set(self.active_label)
        self.case_stats_var.set(
            f"{_plural(len(events), 'event')} · "
            f"{_plural(len(sources), 'source')} · "
            f"{_plural(findings_count, 'rule match', 'rule matches')}"
        )
        self.case_sources_var.set("Sources: " + " · ".join(f"{sid}: {name}" for sid, name, _ in sources))
        self.export_path_var.set("Not yet exported for this case.")
        self.save_button.configure(state="normal")
        self.preview_button.configure(state="normal")
        self._update_notes_state()
        self.status_var.set(f"Loaded {self.active_label} — preview opened in browser.")
        try:
            opened = webbrowser.open(self.preview_path.as_uri())
        except Exception:
            opened = False
        if not opened:
            self.status_var.set(f"Loaded {self.active_label} — click 'Open report preview' or export HTML.")
        return True

    def open_preview(self):
        if self.current is None:
            return False
        try:
            content = report(*self.current, notes=self.get_notes())
            self.preview_path.write_text(content, encoding="utf-8")
            try:
                webbrowser.open(self.preview_path.as_uri())
            except Exception:
                self.status_var.set(f"Preview written, but could not launch browser for {self.active_label}.")
                return False
            self.status_var.set(f"Opened updated preview for {self.active_label}.")
            return True
        except OSError as exc:
            self.messagebox.showerror("Preview failed", str(exc))
            return False

    def save_report(self):
        if self.current is None:
            return False
        dest = self.filedialog.asksaveasfilename(
            title="Export standalone HTML report",
            defaultextension=".html",
            initialfile="investigation.html",
            filetypes=[("HTML report", "*.html"), ("All files", "*.*")],
        )
        if not dest:
            return False
        notes_text = self.get_notes()
        try:
            content = report(*self.current, notes=notes_text)
            Path(dest).write_text(content, encoding="utf-8")
        except OSError as exc:
            self.messagebox.showerror("Export failed", str(exc))
            self.status_var.set("Export failed — active case and notes preserved.")
            return False
        self.saved_notes = notes_text
        self.export_path_var.set(f"Last saved: {Path(dest).name} ({dest})")
        self._update_notes_state()
        self.status_var.set(f"Report saved to {Path(dest).name}")
        return True

    def on_close(self):
        if self._confirm_discard_or_export("closing"):
            self.window.destroy()


def desktop():
    import tkinter as tk

    with tempfile.TemporaryDirectory() as tmp:
        window = tk.Tk()
        DesktopApp(window, tmp)
        window.mainloop()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("logs", nargs="*", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--notes", type=Path, help="UTF-8 analyst notes for the report")
    args = parser.parse_args()
    if args.output or args.logs or args.notes:
        if not args.logs or not args.output:
            parser.error("supply input CSV files and --output report.html")
        if args.output.exists():
            parser.error("output already exists; choose a new filename")
        try:
            notes = args.notes.read_text(encoding="utf-8") if args.notes else ""
            content = report(*load(args.logs), notes=notes)
            with args.output.open("x", encoding="utf-8") as stream:
                stream.write(content)
        except (ValueError, OSError, csv.Error) as exc:
            parser.exit(1, f"{exc}\n")
    else:
        desktop()
