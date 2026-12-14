"""Combine results/batch/summary.json and every per-run Excel report into one workbook.

    python batch_report.py [--triage results/batch/triage.json]

triage.json (optional): {"<product>|<item>|<scheme>": "verdict text"} — a human/agent
triage note shown next to each failing scheme.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import openpyxl
from openpyxl.styles import Alignment, Font, PatternFill

ROOT = Path(__file__).resolve().parent
OUT = ROOT / "results" / "batch"
HEAD = PatternFill("solid", fgColor="1F3864")
FILLS = {"PASS": "C6EFCE", "FAIL": "FFC7CE", "ERROR": "FFEB9C", "INCONCLUSIVE": "D9D9D9",
         "SKIPPED": "EDEDED", "NOT TESTED": "EDEDED"}


def _header(ws, cols, widths):
    ws.append(cols)
    for i, c in enumerate(ws[1], 1):
        c.font = Font(bold=True, color="FFFFFF")
        c.fill = HEAD
        ws.column_dimensions[c.column_letter].width = widths[i - 1] if i <= len(widths) else 18
    ws.freeze_panes = "A2"


def main(triage_path: str | None) -> Path:
    summary = json.loads((OUT / "summary.json").read_text(encoding="utf-8"))
    triage = json.loads(Path(triage_path).read_text(encoding="utf-8")) if triage_path else {}

    wb = openpyxl.Workbook()
    ov = wb.active
    ov.title = "Overview"
    _header(ov, ["Product", "1Password item", "Driver version", "Scheme", "Result", "PASS", "FAIL",
                 "ERROR", "INCONCLUSIVE", "Triage / why"], [22, 30, 14, 18, 14, 7, 7, 7, 13, 90])
    res = wb.create_sheet("All Results")
    bugs = wb.create_sheet("Bug Candidates")
    _header(bugs, ["Product", "Item", "Severity", "Category", "Scheme", "Title", "Tool says driver bug?",
                   "Triage"], [20, 28, 12, 18, 16, 60, 12, 90])
    res_header_done = False

    for product, info in sorted(summary.items()):
        for run in info.get("runs", []):
            item = run.get("item", "")
            ver = (run.get("driver") or {}).get("version") or info.get("driver_version", "")
            by_scheme: dict[str, dict[str, int]] = {}
            xlsx = run.get("excel_report")
            if xlsx and Path(xlsx).exists():
                ws = openpyxl.load_workbook(xlsx, read_only=True)["Results"]
                rows = list(ws.iter_rows(values_only=True))
                if not res_header_done:
                    _header(res, ["Product", "1Password item"] + list(rows[0]),
                            [20, 28, 11, 12, 16, 26, 30, 36, 34, 40, 22, 12, 60, 50])
                    res_header_done = True
                status_col = list(rows[0]).index("Status")
                for r in rows[1:]:
                    res.append([product, item] + list(r))
                    st = str(r[status_col])
                    res.cell(res.max_row, status_col + 3).fill = PatternFill(
                        "solid", fgColor=FILLS.get(st, "FFFFFF"))
                    c = by_scheme.setdefault(str(r[2]), {})
                    c[st] = c.get(st, 0) + 1
            for scheme, c in by_scheme.items():
                verdict = ("PASS" if c.get("PASS") and not (c.get("FAIL") or c.get("ERROR"))
                           else "FAIL" if c.get("FAIL") else "ERROR" if c.get("ERROR") else "INCONCLUSIVE")
                note = triage.get(f"{product}|{item}|{scheme}", "")
                ov.append([product, item, ver, scheme, verdict, c.get("PASS", 0), c.get("FAIL", 0),
                           c.get("ERROR", 0), c.get("INCONCLUSIVE", 0), note])
                ov.cell(ov.max_row, 5).fill = PatternFill("solid", fgColor=FILLS[verdict])
            reasons = dict(run.get("not_tested") or {})
            if run.get("error") and not reasons:
                reasons["(all)"] = run["error"]
            for scheme, why in reasons.items():
                ov.append([product, item, ver, scheme, "NOT TESTED", None, None, None, None,
                           triage.get(f"{product}|{item}|{scheme}", why)])
                ov.cell(ov.max_row, 5).fill = PatternFill("solid", fgColor=FILLS["NOT TESTED"])
            for b in run.get("bug_candidates", []):
                bugs.append([product, item, b.get("severity"), b.get("category"), b.get("scheme"),
                             b.get("title"), "yes" if b.get("is_bug") else "triage",
                             triage.get(f"{product}|{item}|{b.get('scheme')}", "")])
        if info.get("status") and info.get("status") != "tested" and not info.get("runs"):
            ov.append([product, "", "", "", "NOT TESTED", None, None, None, None, info.get("status")])

    for ws in (ov, bugs):
        for row in ws.iter_rows(min_row=2):
            row[-1].alignment = Alignment(wrap_text=True, vertical="top")
    path = OUT / "batch_auth_report.xlsx"
    wb.save(path)
    return path


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--triage")
    print(main(ap.parse_args().triage))
