"""
Reporter — exports test results to Excel (openpyxl) and CSV.

Excel workbook structure:
  Sheet 1 "Summary"  — job metadata + aggregated pass/fail counts per scheme
  Sheet 2 "Results"  — full row-by-row test result table with color coding

Color legend:
  Green   — PASS on a VALID/CONTROL case
  Yellow  — PASS on a mutation (driver correctly rejected bad/missing credentials)
  Red     — FAIL (valid creds failed, or a mutation connected — security finding)
  Orange  — ERROR (timeout / network / infrastructure — no verdict)
  Purple  — INCONCLUSIVE (baseline or control failed, so mutations prove nothing)
  Blue    — SKIPPED
  Blue   (#2980B9)  — Header rows
  Gray   (#ECF0F1)  — Alternating row background
  White  (#FFFFFF)  — Alternating row background
"""
from __future__ import annotations
import csv
import datetime
import io
import logging
from pathlib import Path
from typing import Any

from .models import MutationType, TestJob, TestResult, TestStatus

logger = logging.getLogger(__name__)

# ------------------------------------------------------------------ #
# Excel color palette
# ------------------------------------------------------------------ #
COLOR_HEADER_BG    = "2980B9"   # Blue
COLOR_HEADER_FG    = "FFFFFF"   # White
COLOR_PASS_BG      = "D5F5E3"   # Light green
COLOR_PASS_FG      = "1E8449"   # Dark green
COLOR_FAIL_BG      = "FADBD8"   # Light red
COLOR_FAIL_FG      = "C0392B"   # Dark red
COLOR_EXPECTED_FAIL_BG = "FEF9E7"  # Light yellow — expected fail (security validated)
COLOR_EXPECTED_FAIL_FG = "B7950B"
COLOR_SKIP_BG      = "EBF5FB"   # Light blue
COLOR_SKIP_FG      = "2E86C1"
COLOR_ERROR_BG     = "FDEBD0"   # Light orange — infrastructure error, no verdict
COLOR_ERROR_FG     = "AF601A"
COLOR_INCONCLUSIVE_BG = "E8DAEF"  # Light purple — baseline/control failed
COLOR_INCONCLUSIVE_FG = "6C3483"
COLOR_ROW_EVEN     = "FDFEFE"
COLOR_ROW_ODD      = "F2F3F4"
COLOR_SUMMARY_ACCENT = "1A5276"


class Reporter:
    def __init__(self, results_dir: str | Path = "results"):
        self.results_dir = Path(results_dir)
        self.results_dir.mkdir(parents=True, exist_ok=True)

    # ------------------------------------------------------------------ #
    # Public API
    # ------------------------------------------------------------------ #

    def export_excel(self, job: TestJob, filename: str | None = None, findings: list | None = None) -> str:
        """
        Write an Excel workbook and return its file path.
        """
        try:
            import openpyxl
            from openpyxl.styles import (
                Alignment, Border, Font, PatternFill, Side
            )
            from openpyxl.utils import get_column_letter
        except ImportError:
            raise RuntimeError("openpyxl not installed. Run: pip install openpyxl")

        wb = openpyxl.Workbook()

        # ------ Sheet 1: Summary ------ #
        ws_summary = wb.active
        ws_summary.title = "Summary"
        self._write_summary_sheet(ws_summary, job, openpyxl)

        # ------ Sheet 2: Results ------ #
        ws_results = wb.create_sheet("Results")
        self._write_results_sheet(ws_results, job, openpyxl)

        # ------ Sheet 3: Scheme Breakdown ------ #
        ws_scheme = wb.create_sheet("By Scheme")
        self._write_scheme_breakdown(ws_scheme, job.results, openpyxl)

        if findings is not None:
            self._write_findings_sheet(wb.create_sheet("Bug Candidates"), findings)

        filename = filename or f"auth_test_{job.job_id}_{_ts()}.xlsx"
        path = self.results_dir / filename
        wb.save(path)
        logger.info(f"Excel report saved: {path}")
        return str(path)

    def export_csv(self, job: TestJob, filename: str | None = None) -> str:
        """Write a CSV and return its file path."""
        filename = filename or f"auth_test_{job.job_id}_{_ts()}.csv"
        path = self.results_dir / filename

        with open(path, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow([
                "Case ID", "Label", "Auth Scheme", "Catalog", "Schema",
                "Mutation Type", "Mutated Property", "Expected Outcome",
                "Connected?", "Test Status", "Reason", "Probe Query", "Duration (ms)",
                "Timestamp", "Error Message", "JDBC URL (sanitized)", "Driver Version",
            ])
            for r in job.results:
                writer.writerow([
                    r.case_id, r.label, r.auth_scheme,
                    r.catalog or "", r.schema or "",
                    r.mutation_type.value, r.mutated_property or "",
                    r.expected_outcome.value,
                    "Yes" if r.actual_connected else "No",
                    r.test_status.value, r.reason, r.probe_query,
                    r.duration_ms, r.timestamp,
                    r.error_message or "", r.jdbc_url, job.driver_version,
                ])

        logger.info(f"CSV report saved: {path}")
        return str(path)

    # ------------------------------------------------------------------ #
    # Sheet writers
    # ------------------------------------------------------------------ #

    def _write_summary_sheet(self, ws, job: TestJob, openpyxl) -> None:
        from openpyxl.styles import Alignment, Font, PatternFill, Border, Side
        from openpyxl.utils import get_column_letter

        ws.column_dimensions["A"].width = 30
        ws.column_dimensions["B"].width = 40

        header_fill = PatternFill("solid", fgColor=COLOR_SUMMARY_ACCENT)
        header_font = Font(bold=True, color="FFFFFF", size=16)

        # Title
        ws.merge_cells("A1:B1")
        title_cell = ws["A1"]
        title_cell.value = "Auth Scheme Test Report"
        title_cell.font = header_font
        title_cell.fill = header_fill
        title_cell.alignment = Alignment(horizontal="center", vertical="center")
        ws.row_dimensions[1].height = 35

        # Metadata rows
        meta = [
            ("Job ID", job.job_id),
            ("Driver Class", job.driver_class or "—"),
            ("Driver Version", job.driver_version or "—"),
            ("Edition", (getattr(job, "edition", "") or "jdbc").upper()),
            ("Driver", job.jar_path or "—"),
            ("Status", job.status.value),
            ("Created", job.created_at),
            ("Started", job.started_at or "—"),
            ("Completed", job.completed_at or "—"),
            ("", ""),
            ("Total Cases", job.total_cases),
            ("PASS", job.passed),
            ("FAIL", job.failed),
            ("ERROR", job.errors),
            ("INCONCLUSIVE", job.inconclusive),
            ("SKIPPED", job.skipped),
            ("Pass Rate (of decided)", pass_rate(job.passed, job.failed)),
        ]

        for row_idx, (label, value) in enumerate(meta, start=2):
            label_cell = ws.cell(row=row_idx, column=1, value=label)
            value_cell = ws.cell(row=row_idx, column=2, value=str(value))
            label_cell.font = Font(bold=True)
            if label in ("PASS",):
                value_cell.fill = PatternFill("solid", fgColor=COLOR_PASS_BG)
                value_cell.font = Font(color=COLOR_PASS_FG, bold=True)
            elif label in ("FAIL",):
                value_cell.fill = PatternFill("solid", fgColor=COLOR_FAIL_BG)
                value_cell.font = Font(color=COLOR_FAIL_FG, bold=True)

        # Scheme breakdown table
        row = len(meta) + 3
        hdrs = ["Auth Scheme", "Total", "PASS", "FAIL", "ERROR", "INCONCLUSIVE", "SKIPPED", "Pass Rate"]
        for col, hdr in enumerate(hdrs, start=1):
            c = ws.cell(row=row, column=col, value=hdr)
            c.font = Font(bold=True, color="FFFFFF")
            c.fill = PatternFill("solid", fgColor=COLOR_HEADER_BG)
            c.alignment = Alignment(horizontal="center")

        scheme_stats = self._aggregate_by_scheme(job.results)
        for i, (scheme, s) in enumerate(sorted(scheme_stats.items()), start=1):
            r = row + i
            bg = COLOR_ROW_EVEN if i % 2 == 0 else COLOR_ROW_ODD
            vals = [scheme, s["total"], s["PASS"], s["FAIL"], s["ERROR"], s["INCONCLUSIVE"],
                    s["SKIPPED"], pass_rate(s["PASS"], s["FAIL"])]
            for col, val in enumerate(vals, start=1):
                c = ws.cell(row=r, column=col, value=val)
                c.fill = PatternFill("solid", fgColor=bg)
                c.alignment = Alignment(horizontal="center")

        ws.column_dimensions["A"].width = 35
        ws.column_dimensions["B"].width = 12
        ws.column_dimensions["C"].width = 12
        ws.column_dimensions["D"].width = 12
        ws.column_dimensions["E"].width = 14


    def _write_results_sheet(self, ws, job: TestJob, openpyxl) -> None:
        from openpyxl.styles import Alignment, Font, PatternFill

        headers = [
            "Date", "Version", "AuthScheme",
            "Test Scenario", "Test Case", "Test Data",
            "Expected Result", "Error Message", "Actual Result",
            "Status", "Observation", "Probe Query",
        ]
        col_widths = [12, 18, 18, 38, 45, 42, 38, 60, 24, 16, 60, 40]

        for col_idx, (hdr, w) in enumerate(zip(headers, col_widths), start=1):
            cell = ws.cell(row=1, column=col_idx, value=hdr)
            cell.font = Font(bold=True, color=COLOR_HEADER_FG)
            cell.fill = PatternFill("solid", fgColor=COLOR_HEADER_BG)
            cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
            ws.column_dimensions[_col_letter(col_idx)].width = w
        ws.row_dimensions[1].height = 28
        ws.freeze_panes = "A2"

        for row_idx, r in enumerate(job.results, start=2):
            bg, fg = _status_colors(r)
            row_bg = PatternFill("solid", fgColor=bg)
            status_font = Font(bold=True, color=fg)

            values = [
                r.timestamp.split("T")[0] if r.timestamp else "",
                job.driver_version,
                r.auth_scheme,
                _test_scenario(r),
                _test_case_label(r),
                _test_data(r),
                _expected_result(r),
                r.error_message or "",
                _actual_result(r),
                r.test_status.value,
                r.reason,
                r.probe_query,
            ]
            for col_idx, val in enumerate(values, start=1):
                cell = ws.cell(row=row_idx, column=col_idx, value=val)
                cell.fill = row_bg
                cell.alignment = Alignment(vertical="top", wrap_text=True)
                if col_idx == 10:
                    cell.font = status_font
                    cell.alignment = Alignment(horizontal="center", vertical="top")

    def _write_scheme_breakdown(self, ws, results: list[TestResult], openpyxl) -> None:
        from openpyxl.styles import Alignment, Font, PatternFill

        stats = self._aggregate_by_scheme(results)
        mutation_types = [mt.value for mt in MutationType]
        statuses = [st.value for st in TestStatus]

        headers = ["Auth Scheme", "Total"] + mutation_types + statuses + ["Pass Rate"]
        for col_idx, hdr in enumerate(headers, start=1):
            c = ws.cell(row=1, column=col_idx, value=hdr)
            c.font = Font(bold=True, color=COLOR_HEADER_FG)
            c.fill = PatternFill("solid", fgColor=COLOR_HEADER_BG)
            c.alignment = Alignment(horizontal="center")
            ws.column_dimensions[_col_letter(col_idx)].width = 18

        for row_idx, (scheme, s) in enumerate(sorted(stats.items()), start=2):
            bg = COLOR_ROW_EVEN if row_idx % 2 == 0 else COLOR_ROW_ODD
            row_fill = PatternFill("solid", fgColor=bg)
            vals = ([scheme, s["total"]]
                    + [s.get(mt, 0) for mt in mutation_types]
                    + [s.get(st, 0) for st in statuses]
                    + [pass_rate(s["PASS"], s["FAIL"])])
            for col_idx, val in enumerate(vals, start=1):
                c = ws.cell(row=row_idx, column=col_idx, value=val)
                c.fill = row_fill
                c.alignment = Alignment(horizontal="center")

    def _write_findings_sheet(self, ws, findings: list) -> None:
        from openpyxl.styles import Alignment, Font, PatternFill
        headers = ["ID", "Severity", "Category", "Scheme", "Title", "Detail", "Expected", "Actual",
                   "Affected cases", "Evidence (secrets masked)", "Driver bug?"]
        widths = [6, 13, 20, 14, 50, 60, 36, 36, 40, 70, 12]
        for col, (h, w) in enumerate(zip(headers, widths), start=1):
            c = ws.cell(row=1, column=col, value=h)
            c.font = Font(bold=True, color=COLOR_HEADER_FG)
            c.fill = PatternFill("solid", fgColor=COLOR_HEADER_BG)
            ws.column_dimensions[_col_letter(col)].width = w
        ws.freeze_panes = "A2"
        if not findings:
            ws.cell(row=2, column=1, value="No driver bugs detected.")
            return
        sev_color = {"Critical": COLOR_FAIL_BG, "High": COLOR_FAIL_BG, "Medium": COLOR_ERROR_BG,
                     "Low": COLOR_EXPECTED_FAIL_BG}
        for i, f in enumerate(findings, start=2):
            vals = [f.id, f.severity, f.category, f.scheme, f.title, f.detail, f.expected, f.actual,
                    "\n".join(f.cases), "\n".join(f.evidence), "Yes" if f.is_bug else "Needs triage"]
            fill = PatternFill("solid", fgColor=sev_color.get(f.severity, COLOR_SKIP_BG))
            for col, v in enumerate(vals, start=1):
                c = ws.cell(row=i, column=col, value=v)
                c.fill = fill
                c.alignment = Alignment(vertical="top", wrap_text=True)

    # ------------------------------------------------------------------ #
    # Aggregation helpers
    # ------------------------------------------------------------------ #

    def _aggregate_by_scheme(self, results: list[TestResult]) -> dict[str, dict]:
        stats: dict[str, dict] = {}
        for r in results:
            s = stats.setdefault(r.auth_scheme, {"total": 0, **{st.value: 0 for st in TestStatus}})
            s["total"] += 1
            s[r.mutation_type.value] = s.get(r.mutation_type.value, 0) + 1
            s[r.test_status.value] += 1
        return stats


def pass_rate(passed: int, failed: int) -> str:
    """Pass rate over decided cases only (PASS + FAIL); ERROR/INCONCLUSIVE/SKIPPED excluded."""
    decided = passed + failed
    return f"{passed / decided * 100:.1f}%" if decided else "—"


def _status_colors(r: TestResult) -> tuple[str, str]:
    st = r.test_status
    if st == TestStatus.PASS:
        if r.mutation_type in (MutationType.MISSING_PROPERTY, MutationType.INVALID_VALUE):
            return COLOR_EXPECTED_FAIL_BG, COLOR_EXPECTED_FAIL_FG
        return COLOR_PASS_BG, COLOR_PASS_FG
    if st == TestStatus.FAIL:
        return COLOR_FAIL_BG, COLOR_FAIL_FG
    if st == TestStatus.ERROR:
        return COLOR_ERROR_BG, COLOR_ERROR_FG
    if st == TestStatus.INCONCLUSIVE:
        return COLOR_INCONCLUSIVE_BG, COLOR_INCONCLUSIVE_FG
    return COLOR_SKIP_BG, COLOR_SKIP_FG


def _test_scenario(r: TestResult) -> str:
    return {
        MutationType.VALID: "Test with Valid Credentials",
        MutationType.CONTROL: "Control: valid credentials with an empty token cache",
        MutationType.MISSING_PROPERTY: "Not passing required connection property",
        MutationType.INVALID_VALUE: "Test with invalid credentials",
    }.get(r.mutation_type, r.mutation_type.value)


def _test_case_label(r: TestResult) -> str:
    # Strip the "Scheme | " prefix from labels like "OAuth | Missing OAuthClientId"
    label = r.label
    if " | " in label:
        label = label.split(" | ", 1)[1]
    return label


def _test_data(r: TestResult) -> str:
    prop = r.mutated_property or ""
    if r.mutation_type == MutationType.VALID:
        return f"Enter all supplied connection properties for {r.auth_scheme}"
    if r.mutation_type == MutationType.CONTROL:
        return "Same as valid, but OAuth token cache isolated (empty)"
    if r.mutation_type == MutationType.MISSING_PROPERTY:
        return f"Do not enter {prop}"
    if r.mutation_type == MutationType.INVALID_VALUE:
        return f"Enter Invalid {prop}"
    return ""


def _expected_result(r: TestResult) -> str:
    if r.mutation_type in (MutationType.VALID, MutationType.CONTROL):
        return "Connection and probe query must succeed"
    return "It must not allow to login"


def _actual_result(r: TestResult) -> str:
    if r.test_status == TestStatus.SKIPPED:
        return "Not run"
    if r.test_status == TestStatus.INCONCLUSIVE and not r.error_message and not r.actual_connected:
        return "Not run"
    if r.actual_connected:
        return "Connection successful"
    return "Unable to login"


def _ts() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d_%H%M%S")


def _col_letter(col_idx: int) -> str:
    from openpyxl.utils import get_column_letter
    return get_column_letter(col_idx)
