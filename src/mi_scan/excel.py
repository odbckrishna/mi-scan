"""The Excel workbook: Summary, one detail sheet per category with rows, Workflow Inventory, Service Principals
and Scan Info.

Totals on the Summary sheet are live formulas over the detail sheets, so a corrected Status or Effort (both have
drop-downs) updates them. openpyxl stores formulas without results; this module computes the same results in
Python and writes them as the formulas' cached values, so the numbers also show in previews and in readers that
do not recalculate. Excel recalculates everything when the file is opened (fullCalcOnLoad). Nothing is protected
or locked.
"""

from __future__ import annotations

import io
import re
import zipfile
from dataclasses import dataclass, field
from datetime import datetime

from openpyxl import Workbook
from openpyxl.cell.cell import ILLEGAL_CHARACTERS_RE
from openpyxl.comments import Comment
from openpyxl.drawing.image import Image as XLImage
from openpyxl.formatting.rule import FormulaRule
from openpyxl.styles import Alignment, Border, Font, PatternFill, Protection, Side
from openpyxl.utils import get_column_letter
from openpyxl.worksheet.datavalidation import DataValidation
from openpyxl.worksheet.table import Table, TableStyleInfo

from mi_scan import APP_NAME, RULES_VERSION, __version__
from mi_scan.effort import EffortConfig
from mi_scan.model import (CATEGORIES, EFFORTS, LARGE, MEDIUM, MIGRATED, NEEDS, NONE, PARTIAL, REVIEW_STATUSES, SMALL,
                           STATUSES, Finding, RepoResult, Workflow)
from mi_scan.rules import RULES
from mi_scan.theme import (EFFORT_COLORS, FILE_PREFIX, FONTS, REPORT_NAME, STATUS_COLORS, TOKENS, logo_aspect, logo_png,
                           tint, xl)

DETAIL_COLUMNS = [
    ("Repository", 24), ("Branch", 16), ("Workflow / Component", 34), ("File path", 42), ("Line(s)", 9),
    ("Current code", 60), ("Auth type found", 32), ("Status", 18), ("Recommended change", 72), ("Effort", 10),
    ("Depends on / Used by", 40), ("Rule ID", 12), ("Link", 10), ("Owner", 18), ("Review status", 16), ("Notes", 36),
]
INVENTORY_COLUMNS = [
    ("Repository", 24), ("Branch", 16), ("Workflow / Component", 40), ("Type", 22), ("Category", 18), ("Kind", 12),
    ("File path", 42), ("Line", 8), ("Depends on", 44), ("Used by", 44), ("Change points", 12), ("Needs change", 12),
    ("Partially migrated", 12), ("Migrated", 11), ("Link", 10),
]
SP_COLUMNS = [
    ("Client ID / identity", 40), ("Tenant ID", 38), ("How it authenticates", 28), ("Status", 18),
    ("Repositories", 34), ("Used in (repository: file:line, rule)", 70), ("Change points", 12), ("Rule IDs", 22),
    ("Notes", 40),
]
# Column letters on the detail sheets that the Summary and Workflow Inventory formulas read.
COL_REPO, COL_BRANCH, COL_COMPONENT, COL_PATH, COL_STATUS, COL_EFFORT = "A", "B", "C", "D", "H", "J"
MAX_CELL = 32000
LIST_LIMIT = 6
SPARE_ROWS = 100  # drop-downs, colours and the per-repository formulas also cover rows people add below the data

_ARIAL = FONTS["excel"]
_TEXT = xl(TOKENS["text"])
_MUTED = xl(TOKENS["text_muted"])
_PRIMARY = xl(TOKENS["primary"])
_ACCENT = xl(TOKENS["accent"])
_UNLOCKED = Protection(locked=False, hidden=False)
_HEADER_FONT = Font(name=_ARIAL, bold=True, color=xl(TOKENS["on_primary"]), size=10)
_HEADER_FILL = PatternFill("solid", fgColor=_PRIMARY)
_BODY_FONT = Font(name=_ARIAL, size=9, color=_TEXT)
_BOLD_FONT = Font(name=_ARIAL, size=9, color=_TEXT, bold=True)
_INPUT_FONT = Font(name=_ARIAL, size=9, color=xl(TOKENS["input"]))
_INPUT_FILL = PatternFill("solid", fgColor=xl(TOKENS["input_fill"]))
_LINK_FONT = Font(name=_ARIAL, size=9, color=_PRIMARY, underline="single")
_WRAP_TOP = Alignment(wrap_text=True, vertical="top")
_TOP = Alignment(vertical="top")
_HEADER_ALIGN = Alignment(wrap_text=True, vertical="center")


@dataclass
class Report:
    """Everything the workbook shows."""

    run_id: str
    created: datetime  # when the scan ran (timezone-aware)
    who: str
    organization: str
    repos: list[RepoResult]
    effort: EffortConfig
    service_principals: list[dict]
    settings: dict = field(default_factory=dict)  # extra lines for Scan Info
    name: str = ""

    @property
    def local_time(self) -> datetime:
        return self.created.astimezone()

    @property
    def filename(self) -> str:
        return f"{FILE_PREFIX}_{self.local_time:%Y-%m-%d_%H%M}.xlsx"


def _clean(value):
    if isinstance(value, str):
        value = ILLEGAL_CHARACTERS_RE.sub("", value)
        if len(value) > MAX_CELL:
            value = value[:MAX_CELL] + "…"
    return value


def _put(ws, row: int, col: int, value, font=_BODY_FONT, align=_TOP, fill=None, fmt: str | None = None):
    """A plain value. Text that starts with '=' stays text (never a formula)."""
    cell = ws.cell(row=row, column=col)
    value = _clean(value)
    cell.value = value
    if isinstance(value, str) and value.startswith("="):
        cell.data_type = "s"
    cell.font = font
    cell.alignment = align
    cell.protection = _UNLOCKED
    if fill is not None:
        cell.fill = fill
    if fmt:
        cell.number_format = fmt
    return cell


class _Formulas:
    """Formula cells and the values computed for them (written as cached values after saving)."""

    def __init__(self):
        self.values: dict[tuple[str, str], object] = {}

    def put(self, ws, row: int, col: int, formula: str, value, font=_BODY_FONT, fmt: str | None = None, fill=None):
        cell = ws.cell(row=row, column=col)
        cell.value = formula
        cell.font = font
        cell.alignment = _TOP
        cell.protection = _UNLOCKED
        if fmt:
            cell.number_format = fmt
        if fill is not None:
            cell.fill = fill
        self.values[(ws.title, cell.coordinate)] = value
        return cell

    def get(self, ws, row: int, col: int, default=0):
        return self.values.get((ws.title, f"{get_column_letter(col)}{row}"), default)


def _q(sheet: str) -> str:
    return "'" + sheet.replace("'", "''") + "'"


def _eq(a, b) -> bool:
    """Excel compares text without regard to case."""
    return str(a or "").lower() == str(b or "").lower()


def _header(ws, row: int, columns: list[tuple[str, int]], set_widths: bool = True) -> None:
    for i, (title, width) in enumerate(columns, start=1):
        _put(ws, row, i, title, font=_HEADER_FONT, align=_HEADER_ALIGN, fill=_HEADER_FILL)
        if set_widths:
            ws.column_dimensions[get_column_letter(i)].width = width
    ws.row_dimensions[row].height = 30


def _print_setup(ws, title_rows: str | None, generated: str) -> None:
    ws.page_setup.orientation = "landscape"
    ws.page_setup.paperSize = ws.PAPERSIZE_A4
    ws.page_setup.fitToWidth = 1
    ws.page_setup.fitToHeight = 0
    ws.sheet_properties.pageSetUpPr.fitToPage = True
    ws.page_margins.left = ws.page_margins.right = 0.4
    ws.page_margins.top = ws.page_margins.bottom = 0.6
    ws.page_margins.header = ws.page_margins.footer = 0.25
    if title_rows:
        ws.print_title_rows = title_rows
    for hf in (ws.oddHeader, ws.evenHeader):
        hf.left.text, hf.left.font, hf.left.color, hf.left.size = "CONFIDENTIAL", "Arial,Bold", _ACCENT[2:], 9
        hf.center.text, hf.center.font, hf.center.color, hf.center.size = REPORT_NAME, "Arial,Bold", _PRIMARY[2:], 9
        hf.right.text, hf.right.font, hf.right.color, hf.right.size = generated, "Arial", _MUTED[2:], 8
    for hf in (ws.oddFooter, ws.evenFooter):
        hf.left.text, hf.left.font, hf.left.color, hf.left.size = "&A", "Arial", _MUTED[2:], 8
        hf.center.text, hf.center.font, hf.center.color, hf.center.size = "Page &P of &N", "Arial", _MUTED[2:], 8
        hf.right.text, hf.right.font, hf.right.color, hf.right.size = f"{APP_NAME} {__version__}", "Arial", _MUTED[2:], 8


def _colour_rules(ws, ref: str, first_cell: str, colours: dict[str, str]) -> None:
    for value, colour in colours.items():
        ws.conditional_formatting.add(ref, FormulaRule(
            formula=[f'{first_cell}="{value}"'], stopIfTrue=True,
            fill=PatternFill("solid", bgColor=xl(tint(colour)), fgColor=xl(tint(colour))),
            font=Font(bold=True, color=_TEXT)))


def _limit(items: list[str]) -> str:
    items = [i for i in items if i]
    if len(items) <= LIST_LIMIT:
        return "; ".join(items)
    return "; ".join(items[:LIST_LIMIT]) + f"; +{len(items) - LIST_LIMIT} more"


def depends_text(depends: list[str], used: list[str]) -> str:
    parts = []
    if depends:
        parts.append("Depends on: " + _limit(depends))
    if used:
        parts.append("Used by: " + _limit(used))
    return "\n".join(parts)


def recommendation_text(f: Finding) -> str:
    text = f.recommendation
    if f.follow_ups:
        text += "\nFollow-up:\n" + "\n".join(f"• {x}" for x in f.follow_ups)
    for note in f.notes:
        text += f"\nNote: {note}"
    return text


def auth_text(f: Finding) -> str:
    text = f.auth
    if f.client_ids:
        text += "\nClient ID: " + ", ".join(f.client_ids[:3])
    elif f.sp_label:
        text += "\nIdentity: " + f.sp_label
    if f.secret_refs:
        text += "\nSecret: " + "; ".join(f.secret_refs[:3])
    return text


# ------------------------------------------------------------------------------------------------- detail sheets


def _detail_sheet(wb, title: str, findings: list[Finding], generated: str) -> int:
    ws = wb.create_sheet(title)
    _header(ws, 1, DETAIL_COLUMNS)
    for col, text in ((14, "Fill in: who will make this change (team or person)."),
                      (15, "Fill in: pick Not started, In progress, Done or Not applicable."),
                      (16, "Fill in: anything the team should know about this change.")):
        ws.cell(row=1, column=col).comment = Comment(text, APP_NAME, width=240, height=60)
    for r, f in enumerate(findings, start=2):
        values = [f.repo, f.branch, f.component, f.path, f.lines, f.code, auth_text(f), f.status,
                  recommendation_text(f), f.effort or (NONE if f.status == MIGRATED else ""),
                  depends_text(f.depends_on, f.used_by), f.rule_id]
        for c, value in enumerate(values, start=1):
            _put(ws, r, c, value, align=_WRAP_TOP if c in (3, 4, 6, 7, 9, 11) else _TOP,
                 font=_BOLD_FONT if c in (8, 10) else _BODY_FONT)
        link = _put(ws, r, 13, "Open" if f.link else "", font=_LINK_FONT if f.link else _BODY_FONT)
        if f.link:
            link.hyperlink = f.link
        for c in (14, 15, 16):
            _put(ws, r, c, None, font=_INPUT_FONT, fill=_INPUT_FILL, align=_WRAP_TOP)
    last = len(findings) + 1
    spare = last + SPARE_ROWS
    ws.freeze_panes = "A2"
    ws.auto_filter.ref = f"A1:P{last}"
    _colour_rules(ws, f"H2:H{spare}", "H2", STATUS_COLORS)
    _colour_rules(ws, f"J2:J{spare}", "J2", EFFORT_COLORS)
    for col, options in (("H", STATUSES), ("J", (*EFFORTS, NONE)), ("O", REVIEW_STATUSES)):
        dv = DataValidation(type="list", formula1='"' + ",".join(options) + '"', allow_blank=True,
                            showErrorMessage=True, showDropDown=False)
        dv.error, dv.errorTitle = f"Pick one of: {', '.join(options)}", "Not in the list"
        dv.add(f"{col}2:{col}{spare}")
        ws.add_data_validation(dv)
    _print_setup(ws, "1:1", generated)
    return spare


def _inventory_sheet(wb, f8: _Formulas, workflows: list[Workflow], detail: dict[str, tuple[int, list[Finding]]],
                     generated: str) -> None:
    ws = wb.create_sheet("Workflow Inventory")
    _header(ws, 1, INVENTORY_COLUMNS)
    for r, w in enumerate(workflows, start=2):
        by_path = w.kind in ("Databricks notebook", "Script", "File")
        values = [w.repo, w.branch, w.label, w.kind, w.category, "Workflow" if w.is_workflow else "Component", w.path,
                  w.line or "", _limit(w.depends_on), _limit(w.used_by)]
        for c, value in enumerate(values, start=1):
            _put(ws, r, c, value, align=_WRAP_TOP if c in (3, 7, 9, 10) else _TOP)
        key_col, key_cell = (COL_PATH, f"$G{r}") if by_path else (COL_COMPONENT, f"$C{r}")
        for c, status in ((11, None), (12, NEEDS), (13, PARTIAL), (14, MIGRATED)):
            terms, value = [], 0
            for sheet, (last, findings) in detail.items():
                def rng(col: str, sheet=sheet, last=last) -> str:
                    return f"{_q(sheet)}!${col}$2:${col}${last}"
                cond = f"({rng(COL_REPO)}=$A{r})*({rng(COL_BRANCH)}=$B{r})*({rng(key_col)}={key_cell})"
                if status:
                    cond += f'*({rng(COL_STATUS)}="{status}")'
                terms.append(f"SUMPRODUCT({cond})")
                value += sum(1 for f in findings if _eq(f.repo, w.repo) and _eq(f.branch, w.branch) and
                             _eq(f.path if by_path else f.component, w.path if by_path else w.label) and
                             (status is None or _eq(f.status, status)))
            f8.put(ws, r, c, "=" + ("+".join(terms) if terms else "0"), value, fmt="0")
        link = _put(ws, r, 15, "Open" if w.link else "", font=_LINK_FONT if w.link else _BODY_FONT)
        if w.link:
            link.hyperlink = w.link
    if not workflows:
        _put(ws, 2, 1, "No workflows or components were found in the scanned branches.")
    last = max(len(workflows) + 1, 2)
    ws.freeze_panes = "A2"
    ws.auto_filter.ref = f"A1:O{last}"
    _print_setup(ws, "1:1", generated)


def _sp_sheet(wb, rows: list[dict], generated: str) -> None:
    ws = wb.create_sheet("Service Principals")
    _header(ws, 1, SP_COLUMNS)
    for r, row in enumerate(rows, start=2):
        uses = row["uses"]
        used = "\n".join(uses[:25]) + (f"\n… and {len(uses) - 25} more" if len(uses) > 25 else "")
        values = [row["identity"], ", ".join(row["tenants"]), ", ".join(row["auth"]), row["status"],
                  "\n".join(row["repos"]), used, row["change_points"], ", ".join(row["rules"]), "; ".join(row["notes"])]
        for c, value in enumerate(values, start=1):
            _put(ws, r, c, value, align=_WRAP_TOP if c in (1, 3, 5, 6, 8, 9) else _TOP,
                 font=_BOLD_FONT if c == 4 else _BODY_FONT, fmt="0" if c == 7 else None)
    if not rows:
        _put(ws, 2, 1, "No service principal usage was found.")
    last = max(len(rows) + 1, 2)
    _colour_rules(ws, f"D2:D{last}", "D2", STATUS_COLORS)
    ws.freeze_panes = "A2"
    ws.auto_filter.ref = f"A1:I{last}"
    _print_setup(ws, "1:1", generated)


def _table(ws, ref: str, name: str) -> None:
    table = Table(displayName=name, ref=ref)
    table.tableStyleInfo = TableStyleInfo(name="TableStyleLight1", showFirstColumn=False, showLastColumn=False,
                                          showRowStripes=False, showColumnStripes=False)
    ws.add_table(table)


def _section(ws, row: int, text: str) -> None:
    _put(ws, row, 1, text, font=Font(name=_ARIAL, size=12, bold=True, color=_PRIMARY))
    ws.row_dimensions[row].height = 20


def _rule_order(rid: str) -> tuple:
    prefix, _, num = rid.partition("-")
    order = ["DBX", "ADF", "CICD", "IAC", "APP", "CFG", "OTH"]
    return (order.index(prefix) if prefix in order else 99, num)


def _scan_info_sheet(wb, report: Report, generated: str) -> None:
    ws = wb.create_sheet("Scan Info")
    for i, w in enumerate([30, 22, 34, 34, 42, 50, 12, 12, 12, 12, 12, 12, 60], start=1):
        ws.column_dimensions[get_column_letter(i)].width = w
    _put(ws, 1, 1, "Scan information", font=Font(name=_ARIAL, size=16, bold=True, color=_PRIMARY))
    row = 3
    _section(ws, row, "Repositories and branches")
    row += 1
    _header(ws, row, [(t, 0) for t in ("Repository", "Organization", "Project", "Branch", "Commit ID", "URL", "Result",
                                       "Files in branch", "Files scanned", "Files skipped", "Change points",
                                       "Duration (s)", "Error / notes")], set_widths=False)
    start = row
    for r in report.repos:
        row += 1
        notes = ([r.error] if r.error else []) + list(r.notes)
        values = [r.name, r.target.organization or "", r.target.project or "", r.target.branch, r.commit,
                  r.target.web_url or r.target.url, "Failed" if r.status == "failed" else "Scanned", r.files_total,
                  r.files_scanned, r.skipped_count, len(r.findings), round(r.duration, 1), "\n".join(notes)]
        for c, value in enumerate(values, start=1):
            _put(ws, row, c, value, align=_WRAP_TOP if c in (5, 6, 13) else _TOP)
    if row == start:
        row += 1
    _table(ws, f"A{start}:M{row}", "ScanRepositories")
    row += 2
    _section(ws, row, "Scan settings")
    settings = [
        ("Scan ID", report.run_id), ("Scan started", report.local_time.strftime("%d %b %Y %H:%M")),
        ("Run by", report.who or "(not known)"), ("Organization", report.organization or "(local folders)"),
        (f"{APP_NAME} version", __version__), ("Rules version", RULES_VERSION), ("Effort rules", report.effort.source),
        ("Days per change point", f"Small {report.effort.days[SMALL]:g}, Medium {report.effort.days[MEDIUM]:g}, "
                                  f"Large {report.effort.days[LARGE]:g} (estimates)"),
        ("Partially migrated effort",
         "one size smaller" if report.effort.partially_migrated == "one_smaller" else "same size"),
        *report.settings.items(),
    ]
    for key, value in settings:
        row += 1
        _put(ws, row, 1, key, font=_BOLD_FONT)
        _put(ws, row, 2, str(value), align=_WRAP_TOP)
    row += 2
    _section(ws, row, "Skipped and failed files")
    row += 1
    _header(ws, row, [("Repository", 0), ("Branch", 0), ("Path", 0), ("Reason", 0)], set_widths=False)
    start = row
    skipped = []
    for r in report.repos:
        if r.status == "failed":
            skipped.append((r.name, r.target.branch, "(whole repository)", f"Scan failed: {r.error}"))
        skipped += [(r.name, r.target.branch, p, reason) for p, reason in r.skipped]
        hidden = r.skipped_count - len(r.skipped)
        if hidden > 0:
            skipped.append((r.name, r.target.branch, "…", f"{hidden} more skipped file(s), not listed one by one"))
    if not skipped:
        skipped = [("", "", "", "No files were skipped.")]
    for item in skipped:
        row += 1
        for c, value in enumerate(item, start=1):
            _put(ws, row, c, value, align=_WRAP_TOP if c in (3, 4) else _TOP)
    _table(ws, f"A{start}:D{row}", "SkippedFiles")
    row += 2
    _section(ws, row, f"Rules (version {RULES_VERSION})")
    row += 1
    _header(ws, row, [(t, 0) for t in ("Rule ID", "Category", "What it finds", "Default status", "Default effort",
                                       "Recommended change")], set_widths=False)
    start = row
    for rid in sorted(RULES, key=_rule_order):
        rule = RULES[rid]
        row += 1
        effort = report.effort.rules.get(rid) or rule.effort
        values = [rid, rule.category if rule.category != "auto" else "Where it is found", rule.title, rule.status,
                  NONE if rule.status == MIGRATED else effort, rule.recommendation]
        for c, value in enumerate(values, start=1):
            _put(ws, row, c, value, align=_WRAP_TOP if c in (3, 6) else _TOP)
    _table(ws, f"A{start}:F{row}", "RulesList")
    ws.freeze_panes = "A3"
    _print_setup(ws, None, generated)


# ------------------------------------------------------------------------------------------------- summary


def _summary_sheet(ws, f8: _Formulas, report: Report, detail: dict[str, tuple[int, list[Finding]]],
                   workflows: list[Workflow], generated: str) -> None:
    for i, w in enumerate([32, 18, 14, 14, 12, 12, 12, 14, 13, 13], start=1):
        ws.column_dimensions[get_column_letter(i)].width = w
    ws.row_dimensions[1].height = 5
    ws.cell(row=1, column=1).fill = PatternFill("solid", fgColor=_ACCENT)  # the red accent bar
    _put(ws, 2, 1, REPORT_NAME, font=Font(name=_ARIAL, size=18, bold=True, color=_PRIMARY))
    ws.row_dimensions[2].height = 30
    _put(ws, 3, 1, "CONFIDENTIAL", font=Font(name=_ARIAL, size=10, bold=True, color=_ACCENT))
    _put(ws, 3, 2, generated, font=Font(name=_ARIAL, size=9, color=_MUTED))
    try:
        img = XLImage(io.BytesIO(logo_png()))
        img.height = 36
        img.width = int(36 * logo_aspect())
        ws.add_image(img, "H1")
    except Exception:  # noqa: BLE001 - a missing or unreadable logo never stops the report
        pass

    row = 5
    _section(ws, row, "Scan details")
    for label, value, fmt in (("Scan date", report.local_time.replace(tzinfo=None), "dd mmm yyyy hh:mm"),
                              ("Run by", report.who or "(not known)", None),
                              ("Organization", report.organization or "(local folders)", None)):
        row += 1
        _put(ws, row, 1, label, font=_BOLD_FONT)
        _put(ws, row, 2, value, fmt=fmt, align=Alignment(horizontal="left", vertical="top"))
    row += 1
    repos_count_row = row
    _put(ws, row, 1, "Repositories scanned", font=_BOLD_FONT)
    row += 1
    failed_row = row
    _put(ws, row, 1, "Repositories failed", font=_BOLD_FONT)
    row += 1
    _put(ws, row, 1, "Rules version", font=_BOLD_FONT)
    _put(ws, row, 2, f"{RULES_VERSION} ({APP_NAME} {__version__})")

    row += 2
    _section(ws, row, "Assumptions (edit to recalculate)")
    weights = {}
    for size in (SMALL, MEDIUM, LARGE):
        row += 1
        _put(ws, row, 1, f"Days per {size} change point", font=_BOLD_FONT)
        cell = _put(ws, row, 2, report.effort.days[size], fill=_INPUT_FILL, fmt="0.0#",
                    font=Font(name=_ARIAL, size=9, bold=True, color=xl(TOKENS["input"])),
                    align=Alignment(horizontal="left", vertical="top"))
        cell.comment = Comment("Rough person-days for one change point of this size (an estimate, from the effort "
                               "rules). Edit it and the estimated days recalculate.", APP_NAME, width=260, height=70)
        weights[size] = f"$B${row}"
    row += 1
    _put(ws, row, 1, "Days are rough estimates for planning, not commitments. Migrated change points need no work.",
         font=Font(name=_ARIAL, size=9, italic=True, color=_MUTED))

    sheets = list(detail)
    findings = [f for _, (_, fs) in detail.items() for f in fs]

    def total(expr: str) -> str:
        return "=" + ("+".join(expr.format(s=_q(s)) for s in sheets) if sheets else "0")

    row += 2
    _section(ws, row, "Totals")
    t: dict[str, tuple[int, float]] = {}
    items = [
        ("Change points", total("(COUNTA({s}!$A:$A)-1)"), len(findings)),
        (NEEDS, total(f'COUNTIF({{s}}!${COL_STATUS}:${COL_STATUS},"{NEEDS}")'), sum(_eq(f.status, NEEDS) for f in findings)),
        (PARTIAL, total(f'COUNTIF({{s}}!${COL_STATUS}:${COL_STATUS},"{PARTIAL}")'), sum(_eq(f.status, PARTIAL) for f in findings)),
        (MIGRATED, total(f'COUNTIF({{s}}!${COL_STATUS}:${COL_STATUS},"{MIGRATED}")'), sum(_eq(f.status, MIGRATED) for f in findings)),
    ]
    for size in (SMALL, MEDIUM, LARGE):
        items.append((f"{size} effort",
                      total(f'COUNTIFS({{s}}!${COL_EFFORT}:${COL_EFFORT},"{size}",{{s}}!${COL_STATUS}:${COL_STATUS},"<>{MIGRATED}")'),
                      sum(_eq(f.effort, size) and not _eq(f.status, MIGRATED) for f in findings)))
    for label, formula, value in items:
        row += 1
        _put(ws, row, 1, label, font=_BOLD_FONT)
        colour = STATUS_COLORS.get(label) or EFFORT_COLORS.get(label.replace(" effort", ""))
        fill = PatternFill("solid", fgColor=xl(tint(colour))) if colour else None
        f8.put(ws, row, 2, formula, value, fmt="0", font=_BOLD_FONT, fill=fill)
        t[label] = (row, value)
    row += 1
    days_value = sum(t[f"{s} effort"][1] * report.effort.days[s] for s in (SMALL, MEDIUM, LARGE))
    _put(ws, row, 1, "Estimated days (rough)", font=_BOLD_FONT)
    f8.put(ws, row, 2, f"=B{t['Small effort'][0]}*{weights[SMALL]}+B{t['Medium effort'][0]}*{weights[MEDIUM]}"
                       f"+B{t['Large effort'][0]}*{weights[LARGE]}", days_value, fmt="0.0", font=_BOLD_FONT)
    row += 1
    cp_row, cp_value = t["Change points"]
    mig_row, mig_value = t[MIGRATED]
    _put(ws, row, 1, "% migrated", font=_BOLD_FONT)
    f8.put(ws, row, 2, f"=IFERROR(B{mig_row}/B{cp_row},0)", (mig_value / cp_value) if cp_value else 0, fmt="0%",
           font=_BOLD_FONT)
    row += 1
    _put(ws, row, 1, "Workflows found", font=_BOLD_FONT)
    f8.put(ws, row, 2, "=COUNTIF('Workflow Inventory'!$F:$F,\"Workflow\")", sum(w.is_workflow for w in workflows),
           fmt="0", font=_BOLD_FONT)

    # The repositories in this scan, with their branch and commit
    row += 2
    _section(ws, row, "Repositories in this scan")
    row += 1
    _header(ws, row, [(t_, 0) for t_ in ("Repository", "Project", "Branch", "Commit", "Result")], set_widths=False)
    list_start = row
    for r in report.repos:
        row += 1
        for c, value in enumerate([r.name, r.target.project or "", r.target.branch, (r.commit or "")[:12],
                                   "Failed" if r.status == "failed" else "Scanned"], start=1):
            _put(ws, row, c, value)
    if not report.repos:
        row += 1
    _table(ws, f"A{list_start}:E{row}", "SummaryRepositories")
    left = Alignment(horizontal="left", vertical="top")
    f8.put(ws, repos_count_row, 2, f"=COUNTA(A{list_start + 1}:A{row})", len(report.repos), fmt="0").alignment = left
    f8.put(ws, failed_row, 2, f'=COUNTIF(E{list_start + 1}:E{row},"Failed")',
           sum(r.status == "failed" for r in report.repos), fmt="0").alignment = left

    # By repository
    row += 2
    _section(ws, row, "By repository")
    row += 1
    _header(ws, row, [(t_, 0) for t_ in ("Repository", "Branch", "Workflows found", "Change points", "Small", "Medium",
                                         "Large", "Estimated days", "% migrated")], set_widths=False)
    repo_start = row
    for r in report.repos:
        row += 1
        _put(ws, row, 1, r.name)
        _put(ws, row, 2, r.target.branch)
        mine = [f for f in findings if _eq(f.repo, r.name) and _eq(f.branch, r.target.branch)]
        wf_count = sum(w.is_workflow and _eq(w.repo, r.name) and _eq(w.branch, r.target.branch) for w in workflows)
        f8.put(ws, row, 3, f"=COUNTIFS('Workflow Inventory'!$A:$A,$A{row},'Workflow Inventory'!$B:$B,$B{row},"
                           f"'Workflow Inventory'!$F:$F,\"Workflow\")", wf_count, fmt="0")

        def repo_sum(extra: str, row=row) -> str:
            terms = []
            for sheet, (last, _) in detail.items():
                def rng(col: str, sheet=sheet, last=last) -> str:
                    return f"{_q(sheet)}!${col}$2:${col}${last}"
                cond = f"({rng(COL_REPO)}=$A{row})*({rng(COL_BRANCH)}=$B{row})"
                if extra:
                    cond += "*" + extra.format(effort=rng(COL_EFFORT), status=rng(COL_STATUS))
                terms.append(f"SUMPRODUCT({cond})")
            return "+".join(terms) if terms else "0"

        f8.put(ws, row, 4, "=" + repo_sum(""), len(mine), fmt="0")
        counts = {}
        for c, size in ((5, SMALL), (6, MEDIUM), (7, LARGE)):
            counts[size] = sum(_eq(f.effort, size) and not _eq(f.status, MIGRATED) for f in mine)
            f8.put(ws, row, c, "=" + repo_sum(f'({{effort}}="{size}")*({{status}}<>"{MIGRATED}")'), counts[size], fmt="0")
        days = sum(counts[s] * report.effort.days[s] for s in (SMALL, MEDIUM, LARGE))
        f8.put(ws, row, 8, f"=E{row}*{weights[SMALL]}+F{row}*{weights[MEDIUM]}+G{row}*{weights[LARGE]}", days, fmt="0.0")
        migrated = sum(_eq(f.status, MIGRATED) for f in mine)
        f8.put(ws, row, 9, f"=IFERROR(({repo_sum(chr(40) + '{status}=' + chr(34) + MIGRATED + chr(34) + chr(41))})/D{row},0)",
               (migrated / len(mine)) if mine else 0, fmt="0%")
    if not report.repos:
        row += 1
    _table(ws, f"A{repo_start}:I{row}", "SummaryByRepository")
    row = _total_row(ws, f8, row, repo_start, first_col=3, findings=findings, weights=weights, report=report)

    # By category
    row += 2
    _section(ws, row, "By category")
    row += 1
    _header(ws, row, [(t_, 0) for t_ in ("Category", "Workflows found", "Change points", "Small", "Medium", "Large",
                                         "Estimated days", "% migrated")], set_widths=False)
    cat_start = row
    for cat in CATEGORIES:
        row += 1
        _put(ws, row, 1, cat)
        items_ = detail.get(cat, (0, []))[1]
        f8.put(ws, row, 2, f"=COUNTIFS('Workflow Inventory'!$E:$E,$A{row},'Workflow Inventory'!$F:$F,\"Workflow\")",
               sum(w.is_workflow and _eq(w.category, cat) for w in workflows), fmt="0")
        q = _q(cat)
        exists = cat in detail
        f8.put(ws, row, 3, f"=COUNTA({q}!$A:$A)-1" if exists else "=0", len(items_), fmt="0")
        counts = {}
        for c, size in ((4, SMALL), (5, MEDIUM), (6, LARGE)):
            counts[size] = sum(_eq(f.effort, size) and not _eq(f.status, MIGRATED) for f in items_)
            formula = (f'=COUNTIFS({q}!${COL_EFFORT}:${COL_EFFORT},"{size}",{q}!${COL_STATUS}:${COL_STATUS},'
                       f'"<>{MIGRATED}")') if exists else "=0"
            f8.put(ws, row, c, formula, counts[size], fmt="0")
        days = sum(counts[s] * report.effort.days[s] for s in (SMALL, MEDIUM, LARGE))
        f8.put(ws, row, 7, f"=D{row}*{weights[SMALL]}+E{row}*{weights[MEDIUM]}+F{row}*{weights[LARGE]}", days, fmt="0.0")
        migrated = sum(_eq(f.status, MIGRATED) for f in items_)
        formula = f'=IFERROR(COUNTIF({q}!${COL_STATUS}:${COL_STATUS},"{MIGRATED}")/C{row},0)' if exists else "=0"
        f8.put(ws, row, 8, formula, (migrated / len(items_)) if items_ else 0, fmt="0%")
    _table(ws, f"A{cat_start}:H{row}", "SummaryByCategory")
    row = _total_row(ws, f8, row, cat_start, first_col=2, findings=findings, weights=weights, report=report)

    # How to use the workbook (the legend for the cells people fill in)
    row += 2
    _section(ws, row, "How to use this workbook")
    for note in (
        "Each detail sheet (Databricks, ADF, CI-CD Pipelines, ...) lists change points: places where a service "
        "principal is used, or where a managed identity already is.",
        "Fill in Owner, Review status and Notes on the detail sheets: the cells with blue text on a light yellow "
        "background. Example: Owner 'Data Platform team', Review status 'In progress', Notes 'Access connector "
        "requested for prod'.",
        "Status and Effort can be corrected with their drop-downs; every total on this sheet is a formula and "
        "recalculates. So do the days per size in Assumptions.",
        "Estimated days = Small x days per Small + Medium x days per Medium + Large x days per Large. Partially "
        "migrated change points count one size smaller; migrated ones need no work.",
        "Secrets are masked as abcd…[n chars]. Client, tenant and object IDs are identifiers and are shown in full.",
        "Workflow Inventory lists jobs, pipelines and triggers with what they depend on and what uses them; Service "
        "Principals lists each identity and every place it is used; Scan Info lists branches, commits, skipped files "
        "and the rules.",
    ):
        row += 1
        _put(ws, row, 1, "• " + note, align=_WRAP_TOP)
        ws.merge_cells(start_row=row, start_column=1, end_row=row, end_column=10)
        ws.row_dimensions[row].height = 26
    ws.freeze_panes = "A4"
    _print_setup(ws, None, generated)


def _total_row(ws, f8: _Formulas, row: int, header_row: int, first_col: int, findings: list[Finding],
               weights: dict, report: Report) -> int:
    """A 'Total' row under a table: workflows, change points, S/M/L, days and % migrated."""
    first, last = header_row + 1, row
    row += 1
    _put(ws, row, 1, "Total", font=_BOLD_FONT)
    wf_col, cp_col = first_col, first_col + 1
    s_col, m_col, l_col, days_col, pct_col = first_col + 2, first_col + 3, first_col + 4, first_col + 5, first_col + 6
    for c in (wf_col, cp_col, s_col, m_col, l_col, days_col):
        letter = get_column_letter(c)
        value = sum(f8.get(ws, r, c) or 0 for r in range(first, last + 1))
        f8.put(ws, row, c, f"=SUM({letter}{first}:{letter}{last})", value, font=_BOLD_FONT,
               fmt="0.0" if c == days_col else "0")
    cp, pct = get_column_letter(cp_col), get_column_letter(pct_col)
    migrated = sum(_eq(f.status, MIGRATED) for f in findings)
    total_cp = f8.get(ws, row, cp_col)
    f8.put(ws, row, pct_col, f"=IFERROR(SUMPRODUCT({pct}{first}:{pct}{last},{cp}{first}:{cp}{last})/{cp}{row},0)",
           (migrated / total_cp) if total_cp else 0, fmt="0%", font=_BOLD_FONT)
    for c in range(1, pct_col + 1):
        ws.cell(row=row, column=c).border = Border(top=Side(style="thin", color=_PRIMARY))
    return row


# ------------------------------------------------------------------------------------------------- workbook


def build_workbook(report: Report) -> bytes:
    wb = Workbook()
    f8 = _Formulas()
    generated = f"Generated {report.local_time:%d %b %Y %H:%M}"
    wb.properties.title = REPORT_NAME
    wb.properties.creator = APP_NAME
    wb.properties.lastModifiedBy = APP_NAME
    wb.properties.subject = "Service principal usage and managed identity migration plan"
    summary = wb.active
    summary.title = "Summary"
    findings = [f for r in report.repos for f in r.findings]
    workflows = [w for r in report.repos for w in r.workflows]
    detail: dict[str, tuple[int, list[Finding]]] = {}
    for cat in CATEGORIES:
        rows = [f for f in findings if f.category == cat]
        if rows:
            rows.sort(key=lambda f: (f.repo.lower(), _status_rank(f.status), f.path.lower(), f.line))
            detail[cat] = (_detail_sheet(wb, cat, rows, generated), rows)
    _inventory_sheet(wb, f8, workflows, detail, generated)
    _sp_sheet(wb, report.service_principals, generated)
    _scan_info_sheet(wb, report, generated)
    _summary_sheet(summary, f8, report, detail, workflows, generated)
    for ws in wb.worksheets:
        ws.protection.sheet = False
        ws.sheet_view.showGridLines = ws.title not in ("Summary", "Scan Info")
    wb.calculation.fullCalcOnLoad = True
    buf = io.BytesIO()
    wb.save(buf)
    return inject_cached_values(buf.getvalue(), f8.values, [ws.title for ws in wb.worksheets])


def _status_rank(status: str) -> int:
    return {NEEDS: 0, PARTIAL: 1, MIGRATED: 2}.get(status, 3)


# ------------------------------------------------------------------------------------------------- cached values

_FORMULA_CELL = re.compile(r'<c r="([A-Z]+[0-9]+)"([^>]*)>(<f>.*?</f>)(?:<v\s*/>|<v></v>)?</c>', re.S)


def _xml_value(value) -> tuple[str, str]:
    """(t attribute, <v> text) for a cached value."""
    if isinstance(value, bool):
        return ' t="b"', "1" if value else "0"
    if isinstance(value, int):
        return "", str(value)
    if isinstance(value, float):
        return "", str(int(value)) if value.is_integer() else repr(value)
    text = str(value).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return ' t="str"', text


def inject_cached_values(data: bytes, values: dict[tuple[str, str], object], titles: list[str]) -> bytes:
    """Write the computed results into the saved file as the formulas' cached values."""
    by_sheet: dict[str, dict[str, object]] = {}
    for (sheet, coord), value in values.items():
        by_sheet.setdefault(sheet, {})[coord] = value
    files = {f"xl/worksheets/sheet{i}.xml": title for i, title in enumerate(titles, start=1)}
    src = zipfile.ZipFile(io.BytesIO(data))
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as dst:
        for item in src.infolist():
            content = src.read(item.filename)
            cells = by_sheet.get(files.get(item.filename, ""), None)
            if cells:
                def repl(m: re.Match, cells=cells) -> str:
                    coord, attrs, formula = m.group(1), m.group(2), m.group(3)
                    if coord not in cells:
                        return m.group(0)
                    t_attr, v = _xml_value(cells[coord])
                    attrs = re.sub(r'\s+t="[^"]*"', "", attrs) + t_attr
                    return f'<c r="{coord}"{attrs}>{formula}<v>{v}</v></c>'

                content = _FORMULA_CELL.sub(repl, content.decode("utf-8")).encode("utf-8")
            dst.writestr(item, content)
    return out.getvalue()
