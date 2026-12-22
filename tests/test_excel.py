"""The Excel workbook: sheets, headers, filters, frozen panes, drop-downs, print setup, and Summary formulas that
match the scan totals (also after a Status or an Assumption is changed). Formulas are evaluated with xlsx_eval."""

from __future__ import annotations

import io
import re
from datetime import datetime, timezone

import pytest
from openpyxl import load_workbook

from conftest import CID, demo_secrets
from mi_scan import RULES_VERSION
from mi_scan.effort import EffortConfig
from mi_scan.effort import apply as apply_effort
from mi_scan.excel import DETAIL_COLUMNS, INVENTORY_COLUMNS, SP_COLUMNS, Report, build_workbook
from mi_scan.model import CATEGORIES, EFFORTS, LARGE, MEDIUM, MIGRATED, NEEDS, NONE, PARTIAL, SMALL, STATUSES, Finding, RepoResult, Target
from mi_scan.resolve import service_principals
from mi_scan.rules import RULES
from mi_scan.runs import report, settings_info
from mi_scan.summary import summarize
from xlsx_eval import Evaluator, evaluate_workbook

TAIL = ["Workflow Inventory", "Service Principals", "Scan Info"]


@pytest.fixture(scope="module")
def demo_book(demo_run):
    s, state, effort = demo_run
    rep = report(state.id, state.created, state.who, state.organization, state.repos, effort, settings_info(s), state.name)
    return rep, build_workbook(rep), summarize(state.repos, effort)


def open_book(data: bytes, cached: bool = False):
    return load_workbook(io.BytesIO(data), data_only=cached)


def label_row(ws, label: str, col: int = 1) -> int:
    for row in range(1, ws.max_row + 1):
        if ws.cell(row=row, column=col).value == label:
            return row
    raise AssertionError(f"'{label}' not found on {ws.title}")


def summary_figures(wb) -> dict[str, object]:
    ws, ev = wb["Summary"], Evaluator(wb)
    labels = ["Change points", NEEDS, PARTIAL, MIGRATED, "Small effort", "Medium effort", "Large effort",
              "Estimated days (rough)", "% migrated", "Workflows found", "Repositories scanned", "Repositories failed"]
    return {label: ev.cell("Summary", f"B{label_row(ws, label)}") for label in labels}


def synthetic_report(findings: list[Finding], effort: EffortConfig | None = None) -> Report:
    target = Target(url="https://dev.azure.com/contoso/Data/_git/lake", branch="main", provider="azure",
                    organization="contoso", project="Data", repository="lake",
                    web_url="https://dev.azure.com/contoso/Data/_git/lake")
    repo = RepoResult(target=target, status="done", commit="0123456789abcdef", findings=findings)
    for f in findings:
        f.repo, f.branch = repo.name, "main"
    effort = effort or EffortConfig()
    apply_effort(findings, effort)
    return Report(run_id="t", created=datetime(2026, 12, 22, 9, 30, tzinfo=timezone.utc), who="tester",
                  organization="contoso", repos=[repo], effort=effort, service_principals=service_principals([repo]))


def make_finding(rule_id: str = "APP-001", status: str = NEEDS, code: str = "cred = ClientSecretCredential(t, c, s)",
                 path: str = "src/app.py", link: str = "") -> Finding:
    r = RULES[rule_id]
    return Finding(rule_id=rule_id, category="Application Code", path=path, line=3, end_line=3, code=code, auth=r.auth,
                   status=status, recommendation=r.recommendation, client_ids=[CID], credential="secret", link=link)


# ---------------------------------------------------------------------------------------------- structure

def test_sheets_in_order(demo_book):
    rep, data, _ = demo_book
    findings = [f for r in rep.repos for f in r.findings]
    categories = [c for c in CATEGORIES if any(f.category == c for f in findings)]
    assert open_book(data).sheetnames == ["Summary", *categories, *TAIL]


def test_detail_sheets(demo_book):
    rep, data, _ = demo_book
    wb = open_book(data)
    findings = [f for r in rep.repos for f in r.findings]
    for cat in CATEGORIES:
        rows = [f for f in findings if f.category == cat]
        if not rows:
            assert cat not in wb.sheetnames
            continue
        ws = wb[cat]
        assert [c.value for c in ws[1]] == [title for title, _ in DETAIL_COLUMNS]
        assert ws.freeze_panes == "A2"
        assert ws.auto_filter.ref == f"A1:P{len(rows) + 1}"
        assert ws.max_row == len(rows) + 1
        covered = {str(dv.sqref).split(":")[0][0] for dv in ws.data_validations.dataValidation}
        assert covered == {"H", "J", "O"}  # Status, Effort, Review status
        for row in ws.iter_rows(min_row=2, values_only=True):
            status, effort = row[7], row[9]
            assert status in STATUSES
            assert effort == NONE if status == MIGRATED else effort in EFFORTS
            assert row[13:16] == (None, None, None)  # Owner, Review status, Notes: for the team to fill in
        assert not ws.protection.sheet


def test_print_setup_and_headers(demo_book):
    wb = open_book(demo_book[1])
    for ws in wb.worksheets:
        assert ws.page_setup.orientation == "landscape", ws.title
        assert ws.page_setup.fitToWidth == 1 and ws.sheet_properties.pageSetUpPr.fitToPage
        assert ws.oddHeader.left.text == "CONFIDENTIAL"
        assert ws.oddFooter.center.text == "Page &P of &N"
        assert not ws.protection.sheet
    assert wb.calculation.fullCalcOnLoad


def test_inventory_and_service_principals_sheets(demo_book):
    rep, data, _ = demo_book
    wb = open_book(data)
    inv, sps = wb["Workflow Inventory"], wb["Service Principals"]
    assert [c.value for c in inv[1]] == [t for t, _ in INVENTORY_COLUMNS]
    assert inv.max_row == sum(len(r.workflows) for r in rep.repos) + 1
    assert [c.value for c in sps[1]] == [t for t, _ in SP_COLUMNS]
    assert sps.max_row == len(rep.service_principals) + 1
    assert inv.freeze_panes == sps.freeze_panes == "A2"


def test_scan_info_sheet(demo_book):
    rep, data, _ = demo_book
    ws = open_book(data)["Scan Info"]
    values = [c for row in ws.iter_rows(values_only=True) for c in row if c is not None]
    for r in rep.repos:
        assert r.commit in values
    assert RULES_VERSION in values
    assert set(RULES) <= set(values)  # every rule is listed
    assert "assets/architecture.png" in values  # a skipped file, with its reason
    assert {t.displayName for t in ws.tables.values()} == {"ScanRepositories", "SkippedFiles", "RulesList"}


def test_file_name(demo_book):
    assert re.fullmatch(r"MI-Migration-Scan_\d{4}-\d{2}-\d{2}_\d{4}\.xlsx", demo_book[0].filename)


# ---------------------------------------------------------------------------------------------- formulas

def test_summary_formulas_match_the_scan(demo_book):
    rep, data, summary = demo_book
    t = summary["totals"]
    got = summary_figures(open_book(data))
    assert got["Change points"] == t["change_points"]
    assert (got[NEEDS], got[PARTIAL], got[MIGRATED]) == (t["needs"], t["partial"], t["migrated"])
    assert (got["Small effort"], got["Medium effort"], got["Large effort"]) == (t["small"], t["medium"], t["large"])
    assert got["Estimated days (rough)"] == pytest.approx(t["days"])
    assert got["% migrated"] == pytest.approx(t["pct_migrated"])
    assert got["Workflows found"] == t["workflows"]
    assert got["Repositories scanned"] == t["repositories"] and got["Repositories failed"] == t["failed"]


def test_per_repository_and_category_tables_match_the_scan(demo_book):
    rep, data, summary = demo_book
    wb = open_book(data)
    ws, ev = wb["Summary"], Evaluator(wb)
    for r in summary["per_repo"]:
        # "Repositories in this scan" lists the repository first; the "By repository" table is the second place.
        rows = [n for n in range(1, ws.max_row + 1) if ws.cell(row=n, column=1).value == r["repository"]]
        by_repo = rows[1]
        assert ws.cell(row=by_repo, column=2).value == r["branch"]
        assert ev.cell("Summary", f"D{by_repo}") == r["change_points"]
        assert [ev.cell("Summary", f"{c}{by_repo}") for c in "EFG"] == [r["small"], r["medium"], r["large"]]
        assert ev.cell("Summary", f"H{by_repo}") == pytest.approx(r["days"])
        assert ev.cell("Summary", f"C{by_repo}") == r["workflows"]
    for c in summary["per_category"]:
        row = label_row(ws, c["category"])
        assert ev.cell("Summary", f"C{row}") == c["change_points"], c["category"]
        assert ev.cell("Summary", f"G{row}") == pytest.approx(c["days"])
        assert ev.cell("Summary", f"B{row}") == c["workflows"]


def test_cached_values_are_the_formula_results(demo_book):
    """Previews and readers that do not recalculate show the same numbers as Excel."""
    data = demo_book[1]
    computed = evaluate_workbook(open_book(data))
    cached = open_book(data, cached=True)
    assert computed
    for (sheet, coord), value in computed.items():
        assert cached[sheet][coord].value == pytest.approx(value), f"{sheet}!{coord}"


def test_evaluator_handles_formulas_in_any_order(demo_book):
    """A formula that refers to other formula cells gives the same result whether or not they were evaluated first."""
    data = demo_book[1]
    in_order = evaluate_workbook(open_book(data))
    wb = open_book(data)
    backwards = Evaluator(wb)
    for (sheet, coord) in reversed(list(in_order)):
        assert backwards.cell(sheet, coord) == pytest.approx(in_order[(sheet, coord)]), f"{sheet}!{coord}"


def test_changing_a_status_updates_the_summary(demo_book):
    rep, data, _ = demo_book
    wb = open_book(data)
    before = summary_figures(wb)
    sheet = next(ws for ws in wb.worksheets[1:] if ws.title not in TAIL and
                 any(ws.cell(row=r, column=8).value == NEEDS for r in range(2, ws.max_row + 1)))
    row = next(r for r in range(2, sheet.max_row + 1) if sheet.cell(row=r, column=8).value == NEEDS)
    effort = sheet.cell(row=row, column=10).value
    sheet.cell(row=row, column=8).value = MIGRATED  # the team found it is already migrated
    after = summary_figures(wb)
    assert after[NEEDS] == before[NEEDS] - 1 and after[MIGRATED] == before[MIGRATED] + 1
    assert after[f"{effort} effort"] == before[f"{effort} effort"] - 1
    assert after["Estimated days (rough)"] == pytest.approx(before["Estimated days (rough)"] - rep.effort.days[effort])
    assert after["% migrated"] > before["% migrated"]


def test_changing_an_effort_and_the_assumptions_updates_the_days(demo_book):
    rep, data, summary = demo_book
    wb = open_book(data)
    ws = wb["Summary"]
    t = summary["totals"]
    ws[f"B{label_row(ws, 'Days per Small change point')}"].value = 1
    ws[f"B{label_row(ws, 'Days per Large change point')}"].value = 10
    days = summary_figures(wb)["Estimated days (rough)"]
    assert days == pytest.approx(t["small"] * 1 + t["medium"] * rep.effort.days[MEDIUM] + t["large"] * 10)


# ---------------------------------------------------------------------------------------------- content

def test_no_secret_value_in_the_workbook(demo_book):
    secrets = demo_secrets()
    assert secrets
    wb = open_book(demo_book[1])
    for ws in wb.worksheets:
        for row in ws.iter_rows(values_only=True):
            for value in row:
                if isinstance(value, str):
                    assert not any(s in value for s in secrets), f"secret in {ws.title}: {value[:80]}"


def test_text_that_looks_like_a_formula_stays_text():
    code = '=HYPERLINK("https://evil.example","click")'
    data = build_workbook(synthetic_report([make_finding(code=code)]))
    cell = open_book(data)["Application Code"]["F2"]
    assert cell.value == code and cell.data_type == "s"


def test_links_open_the_file_in_azure_repos():
    link = "https://dev.azure.com/contoso/Data/_git/lake?path=/src/app.py&version=GBmain&line=3"
    ws = open_book(build_workbook(synthetic_report([make_finding(link=link)])))["Application Code"]
    assert ws["M2"].value == "Open" and ws["M2"].hyperlink.target == link


def test_partially_migrated_counts_one_size_smaller():
    findings = [make_finding("DBX-002", PARTIAL, path="mounts/m.py"), make_finding("APP-001", NEEDS),
                make_finding("APP-M01", MIGRATED, path="src/mi.py")]
    rep = synthetic_report(findings)
    assert [f.effort for f in findings] == [MEDIUM, MEDIUM, NONE]  # Large -> Medium
    got = summary_figures(open_book(build_workbook(rep)))
    assert (got["Small effort"], got["Medium effort"], got["Large effort"]) == (0, 2, 0)
    assert got["Estimated days (rough)"] == pytest.approx(4.0)
    assert got["% migrated"] == pytest.approx(1 / 3)


def test_empty_scan_still_makes_a_workbook():
    rep = Report(run_id="t", created=datetime.now(timezone.utc), who="", organization="", repos=[],
                 effort=EffortConfig(), service_principals=[])
    wb = open_book(build_workbook(rep))
    assert wb.sheetnames == ["Summary", *TAIL]
    got = summary_figures(wb)
    assert got["Change points"] == 0 and got["Estimated days (rough)"] == 0 and got["% migrated"] == 0
    assert wb["Workflow Inventory"]["A2"].value.startswith("No workflows")
    assert wb["Service Principals"]["A2"].value.startswith("No service principal")


def test_weights_from_a_custom_effort_file_are_the_assumptions():
    effort = EffortConfig(days={SMALL: 1.0, MEDIUM: 3.0, LARGE: 8.0})
    rep = synthetic_report([make_finding("APP-001"), make_finding("DBX-002", path="mounts/m.py")], effort)
    wb = open_book(build_workbook(rep))
    ws = wb["Summary"]
    assert ws[f"B{label_row(ws, 'Days per Medium change point')}"].value == 3.0
    assert summary_figures(wb)["Estimated days (rough)"] == pytest.approx(3.0 + 8.0)
    assert LARGE in [f.effort for f in rep.repos[0].findings]
