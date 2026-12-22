"""The management numbers: totals, per repository and per category. The dashboard shows them and the workbook's
Summary sheet computes the same figures with formulas (these values are also written as the formulas' cached
results, so both always agree)."""

from __future__ import annotations

from mi_scan.effort import EffortConfig
from mi_scan.model import CATEGORIES, LARGE, MEDIUM, MIGRATED, NEEDS, PARTIAL, SMALL, Finding, RepoResult


def _counts(findings: list[Finding], workflows: int, cfg: EffortConfig) -> dict:
    needs = sum(f.status == NEEDS for f in findings)
    partial = sum(f.status == PARTIAL for f in findings)
    migrated = sum(f.status == MIGRATED for f in findings)
    small = sum(f.effort == SMALL and f.status != MIGRATED for f in findings)
    medium = sum(f.effort == MEDIUM and f.status != MIGRATED for f in findings)
    large = sum(f.effort == LARGE and f.status != MIGRATED for f in findings)
    total = len(findings)
    days = small * cfg.days[SMALL] + medium * cfg.days[MEDIUM] + large * cfg.days[LARGE]
    return {"workflows": workflows, "change_points": total, "needs": needs, "partial": partial, "migrated": migrated,
            "small": small, "medium": medium, "large": large, "days": round(days, 2),
            "pct_migrated": (migrated / total) if total else 0.0}


def summarize(repos: list[RepoResult], cfg: EffortConfig) -> dict:
    all_findings = [f for r in repos for f in r.findings]
    workflows = [w for r in repos for w in r.workflows]
    per_repo = []
    for r in repos:
        row = _counts(r.findings, sum(w.is_workflow for w in r.workflows), cfg)
        row.update({"repository": r.name, "branch": r.target.branch, "project": r.target.project or "",
                    "organization": r.target.organization or "", "status": r.status, "error": r.error,
                    "commit": r.commit, "url": r.target.web_url or ""})
        per_repo.append(row)
    per_category = []
    for cat in CATEGORIES:
        items = [f for f in all_findings if f.category == cat]
        wf = sum(w.is_workflow and w.category == cat for w in workflows)
        row = _counts(items, wf, cfg)
        row["category"] = cat
        per_category.append(row)
    totals = _counts(all_findings, sum(w.is_workflow for w in workflows), cfg)
    totals.update({"repositories": len(repos), "failed": sum(r.status == "failed" for r in repos),
                   "components": sum(not w.is_workflow for w in workflows)})
    return {"totals": totals, "per_repo": per_repo, "per_category": per_category,
            "weights": {k: cfg.days[k] for k in (SMALL, MEDIUM, LARGE)}, "effort_source": cfg.source,
            "partially_migrated": cfg.partially_migrated}
