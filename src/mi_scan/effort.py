"""Effort estimation: Small / Medium / Large per change point, from one editable YAML file.

The bundled effort.yaml lists every rule with its effort, the rough person-days per size and path / category
overrides. Copy it (`mi-scan effort-template > my-effort.yaml`), edit it and point MI_EFFORT_CONFIG at the copy.
Migrated change points need no work: their effort is "None" and they add no days.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from functools import lru_cache
from importlib import resources
from pathlib import Path

import yaml

from mi_scan.model import EFFORTS, LARGE, MEDIUM, MIGRATED, NONE, PARTIAL, SMALL, Finding
from mi_scan.rules import RULES

DEFAULT_DAYS = {SMALL: 0.5, MEDIUM: 2.0, LARGE: 5.0}
_ORDER = {SMALL: 0, MEDIUM: 1, LARGE: 2}


class EffortConfigError(ValueError):
    pass


@dataclass
class EffortConfig:
    days: dict[str, float] = field(default_factory=lambda: dict(DEFAULT_DAYS))
    partially_migrated: str = "one_smaller"  # one_smaller | same
    rules: dict[str, str] = field(default_factory=dict)
    categories: dict[str, str] = field(default_factory=dict)
    paths: list[tuple[str, str]] = field(default_factory=list)
    source: str = "built-in effort.yaml"

    def effort_for(self, finding: Finding) -> str:
        if finding.status == MIGRATED:
            return NONE
        size = None
        for pattern, effort in self.paths:
            if _glob(pattern).match(finding.path.lower()):
                size = effort
                break
        if size is None:
            size = self.categories.get(finding.category)
        if size is None:
            sizes = []
            for rid in (r.strip() for r in finding.rule_id.split(",")):
                value = self.rules.get(rid) or (RULES[rid].effort if rid in RULES else None)
                if value in _ORDER:
                    sizes.append(value)
            size = max(sizes, key=_ORDER.get) if sizes else MEDIUM
        if finding.status == PARTIAL and self.partially_migrated == "one_smaller":
            size = EFFORTS[max(0, _ORDER[size] - 1)]
        return size

    def days_for(self, effort: str) -> float:
        return float(self.days.get(effort, 0.0)) if effort in _ORDER else 0.0

    def to_dict(self) -> dict:
        return {"days": dict(self.days), "partially_migrated": self.partially_migrated, "rules": dict(self.rules),
                "categories": dict(self.categories), "paths": [list(p) for p in self.paths], "source": self.source}

    @classmethod
    def from_dict(cls, data: dict) -> "EffortConfig":
        cfg = cls(source=data.get("source") or "stored with the scan")
        cfg.days.update({k: float(v) for k, v in (data.get("days") or {}).items() if k in _ORDER})
        cfg.partially_migrated = data.get("partially_migrated") or "one_smaller"
        cfg.rules = dict(data.get("rules") or {})
        cfg.categories = dict(data.get("categories") or {})
        cfg.paths = [(str(a), str(b)) for a, b in (data.get("paths") or [])]
        return cfg


@lru_cache(maxsize=64)
def _glob(pattern: str) -> re.Pattern:
    """Shell-style glob, case-insensitive; ** crosses folders, * stays inside one folder."""
    out, i, p = [], 0, pattern.lower().lstrip("/")
    while i < len(p):
        if p.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
        elif p.startswith("**", i):
            out.append(".*")
            i += 2
        elif p[i] == "*":
            out.append("[^/]*")
            i += 1
        elif p[i] == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(p[i]))
            i += 1
    return re.compile("^" + "".join(out) + "$")


def _size(value, where: str) -> str:
    text = str(value).strip().capitalize()
    if text not in _ORDER:
        raise EffortConfigError(f"{where}: effort must be Small, Medium or Large (got {value!r})")
    return text


def parse(text: str, source: str) -> EffortConfig:
    try:
        data = yaml.safe_load(text) or {}
    except yaml.YAMLError as exc:
        raise EffortConfigError(f"{source} is not valid YAML: {exc}") from exc
    if not isinstance(data, dict):
        raise EffortConfigError(f"{source}: expected a mapping at the top level")
    cfg = EffortConfig(source=source)
    days = data.get("days") or {}
    if not isinstance(days, dict):
        raise EffortConfigError(f"{source}: 'days' must map Small / Medium / Large to numbers")
    for key, value in days.items():
        size = _size(key, f"{source} days")
        try:
            cfg.days[size] = float(value)
        except (TypeError, ValueError) as exc:
            raise EffortConfigError(f"{source}: days for {size} must be a number") from exc
        if cfg.days[size] < 0:
            raise EffortConfigError(f"{source}: days for {size} cannot be negative")
    partial = str(data.get("partially_migrated", "one_smaller")).strip().lower()
    if partial not in ("one_smaller", "same"):
        raise EffortConfigError(f"{source}: partially_migrated must be one_smaller or same")
    cfg.partially_migrated = partial
    for rid, value in (data.get("rules") or {}).items():
        cfg.rules[str(rid).upper()] = _size(value, f"{source} rules.{rid}")
    for cat, value in (data.get("categories") or {}).items():
        cfg.categories[str(cat)] = _size(value, f"{source} categories.{cat}")
    for item in data.get("paths") or []:
        if not isinstance(item, dict) or "pattern" not in item or "effort" not in item:
            raise EffortConfigError(f"{source}: each paths entry needs a pattern and an effort")
        cfg.paths.append((str(item["pattern"]), _size(item["effort"], f"{source} paths {item['pattern']}")))
    return cfg


def bundled_text() -> str:
    return resources.files("mi_scan").joinpath("effort.yaml").read_text(encoding="utf-8")


def load(path: str | None = None) -> EffortConfig:
    if path:
        p = Path(path).expanduser()
        try:
            text = p.read_text(encoding="utf-8")
        except OSError as exc:
            raise EffortConfigError(f"Cannot read the effort file {p}: {exc.strerror or exc}") from exc
        return parse(text, str(p))
    return parse(bundled_text(), "built-in effort.yaml")


def apply(findings: list[Finding], cfg: EffortConfig) -> None:
    for f in findings:
        f.effort = cfg.effort_for(f)


def template() -> str:
    """The effort file for every rule, with each rule's title as a comment (used to build effort.yaml)."""
    lines = [
        "# MI-Scan effort rules: how much work each change point is.",
        "# Edit a copy of this file and point MI_EFFORT_CONFIG at it (or pass --effort to `mi-scan scan`).",
        "# Sizes are Small, Medium or Large. Migrated change points need no work (effort None, 0 days).",
        "# Precedence: paths (first match wins) > categories > rules > the rule's built-in default.",
        "",
        "# Rough person-days per change point, used for the 'Estimated days' figures. These are estimates:",
        "# adjust them to your team. They can also be edited in the workbook's Summary sheet.",
        "days:",
        f"  Small: {DEFAULT_DAYS[SMALL]}",
        f"  Medium: {DEFAULT_DAYS[MEDIUM]:g}",
        f"  Large: {DEFAULT_DAYS[LARGE]:g}",
        "",
        "# A partially migrated change point already has the managed identity in place, so it takes one size",
        "# less (Large -> Medium -> Small). Use 'same' to keep the rule's size.",
        "partially_migrated: one_smaller",
        "",
        "# Effort by path (shell-style globs on the path inside the repository; ** crosses folders).",
        "paths:",
        "  - pattern: \"**/*.md\"",
        "    effort: Small",
        "  - pattern: \"**/docs/**\"",
        "    effort: Small",
        "",
        "# Effort for every change point of a category (uncomment to use), e.g.",
        "# categories:",
        "#   ADF: Medium",
        "categories: {}",
        "",
        "# Effort per rule.",
        "rules:",
    ]
    for rid in sorted(RULES, key=_rule_sort):
        r = RULES[rid]
        if r.effort == NONE:
            continue
        lines.append(f"  {rid}: {r.effort:<7} # {r.title}")
    return "\n".join(lines) + "\n"


def _rule_sort(rid: str) -> tuple:
    prefix, _, num = rid.partition("-")
    order = ["DBX", "ADF", "CICD", "IAC", "APP", "CFG", "OTH"]
    return (order.index(prefix) if prefix in order else 99, num)
