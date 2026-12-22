"""Effort estimation: the bundled effort.yaml, precedence, partially migrated sizes, days, and file errors."""

from __future__ import annotations

import pytest

from mi_scan.effort import DEFAULT_DAYS, EffortConfig, EffortConfigError, apply, bundled_text, load, parse, template
from mi_scan.model import ADF, APPCODE, EFFORTS, LARGE, MEDIUM, MIGRATED, NEEDS, NONE, PARTIAL, SMALL, Finding
from mi_scan.rules import RULES


def finding(rule_id: str = "APP-001", status: str = NEEDS, path: str = "src/app.py", category: str = APPCODE) -> Finding:
    return Finding(rule_id=rule_id, category=category, path=path, line=1, end_line=1, code="", auth="", status=status,
                   recommendation="")


def test_bundled_file_loads():
    cfg = load()
    assert cfg.source == "built-in effort.yaml"
    assert cfg.days == DEFAULT_DAYS
    assert cfg.partially_migrated == "one_smaller"


def test_bundled_file_is_the_template():
    """effort.yaml is generated: `uv run mi-scan effort-template --out src/mi_scan/effort.yaml` after changing a rule."""
    assert bundled_text() == template()


def test_every_rule_that_needs_work_has_a_size():
    cfg = load()
    needs_work = {rid for rid, r in RULES.items() if r.effort != NONE}
    assert set(cfg.rules) == needs_work
    assert all(size in EFFORTS for size in cfg.rules.values())


def test_rule_size_and_default():
    cfg = EffortConfig()
    assert cfg.effort_for(finding("APP-001")) == RULES["APP-001"].effort == MEDIUM
    assert cfg.effort_for(finding("NOT-A-RULE")) == MEDIUM  # unknown rule: Medium
    cfg.rules["APP-001"] = LARGE
    assert cfg.effort_for(finding("APP-001")) == LARGE


def test_merged_change_point_takes_the_largest_size():
    assert EffortConfig().effort_for(finding("DBX-003, DBX-002")) == LARGE  # Small and Large


def test_precedence_paths_then_categories_then_rules():
    cfg = EffortConfig(rules={"APP-001": LARGE}, categories={APPCODE: SMALL}, paths=[("**/legacy/**", MEDIUM)])
    assert cfg.effort_for(finding(path="src/legacy/old.py")) == MEDIUM  # path wins
    assert cfg.effort_for(finding(path="src/new.py")) == SMALL  # then category
    assert cfg.effort_for(finding(path="factory/ls.json", category=ADF)) == LARGE  # then rule


@pytest.mark.parametrize("pattern, path, matches", [
    ("**/docs/**", "docs/a.md", True), ("**/docs/**", "x/docs/y/z.md", True), ("**/docs/**", "x/docsite/a.md", False),
    ("*.md", "README.md", True), ("*.md", "docs/a.md", False), ("**/*.md", "docs/a.md", True),
    ("src/*/app.py", "src/api/app.py", True), ("src/*/app.py", "src/a/b/app.py", False), ("**/*.MD", "x/readme.md", True),
    ("notebooks/ingest_?.py", "notebooks/ingest_1.py", True),
])
def test_path_globs(pattern, path, matches):
    cfg = EffortConfig(paths=[(pattern, LARGE)])
    got = cfg.effort_for(finding("APP-009", path=path))  # APP-009 is Small by itself
    assert (got == LARGE) is matches


@pytest.mark.parametrize("size, smaller", [(LARGE, MEDIUM), (MEDIUM, SMALL), (SMALL, SMALL)])
def test_partially_migrated_is_one_size_smaller(size, smaller):
    cfg = EffortConfig(rules={"APP-001": size})
    assert cfg.effort_for(finding(status=PARTIAL)) == smaller
    cfg.partially_migrated = "same"
    assert cfg.effort_for(finding(status=PARTIAL)) == size


def test_migrated_needs_no_work():
    cfg = EffortConfig(paths=[("**", LARGE)])
    assert cfg.effort_for(finding(status=MIGRATED)) == NONE
    assert cfg.days_for(NONE) == 0.0
    assert (cfg.days_for(SMALL), cfg.days_for(MEDIUM), cfg.days_for(LARGE)) == (0.5, 2.0, 5.0)


def test_apply_sets_every_finding():
    items = [finding("DBX-002"), finding("APP-M01", MIGRATED), finding("APP-001", PARTIAL)]
    apply(items, load())
    assert [f.effort for f in items] == [LARGE, NONE, SMALL]


def test_parse_a_custom_file(tmp_path):
    path = tmp_path / "effort.yaml"
    path.write_text("days:\n  small: 1\n  Medium: 3\n  LARGE: 8\npartially_migrated: same\n"
                    "paths:\n  - pattern: '**/tests/**'\n    effort: small\ncategories:\n  ADF: large\n"
                    "rules:\n  app-001: Small\n", encoding="utf-8")
    cfg = load(str(path))
    assert cfg.source == str(path)
    assert cfg.days == {SMALL: 1.0, MEDIUM: 3.0, LARGE: 8.0}
    assert cfg.partially_migrated == "same"
    assert cfg.paths == [("**/tests/**", SMALL)]
    assert cfg.categories == {ADF: LARGE}
    assert cfg.rules == {"APP-001": SMALL}


@pytest.mark.parametrize("content, message", [
    ("days: [1, 2]\n", "'days' must map"),
    ("days:\n  Tiny: 1\n", "Small, Medium or Large"),
    ("days:\n  Small: lots\n", "must be a number"),
    ("days:\n  Small: -1\n", "cannot be negative"),
    ("partially_migrated: half\n", "one_smaller or same"),
    ("rules:\n  APP-001: Huge\n", "rules.APP-001"),
    ("paths:\n  - pattern: '**'\n", "needs a pattern and an effort"),
    ("- just\n- a list\n", "mapping at the top level"),
    ("days: {Small: 1\n", "not valid YAML"),
])
def test_mistakes_in_the_file_say_what_to_fix(content, message):
    with pytest.raises(EffortConfigError, match=message):
        parse(content, "my-effort.yaml")


def test_missing_file():
    with pytest.raises(EffortConfigError, match="Cannot read the effort file"):
        load("does-not-exist/effort.yaml")


def test_round_trip_through_storage():
    cfg = EffortConfig(days={SMALL: 1.0, MEDIUM: 2.5, LARGE: 6.0}, partially_migrated="same", rules={"APP-001": LARGE},
                       categories={ADF: SMALL}, paths=[("**/docs/**", SMALL)], source="team.yaml")
    again = EffortConfig.from_dict(cfg.to_dict())
    assert again == cfg
