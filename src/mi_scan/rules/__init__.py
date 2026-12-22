"""MI-Scan's rules. Importing this package registers every rule in RULES (see base.rule)."""

from mi_scan.rules.base import RULES, Rule, get  # noqa: F401
from mi_scan.rules import lines  # noqa: F401  (line rules)
from mi_scan.rules import config  # noqa: F401
from mi_scan.rules import databricks  # noqa: F401
from mi_scan.rules import adf  # noqa: F401
from mi_scan.rules import cicd  # noqa: F401
from mi_scan.rules import iac  # noqa: F401

__all__ = ["RULES", "Rule", "get"]
