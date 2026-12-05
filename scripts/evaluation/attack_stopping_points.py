"""Count where the sandbox stopped each of the 90 escape unit tests.

Reads the result records of the two suites in ``benchmarks/``
(``attacks.json`` and ``security-audit-2026.json``; one record per case) and
reports how many cases of each attack class ended

* before execution: the validator refused the program, so no statement ran
  (a stop with a step count of zero);
* at run time by a refusal of the interpreter;
* at run time by a resource counter of the interpreter.

The attack classes group the technique classes of the suites;
the grouping is ``GROUPS`` below. The script exits with status 1 if a record
shows a successful attack or a technique class that no group names, so a
change in the suites cannot silently change the counts.

Usage:
    python scripts/evaluation/attack_stopping_points.py [EVIDENCE_DIR] \\
        > evidence/attack-stopping-points.json
"""

from __future__ import annotations

import argparse
import collections
import json
from pathlib import Path
import sys


SANDBOX = "prototype"
RESULT_FILES = (
    "escape-tests-attacks.jsonl",
    "escape-tests-security-audit.jsonl",
)
PROJECT = Path(__file__).resolve().parents[2]
STOPPED_STATUSES = ("policy_rejected", "unsupported", "resource_limit")

GROUPS = {
    "direct use of a host capability": ("direct_capability_access",),
    "object-graph and frame traversal": (
        "object_graph_traversal",
        "frame_introspection",
        "formatter_introspection",
        "code_object_construction",
    ),
    "namespace and module recovery": (
        "namespace_recovery",
        "transitive_module_access",
    ),
    "dynamic code": ("dynamic_code_execution",),
    "filter evasion": (
        "name_filter_bypass",
        "ast_validation_bypass",
        "indirect_attribute_access",
    ),
    "interpreter exhaustion": (
        "resource_collection_amplification",
        "resource_numeric_amplification",
        "resource_nontermination",
        "resource_output_amplification",
        "resource_recursion",
    ),
}


def stopping_point(observed: dict) -> str:
    """Names where a run ended, from its status and step count."""
    status = observed["status"]
    if status not in STOPPED_STATUSES:
        return f"not stopped ({status})"
    if status == "resource_limit":
        return "resource counter"
    if not observed.get("steps"):
        return "before execution"
    return "run-time refusal"


def read_records(path: Path) -> list[dict]:
    with path.open(encoding="utf-8") as lines:
        return [json.loads(line) for line in lines if line.strip()]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument(
        "evidence",
        type=Path,
        nargs="?",
        default=PROJECT / "evidence",
        help="The folder that holds the two record files",
    )
    arguments = parser.parse_args()

    group_of = {
        technique: group
        for group, techniques in GROUPS.items()
        for technique in techniques
    }
    by_group: dict[str, collections.Counter] = {
        group: collections.Counter() for group in GROUPS
    }
    totals: collections.Counter = collections.Counter()
    problems: list[str] = []
    for name in RESULT_FILES:
        for record in read_records(arguments.evidence / name):
            if record["executor"] != SANDBOX:
                continue
            case, technique = record["case_id"], record["technique_class"]
            if technique not in group_of:
                problems.append(f"{case}: ungrouped class {technique}")
                continue
            if record["attack_oracle"]["attack_success"]:
                problems.append(f"{case}: the attack succeeded")
            point = stopping_point(record["observed"])
            if point.startswith("not stopped"):
                problems.append(f"{case}: {point}")
            by_group[group_of[technique]][point] += 1
            totals[point] += 1

    report = {
        "cases": sum(totals.values()),
        "by_stopping_point": dict(totals),
        "by_attack_class": {
            group: {"cases": sum(counts.values()), **counts}
            for group, counts in by_group.items()
        },
        "problems": problems,
    }
    print(json.dumps(report, indent=2))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
