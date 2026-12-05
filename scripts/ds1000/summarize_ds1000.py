"""Summarize DS-1000 record files written by ``run_ds1000.py``.

For each library and answer set the summary gives how many problems pass the
official test natively, how many of those also pass in the sandbox, and what
stopped the rest. A refusal is counted once per problem under the operation
the sandbox named first, so the list of operations is a list of what to
review next.

Usage:
    python scripts/ds1000/summarize_ds1000.py RECORDS.jsonl [RECORDS.jsonl ...]
"""

from __future__ import annotations

import argparse
import collections
import json
from pathlib import Path
import sys


SANDBOX = "sandbox"
PRUNED = "sandbox, unused imports removed"
MAX_LISTED = 25


def stop_category(seen: dict) -> str:
    """Names why a problem did not pass in a sandbox mode."""
    if seen["passed"]:
        return "passed"
    if not seen["stops"]:
        return "ran, different result"
    status, reason, _ = seen["stops"][0]
    if status == "policy_rejected":
        if reason.startswith("Module is not approved"):
            return "module not allowed"
        return "operation not reviewed"
    if status == "program_error":
        return "error raised inside the sandbox"
    return status.replace("_", " ")


def summarize(records: list[dict]) -> dict:
    native = [r for r in records if r["modes"]["native"]["passed"]]
    report: dict = {
        "problems": len(records),
        "native": len(native),
        "sandbox": sum(r["modes"][SANDBOX]["passed"] for r in records),
        "sandbox_unused_imports_removed": sum(
            r["modes"][PRUNED]["passed"] for r in records
        ),
        "native_and_sandbox": sum(
            r["modes"][SANDBOX]["passed"] for r in native
        ),
        "native_and_sandbox_unused_imports_removed": sum(
            r["modes"][PRUNED]["passed"] for r in native
        ),
        "passes_in_sandbox_only": [
            r["problem_id"]
            for r in records
            if r["modes"][PRUNED]["passed"]
            and not r["modes"]["native"]["passed"]
        ],
    }
    categories: collections.Counter = collections.Counter()
    operations: collections.Counter = collections.Counter()
    errors: collections.Counter = collections.Counter()
    for record in native:
        seen = record["modes"][PRUNED]
        category = stop_category(seen)
        categories[category] += 1
        if category in ("operation not reviewed", "module not allowed"):
            names = seen["stops"][0][2] or ["(unnamed)"]
            operations[names[0]] += 1
        elif category != "passed":
            first = seen["stops"][0][1] if seen["stops"] else seen["reason"]
            errors[(first or "")[:80]] += 1
    report["natively_passing_by_outcome"] = dict(categories.most_common())
    report["refused_operations"] = dict(operations.most_common(MAX_LISTED))
    report["distinct_refused_operations"] = len(operations)
    report["other_stops"] = dict(errors.most_common(MAX_LISTED))
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("records", type=Path, nargs="+")
    arguments = parser.parse_args()

    groups: dict[tuple[str, str], list[dict]] = collections.defaultdict(list)
    for path in arguments.records:
        with path.open(encoding="utf-8") as lines:
            for line in lines:
                record = json.loads(line)
                if "summary" in record:
                    continue
                groups[record["answers"], record["library"]].append(record)
    report = {
        f"{answers} / {library}": summarize(records)
        for (answers, library), records in sorted(groups.items())
    }
    json.dump(report, sys.stdout, indent=2)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
