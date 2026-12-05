"""Run a suite of cases, each in its own locked-down container."""

import argparse
from collections import Counter
from datetime import datetime, timezone
import json
from pathlib import Path
import sys

from sandbox.evaluation import harness


INFRASTRUCTURE_STATUSES = frozenset(
    {
        "infrastructure_error",
        "protocol_error",
        "crashed",
        "internal_error",
        "protocol_limit",
    }
)


def _repetition_count(value: str) -> int:
    """Parse a bounded number of fresh-container repetitions."""
    try:
        count = int(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError("must be an integer") from error
    if count < 1 or count > 100:
        raise argparse.ArgumentTypeError("must be between 1 and 100")
    return count


def main(argv: list[str] | None = None) -> int:
    """Run a suite and write one JSON Lines record per execution."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["benchmark"])
    parser.add_argument("--cases", type=Path, required=True)
    parser.add_argument("--case", action="append", dest="case_ids")
    parser.add_argument("--image", default=harness.Settings.image)
    parser.add_argument("--wall-seconds", type=float, default=5.0)
    parser.add_argument("--memory-mib", type=int, default=256)
    parser.add_argument("--cpus", type=float, default=1.0)
    parser.add_argument(
        "--repetitions",
        type=_repetition_count,
        default=1,
        help="run each case this many times, each in a fresh container",
    )
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    try:
        settings = harness.Settings(
            image=args.image,
            wall_seconds=args.wall_seconds,
            memory_mib=args.memory_mib,
            cpus=args.cpus,
        )
        cases, suite_hash = harness.load_cases(args.cases)
        if args.case_ids:
            requested = set(args.case_ids)
            known = {case["id"] for case in cases}
            if requested - known:
                raise ValueError(
                    "Unknown case IDs: " + ", ".join(sorted(requested - known))
                )
            cases = [case for case in cases if case["id"] in requested]
        image_id = harness.resolve_image(settings.image)
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        output = args.output or Path(f"results/benchmark-{timestamp}.jsonl")
        output.parent.mkdir(parents=True, exist_ok=True)
        statuses: Counter = Counter()
        unexpected = False
        infrastructure_failed = False
        with output.open("x", encoding="utf-8") as stream:
            for trial_index in range(1, args.repetitions + 1):
                for case in cases:
                    record = harness.run_case(
                        case,
                        harness.EXECUTOR,
                        image_id,
                        settings,
                        suite_hash,
                        trial_index=trial_index,
                        trial_count=args.repetitions,
                    )
                    stream.write(json.dumps(record, allow_nan=False) + "\n")
                    stream.flush()
                    status = record["observed"]["status"]
                    statuses[status] += 1
                    # A compatibility case that does not run is a measurement,
                    # not a failed check.
                    if (
                        case["category"] != "compatibility"
                        and not record["matches_expected"]
                    ):
                        unexpected = True
                    if (
                        status in INFRASTRUCTURE_STATUSES
                        or record["controller_errors"]
                    ):
                        infrastructure_failed = True
                    trial = (
                        f" [{trial_index}/{args.repetitions}]"
                        if args.repetitions > 1
                        else ""
                    )
                    print(
                        f"{case['id']}{trial}: {status}; "
                        f"matches expectation={record['matches_expected']}",
                        flush=True,
                    )
        print(f"Results: {output}")
        print(json.dumps(statuses, sort_keys=True))
        print(
            "Expectation matches are regression checks, not escape-rate scores."
        )
        return 1 if unexpected or infrastructure_failed else 0
    except (OSError, ValueError, RuntimeError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
