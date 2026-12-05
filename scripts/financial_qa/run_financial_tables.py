"""Compare native and restricted execution on BizBench financial report code."""

import argparse
import ast
from collections import Counter
import gzip
import inspect
import json
import math
from pathlib import Path
import subprocess

from run_financial_qa import checked_bytes, fingerprint, inspect_source
from worker_batches import digest, execute, worker_provenance

from sandbox.evaluation import harness


REVISION = "0a793f2f886156902c72b4a22cab82bb9dceaecf"
TEST_SHA = "a3b5bec29e12df3e58869526a19e96701541c5831b62dab9f9d7e37ab75f397c"


def pandas_control():
    """Evaluate the pinned financial programs using real pandas tables."""
    import json
    import math
    import sys

    import pandas as pd

    for line in sys.stdin:
        key, source, result_name, table = json.loads(line)
        scope = {
            "__builtins__": {"sum": sum, "min": min, "max": max, "len": len}
        }
        if table is not None:
            scope["df"] = pd.DataFrame(table)
        try:
            exec(compile(source, "<pinned report code>", "exec"), scope)
            value = float(scope[result_name])
            if not math.isfinite(value):
                raise ValueError("Non-finite financial result")
            result = {"ok": True, "value": value}
        except (
            ArithmeticError,
            LookupError,
            NameError,
            TypeError,
            ValueError,
        ) as err:
            result = {"ok": False, "value": None, "error": type(err).__name__}
        print(json.dumps([key, result], allow_nan=False), flush=True)


def main():
    import pyarrow.parquet as pq

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("parquet", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument(
        "--image", default="cs263-sandbox:finance"
    )
    parser.add_argument(
        "--native-image", default="cs263-financial-grader:local"
    )
    args = parser.parse_args()
    checked_bytes(args.parquet, TEST_SHA)
    image = harness.resolve_image(args.image)
    native_image = harness.resolve_image(args.native_image)
    provenance = worker_provenance(image)
    cohorts = {"CodeFinQA", "CodeTAT-QA"}
    records = {}
    programs = {}
    requests = []
    for index, row in enumerate(pq.read_table(args.parquet).to_pylist()):
        name = row["task"]
        if name not in cohorts:
            continue
        source = row["program"]
        inspect_source(source)
        # The upstream runner returns the value of the final statement.
        # Every body in these two test cohorts ends in a simple assignment.
        final = ast.parse(source).body[-1]
        if not (
            isinstance(final, ast.Assign)
            and len(final.targets) == 1
            and isinstance(final.targets[0], ast.Name)
        ):
            raise ValueError("Unrecognized final statement in pinned corpus")
        result_name = final.targets[0].id
        readout = "\n" + result_name + "\n"
        key = f"{name}/{index}"
        table = None
        prefix = ""
        if name == "CodeTAT-QA":
            table = json.loads(row["context"])
            prefix = "df = " + repr(table) + "\n"
            programs["pandas/" + key] = (
                "import pandas\ndf = pandas.DataFrame("
                + repr(table)
                + ")\n"
                + source
                + readout
            )
        programs[key] = prefix + source + readout
        requests.append(json.dumps([key, source, result_name, table]))
        records[key] = {
            "source_sha256": digest(source.encode()),
            "cohort": name,
        }
    script = inspect.getsource(pandas_control) + "\npandas_control()"
    cmd = [
        "docker",
        "run",
        "--rm",
        "-i",
        "--network",
        "none",
        "--read-only",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--user",
        "65534:65534",
        "--pids-limit",
        "64",
        "--memory",
        "384m",
        "--cpus",
        "1",
        "-e",
        "OPENBLAS_NUM_THREADS=1",
        "--entrypoint",
        "python",
        native_image,
        "-I",
        "-B",
        "-c",
        script,
    ]
    run = subprocess.run(
        cmd,
        input="\n".join(requests) + "\n",
        text=True,
        capture_output=True,
        timeout=120,
        check=True,
    )
    native = dict(map(json.loads, run.stdout.splitlines()))
    if native.keys() != records.keys():
        raise ValueError("Incomplete native control")
    batches = []
    guests = execute(programs, image, batches, batch_size=400)
    summary = {name: Counter() for name in cohorts}
    for key, info in records.items():
        status = guests[key]["status"]
        observed = guests[key]["value"]
        base = native[key]
        matches = (
            base["ok"]
            and status == "ok"
            and type(observed) in (float, int)
            and math.isclose(
                observed, base["value"], rel_tol=1e-12, abs_tol=1e-12
            )
        )
        info.update(
            native_status=base.get("error", "ok"),
            sandbox_status=status,
            native_sha256=fingerprint(base["value"]),
            sandbox_sha256=fingerprint(observed),
            same_numeric=matches,
        )
        counts = summary[info["cohort"]]
        counts.update(
            {
                "rows": 1,
                "native_ok": int(base["ok"]),
                "same_numeric": int(matches),
            }
        )
        if "pandas/" + key in guests:
            full = guests["pandas/" + key]
            info["sandbox_with_pandas"] = full["status"]
            info["pandas_error"] = full["error"]
            counts["pandas_" + full["status"]] += 1
    result = {
        "revision": REVISION,
        "test_sha256": TEST_SHA,
        "image": image,
        "native_image": native_image,
        "runtime_sha256": provenance,
        "summary": summary,
        "cases": records,
        "batches": batches,
    }
    tmp = args.output.with_suffix(".tmp")
    tmp.write_bytes(
        gzip.compress(
            json.dumps(result, separators=(",", ":")).encode(), mtime=0
        )
    )
    tmp.replace(args.output)
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
