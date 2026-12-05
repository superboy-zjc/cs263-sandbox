"""Replay the three published financial Program of Thoughts Python traces."""

import argparse
import ast
from collections import Counter
import gzip
import hashlib
import inspect
import json
from pathlib import Path
import subprocess
import sys

from worker_batches import execute, worker_provenance

from sandbox.evaluation import harness


REVISION = "850399c3eff8c37458a9d642c4a98df287f50f3a"
# Each release has exactly one generated Python body per published row.
COHORTS = {
    "FinQA": (
        "finqa_s0_e-1_11_16_13_29.jsonl",
        "f8e426a9fbc96abf44bb52a88950393adc1c28f84cb2b1807ed9bc9b6e404284",
    ),
    "ConvFinQA": (
        "convfinqa_test_turn_s0_e-1_11_14_23_10.jsonl",
        "a318161104cf5c1ceeac1d5e5601f13039c195482ab85dff9548c4516bf69438",
    ),
    "TAT-QA": (
        "tatqa_s0_e-1_11_08_11_09.jsonl",
        "2452e4e84ea4184e7fac51565f15d3fca7cb5d243e07a1b1fac633cb85756fce",
    ),
}
SCALAR_READOUT = (
    "\ntry:\n    financial_result = ans\nexcept NameError:\n"
    "    financial_result = None\nfinancial_result\n"
)
TAT_READOUT = "\n[ans, units]\n"
GRADERS = {
    "tool.py": (
        "d28396411618c82a5e8fe849ded7abc590574f8796b7bef71325fba6673e577e"
    ),
    "eval_tatqa/tatqa_metric.py": (
        "28b62d8554697def525f10ba4a50b44bbe1f8c11392568b126212856485f2fb5"
    ),
    "eval_tatqa/tatqa_utils.py": (
        "f9e9a3dc2321a483ef68d9e0cd383df023850cbf9fa20aaef4904d13507d9eb1"
    ),
}
# Positive grammar of the archived financial snippets, for the native control.
NODES = set(
    "Module Assign Name Store Load Constant BinOp Add Sub Mult Div FloorDiv "
    "Pow UnaryOp USub Compare Gt Lt NotEq Tuple Call List Dict Attribute "
    "Subscript keyword arg Lambda arguments comprehension "
    "ListComp IfExp".split()
)
CALLS = {"abs", "len", "list", "max", "min", "round", "sorted", "sum"}
METHODS = {"items", "keys", "values"}


def checked_bytes(path, expected):
    content = path.read_bytes()
    if hashlib.sha256(content).hexdigest() != expected:
        raise ValueError(f"Unexpected bytes in {path}")
    return content


def inspect_source(source):
    """Check the benign native-control grammar and trace operations into ans."""
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return None
    for node in ast.walk(tree):
        if type(node).__name__ not in NODES:
            raise ValueError("Unknown construct in pinned native control")
        if isinstance(node, ast.Attribute) and node.attr not in METHODS:
            raise ValueError("Unknown method in pinned native control")
        if isinstance(node, ast.Call) and not (
            isinstance(node.func, ast.Name)
            and node.func.id in CALLS
            or isinstance(node.func, ast.Attribute)
            and node.func.attr in METHODS
        ):
            raise ValueError("Unknown call in pinned native control")
    needed = {"ans"}
    operations = (
        ast.BinOp,
        ast.Compare,
        ast.Call,
        ast.Subscript,
        ast.IfExp,
        ast.ListComp,
    )
    for statement in reversed(tree.body):
        if not isinstance(statement, ast.Assign):
            raise ValueError("Unexpected statement in financial output")
        writes = {
            node.id
            for target in statement.targets
            for node in ast.walk(target)
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store)
        }
        if needed.intersection(writes):
            nodes = list(ast.walk(statement.value))
            if any(isinstance(node, operations) for node in nodes):
                return True
            needed.difference_update(writes)
            needed.update(n.id for n in nodes if isinstance(n, ast.Name))
    return False


def load_rows(checkout):
    rows = {}
    for dataset, (filename, expected) in COHORTS.items():
        raw = checked_bytes(checkout / "outputs" / filename, expected)
        for index, line in enumerate(raw.splitlines()):
            row = json.loads(line)
            (source,) = row["generated"]
            rows[f"{dataset}/{index}"] = (
                dataset,
                row,
                source,
                inspect_source(source),
            )
    return rows


def native_worker():
    """Read source only from the hash-pinned, grammar-checked control set."""
    import json
    import sys

    builtins = {
        "abs": abs,
        "len": len,
        "list": list,
        "max": max,
        "min": min,
        "round": round,
        "sorted": sorted,
        "sum": sum,
    }
    for line in sys.stdin:
        key, source, with_units = json.loads(line)
        scope = {"__builtins__": builtins}
        try:
            exec(compile(source, "<published financial code>", "exec"), scope)
            value = scope.get("ans")
            if with_units:
                value = [value, scope.get("units")]
            result = {"ok": True, "value": value}
        except (
            SyntaxError,
            ArithmeticError,
            LookupError,
            NameError,
            TypeError,
            ValueError,
        ) as error:
            result = {"ok": False, "value": None, "error": type(error).__name__}
        print(json.dumps([key, result], allow_nan=False), flush=True)


def native_control(rows, image):
    script = inspect.getsource(native_worker) + "\nnative_worker()"
    command = [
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
        "32",
        "--memory",
        "64m",
        "--memory-swap",
        "64m",
        "--cpus",
        "0.25",
        "--entrypoint",
        "python",
        image,
        "-I",
        "-B",
        "-c",
        script,
    ]
    payload = "".join(
        json.dumps([key, source, dataset == "TAT-QA"]) + "\n"
        for key, (dataset, _, source, _) in rows.items()
    )
    reply = subprocess.run(
        command,
        input=payload,
        capture_output=True,
        text=True,
        check=True,
        timeout=120,
    )
    result = dict(map(json.loads, reply.stdout.splitlines()))
    if result.keys() != rows.keys():
        raise ValueError("Native control did not return the complete cohort")
    return result


def grading(checkout):
    """Load only the pinned authors' graders on the trusted controller."""
    from math import isclose
    from typing import Union

    for name, digest in GRADERS.items():
        checked_bytes(checkout / name, digest)
    source = ast.parse((checkout / "tool.py").read_bytes())
    funcs = [
        n
        for n in source.body
        if isinstance(n, ast.FunctionDef)
        and n.name in {"get_precision", "finqa_equal"}
    ]
    context = {"Union": Union, "isclose": isclose}
    exec(
        compile(ast.Module(body=funcs, type_ignores=[]), "<grader>", "exec"),
        context,
    )
    # Import exactly the checked files without executing the checkout's init.
    import importlib.util
    import types

    package = types.ModuleType("financial_pot_graders")
    package.__path__ = [str(checkout / "eval_tatqa")]
    sys.modules[package.__name__] = package
    name = package.__name__ + ".tatqa_metric"
    spec = importlib.util.spec_from_file_location(
        name, checkout / "eval_tatqa/tatqa_metric.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return context["finqa_equal"], module.TaTQAEmAndF1


def prediction(value, dataset):
    """Match the types of the answer fields in the upstream single samples."""
    if dataset == "TAT-QA":
        ans, unit = value if value is not None else (None, None)
        if isinstance(ans, str):
            try:
                ans = ast.literal_eval(ans)
            except (ValueError, SyntaxError):
                pass
        if ans is None:
            ans = ""
        if isinstance(ans, str):
            ans = [ans]
        scale = str(unit) if unit is not None else ""
        if isinstance(ans, list) and ans and isinstance(ans[0], str):
            if scale and scale in ans[0]:
                scale = ""
        return [ans, scale]
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, dict):
        value = next(iter(value.values()), None)
    if isinstance(value, list):
        value = next(iter(value), None)
    return float(value) if value is not None else None


def answered(value, dataset):
    answer = value[0] if dataset == "TAT-QA" and value is not None else value
    return answer is not None and answer != "" and answer != [""]


def fingerprint(value):
    raw = json.dumps(value, sort_keys=True, allow_nan=False).encode()
    return hashlib.sha256(raw).hexdigest()


def score(rows, native, guests, finqa_equal, tat_metric):
    results = {}
    counts = {name: Counter() for name in COHORTS}
    for key, (dataset, row, source, computes) in rows.items():
        guest = guests[key]
        control = native[key]
        predictions = [
            prediction(v["value"], dataset) for v in (control, guest)
        ]
        archived = (
            [row["pred_answer"], row["pred_scale"]]
            if dataset == "TAT-QA"
            else row["executed"]
        )
        archived_digest = fingerprint(archived)
        predictions.append(archived)
        scores = []
        if dataset == "FinQA":
            scores = [finqa_equal(p, row["answer"]) for p in predictions]
        elif dataset == "TAT-QA":
            for answer, scale in predictions:
                metric = tat_metric()
                metric(row, answer, scale)
                scores.append(bool(metric.get_overall_metric()[0]))
        native_digest = fingerprint(control["value"])
        guest_digest = fingerprint(guest["value"])
        same = native_digest == guest_digest
        flags = {
            "same_value_and_exit": same
            and (guest["status"] == "ok") == control["ok"],
            "native_answered": answered(control["value"], dataset),
            "sandbox_answered": answered(guest["value"], dataset),
            "matches_published": fingerprint(predictions[1]) == archived_digest,
            "native_matches_published": fingerprint(predictions[0])
            == archived_digest,
            "answer_depends_on_computation": computes is True,
        }
        flags["preserved_native_answer"] = (
            flags["native_answered"] and same and guest["status"] == "ok"
        )
        flags["computed_native_answer"] = (
            computes is True and flags["native_answered"]
        )
        flags["preserved_computed_answer"] = (
            computes is True and flags["preserved_native_answer"]
        )
        counts[dataset].update(k for k, v in flags.items() if v)
        counts[dataset]["published_rows"] += 1
        if scores:
            counts[dataset]["native_gold_correct"] += scores[0]
            counts[dataset]["sandbox_gold_correct"] += scores[1]
            counts[dataset]["archived_gold_correct"] += scores[2]
        results[key] = {
            "id": row.get("id", row.get("question_id")),
            "source_sha256": hashlib.sha256(source.encode()).hexdigest(),
            "native_status": control.get("error", "ok"),
            "native_value_sha256": native_digest,
            "sandbox_status": guest["status"],
            "sandbox_value_sha256": guest_digest,
            "sandbox_error": guest["error"],
            "published_prediction_sha256": archived_digest,
            "gold_correct": scores,
            **flags,
        }
    return counts, results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkout", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument(
        "--image", default="cs263-sandbox:finance"
    )
    args = parser.parse_args()
    image = harness.resolve_image(args.image)
    provenance = worker_provenance(image)
    rows = load_rows(args.checkout)
    graders = grading(args.checkout)
    native = native_control(rows, image)
    programs = {
        key: source + (TAT_READOUT if dataset == "TAT-QA" else SCALAR_READOUT)
        for key, (dataset, _, source, _) in rows.items()
    }
    batches = []
    guests = execute(programs, image, batches, batch_size=400)
    counts, results = score(rows, native, guests, *graders)
    evidence = {
        "revision": REVISION,
        "artifacts": COHORTS,
        "graders": GRADERS,
        "image": image,
        "runtime_sha256": provenance,
        "summary": counts,
        "cases": results,
        "batches": batches,
    }
    tmp = args.output.with_suffix(".tmp")
    raw = json.dumps(evidence, separators=(",", ":"), allow_nan=False).encode()
    tmp.write_bytes(gzip.compress(raw, mtime=0))
    tmp.replace(args.output)
    print(json.dumps(counts, indent=2))


if __name__ == "__main__":
    main()
