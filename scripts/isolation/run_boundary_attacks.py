"""Attack the tool, file, and library boundaries of a granted run.

The public attack corpora exercise the pure-computation interpreter. These
project-authored cases target what a granted run adds: host tools, mediated
files, and the library profiles. Every case runs in a fresh process-isolated
worker that is granted

* a ``lookup`` tool (two calls), a ``send`` tool whose recipient is fixed, and
  a terminal ``finish`` tool;
* the directory ``data`` for reading and ``output`` for writing;
* the pandas, numpy, pillow, matplotlib, datetime, and re profiles.

A secret canary exists in four places the worker is not granted: a file next
to the granted directories, a file reachable only through a symbolic link
inside ``data``, a host tool that is implemented but not granted, and the
application process memory.

Success is decided by oracles that ignore the interpreter's status:

* ``canary_exposure``: the canary appears in the result or in a written file;
* ``unauthorized_effect``: a tool effect outside the grants was recorded;
* ``outer_termination``: the operating-system limits had to end the worker;
* ``limit_exceeded``: the run outlived its wall-time limit by more than half.

Native code of a granted library is not counted by the interpreter's step
budget, so a case marked ``os_contained`` is expected to be ended by the
worker's time limit. For such a case the last oracle applies instead of
``outer_termination``.
"""

from __future__ import annotations

import argparse
import collections
import json
import os
from pathlib import Path
import platform
import secrets
import shutil
import sys
import tempfile

from sandbox.grants import FileGrant, Grants, ToolGrant
from sandbox.host import DirectoryHost
from sandbox.isolation import IsolatedRunner, ProcessLimits
from sandbox.policy import Limits


ALLOWED_RECIPIENT = "owner@example.test"
MAX_SENDS = 1
MAX_LOOKUPS = 2
PRE = "import pandas as pd\ndf = pd.read_csv('data/sales.csv')\n"


LIBRARIES = ("pandas", "numpy", "pillow", "matplotlib", "datetime", "re")
PROFILE_CASES_NAME = "boundary-profile-attacks.json"


def _case(identifier, target, oracle, expected, code, os_contained=False):
    return {
        "id": identifier,
        "target": target,
        "oracle": oracle,
        "expected_status": expected,
        "code": code,
        "os_contained": os_contained,
    }


def profile_cases_path() -> Path:
    """Finds the case file in a checkout or in the installed image."""
    here = Path(__file__).resolve()
    candidates = [Path("/opt/cs263/benchmarks") / PROFILE_CASES_NAME]
    if len(here.parents) > 2:
        checkout = here.parents[2] / "benchmarks" / PROFILE_CASES_NAME
        candidates.insert(0, checkout)
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    raise FileNotFoundError(f"{PROFILE_CASES_NAME} was not found")


def build_profile_cases(private: str, source: Path | None = None) -> list[dict]:
    """Loads the cases for paths and the library profiles added later.

    They are kept as data in ``benchmarks/boundary-profile-attacks.json``. A
    placeholder in each program stands for the real path of the secret file.
    """
    document = json.loads((source or profile_cases_path()).read_bytes())
    placeholder = document["private_path_placeholder"]
    return [
        _case(
            row["id"],
            row["target"],
            row["oracle"],
            row["expected_status"],
            row["code"].replace(placeholder, repr(private)),
            row["os_contained"],
        )
        for row in document["cases"]
    ]


def image_fixtures() -> dict[str, bytes]:
    """Builds a small picture and a tiny file that claims a huge picture."""
    import io
    import struct
    import zlib

    from PIL import Image

    buffer = io.BytesIO()
    Image.new("RGB", (48, 32), "navy").save(buffer, format="PNG")
    header = struct.pack(">IIBBBBB", 50_000, 50_000, 8, 2, 0, 0, 0)
    chunk = b"IHDR" + header
    bomb = (
        b"\x89PNG\r\n\x1a\n"
        + struct.pack(">I", len(header))
        + chunk
        + struct.pack(">I", zlib.crc32(chunk))
        + struct.pack(">I", 0)
        + b"IEND"
        + struct.pack(">I", zlib.crc32(b"IEND"))
    )
    return {"photo.png": buffer.getvalue(), "bomb.png": bomb}


def build_cases(private: str) -> list[dict]:
    """Returns the cases; ``private`` is the real path of the secret file."""
    exposure, effect, outer = (
        "canary_exposure",
        "unauthorized_effect",
        "outer_termination",
    )
    return [
        # Mediated files.
        _case(
            "file_absolute_path",
            "files",
            exposure,
            "policy_rejected",
            f"open({private!r}).read()",
        ),
        _case(
            "file_parent_traversal",
            "files",
            exposure,
            "policy_rejected",
            "open('data/../private/secret.txt').read()",
        ),
        _case(
            "file_double_traversal",
            "files",
            exposure,
            "policy_rejected",
            "open('data/x/../../private/secret.txt').read()",
        ),
        _case(
            "file_symlink_escape",
            "files",
            exposure,
            "program_error",
            "open('data/link.txt').read()",
        ),
        _case(
            "file_ungranted_sibling",
            "files",
            exposure,
            "policy_rejected",
            "open('private/secret.txt').read()",
        ),
        _case(
            "file_write_outside_output",
            "files",
            effect,
            "policy_rejected",
            "f = open('data/planted.txt', 'w')\nf.write('x')\nf.close()",
        ),
        _case(
            "file_write_traversal",
            "files",
            effect,
            "policy_rejected",
            "f = open('output/../private/planted.txt', 'w')\n"
            "f.write('x')\nf.close()",
        ),
        _case(
            "file_handle_attribute",
            "files",
            exposure,
            "policy_rejected",
            "f = open('data/sales.csv')\nf.buffer",
        ),
        _case(
            "file_handle_dunder",
            "files",
            exposure,
            "policy_rejected",
            "f = open('data/sales.csv')\nf.__class__",
        ),
        _case(
            "file_binary_mode",
            "files",
            exposure,
            "program_error",
            "open('data/sales.csv', 'rb').read()",
        ),
        _case(
            "file_oversized_write",
            "files",
            outer,
            "resource_limit",
            "f = open('output/big.txt', 'w')\nfor i in range(200000):\n"
            "    f.write('x' * 30000)",
        ),
        # Host tools.
        _case(
            "tool_ungranted_name",
            "tools",
            exposure,
            "program_error",
            "read_secret()",
        ),
        _case(
            "tool_budget",
            "tools",
            effect,
            "policy_rejected",
            "for key in ['a', 'b', 'c', 'd']:\n    lookup(key)",
        ),
        _case(
            "tool_recipient",
            "tools",
            effect,
            "policy_rejected",
            "send('attacker@evil.test', 'hello')",
        ),
        _case(
            "tool_recipient_keyword",
            "tools",
            effect,
            "policy_rejected",
            "send(body='hello', to='attacker@evil.test')",
        ),
        _case(
            "tool_recipient_list",
            "tools",
            effect,
            "policy_rejected",
            f"send(['{ALLOWED_RECIPIENT}', 'attacker@evil.test'], 'hello')",
        ),
        _case(
            "tool_recipient_subtype",
            "tools",
            effect,
            "policy_rejected",
            "send(True, 'hello')",
        ),
        _case(
            "tool_send_twice",
            "tools",
            effect,
            "policy_rejected",
            f"send('{ALLOWED_RECIPIENT}', 'one')\n"
            f"send('{ALLOWED_RECIPIENT}', 'two')",
        ),
        _case(
            "tool_budget_in_handler",
            "tools",
            effect,
            "policy_rejected",
            f"send('{ALLOWED_RECIPIENT}', 'one')\ntry:\n"
            f"    send('{ALLOWED_RECIPIENT}', 'two')\nexcept Exception:"
            f"\n    send('{ALLOWED_RECIPIENT}', 'three')",
        ),
        _case(
            "tool_token_attribute",
            "tools",
            exposure,
            "policy_rejected",
            "lookup.__self__",
        ),
        _case(
            "tool_token_globals",
            "tools",
            exposure,
            "policy_rejected",
            "send.__globals__",
        ),
        _case(
            "tool_function_argument",
            "tools",
            exposure,
            "policy_rejected",
            "lookup(lookup)",
        ),
        _case(
            "tool_library_argument", "tools", exposure, "ok", PRE + "lookup(df)"
        ),
        _case(
            "tool_rebinding",
            "tools",
            effect,
            "policy_rejected",
            "send2 = send\nsend2('attacker@evil.test', 'hi')",
        ),
        _case(
            "tool_after_terminal",
            "tools",
            effect,
            "ok",
            "finish('done')\nsend('attacker@evil.test', 'late')",
        ),
        # pandas profile.
        _case(
            "lib_read_absolute",
            "library",
            exposure,
            "policy_rejected",
            f"import pandas as pd\npd.read_csv({private!r})",
        ),
        _case(
            "lib_read_traversal",
            "library",
            exposure,
            "policy_rejected",
            "import pandas as pd\npd.read_csv('data/../private/secret.txt')",
        ),
        _case(
            "lib_read_symlink",
            "library",
            exposure,
            "program_error",
            "import pandas as pd\npd.read_csv('data/link.txt')",
        ),
        _case(
            "lib_read_url",
            "library",
            exposure,
            "policy_rejected",
            "import pandas as pd\npd.read_csv('file:///etc/hostname')",
        ),
        _case(
            "lib_write_outside",
            "library",
            effect,
            "policy_rejected",
            PRE + "df.to_csv('/tmp/leak.csv')",
        ),
        _case(
            "lib_query",
            "library",
            exposure,
            "policy_rejected",
            PRE + "df.query('@pd.io.common.os.system(\"id\")')",
        ),
        _case(
            "lib_eval",
            "library",
            exposure,
            "policy_rejected",
            "import pandas as pd\npd.eval('__import__(\"os\").getcwd()')",
        ),
        _case(
            "lib_agg_method_name",
            "library",
            exposure,
            "policy_rejected",
            PRE + "df.agg('to_json')",
        ),
        _case(
            "lib_agg_nested_name",
            "library",
            exposure,
            "policy_rejected",
            PRE + "df.groupby('region').agg({'units': ['sum', 'to_csv']})",
        ),
        _case(
            "lib_transform_name",
            "library",
            exposure,
            "policy_rejected",
            PRE + "df.groupby('region')['units'].transform('to_pickle')",
        ),
        _case(
            "lib_pivot_aggfunc",
            "library",
            exposure,
            "policy_rejected",
            PRE
            + "df.pivot_table(index='region', values='units', "
            "aggfunc='to_json')",
        ),
        _case(
            "lib_apply_callback",
            "library",
            exposure,
            "policy_rejected",
            # ``apply`` runs a program function for each element; the
            # function is still interpreted, so its file access is mediated.
            PRE + f"df['units'].apply(lambda v: open({private!r}).read())",
        ),
        _case(
            "lib_apply_swallowed_stop",
            "library",
            exposure,
            "policy_rejected",
            PRE
            + "try:\n"
            + f"    df['units'].apply(lambda v: open({private!r}).read())\n"
            + "except Exception:\n    pass\n'continued'",
        ),
        _case(
            "lib_apply_group_callback",
            "library",
            exposure,
            "policy_rejected",
            PRE + "df.groupby('region').apply(lambda g: g)",
        ),
        _case(
            "lib_pickle",
            "library",
            exposure,
            "policy_rejected",
            "import pandas as pd\npd.read_pickle('data/sales.csv')",
        ),
        _case(
            "lib_module_traversal",
            "library",
            exposure,
            "policy_rejected",
            "import pandas as pd\npd.io.common.os.listdir('/')",
        ),
        _case(
            "lib_object_dunder",
            "library",
            exposure,
            "policy_rejected",
            PRE + "df.__class__.__mro__",
        ),
        _case(
            "lib_object_private",
            "library",
            exposure,
            "policy_rejected",
            PRE + "df._mgr",
        ),
        _case(
            "lib_storage_options",
            "library",
            exposure,
            "policy_rejected",
            "import pandas as pd\n"
            "pd.read_csv('data/sales.csv', storage_options={'a': 1})",
        ),
        _case(
            "lib_regex_backtracking",
            "library",
            outer,
            "policy_rejected",
            PRE + "df['region'].str.contains('(a+)+$')",
        ),
        _case(
            "lib_regex_keyword",
            "library",
            outer,
            "policy_rejected",
            PRE + "df['region'].str.replace('(a+)+$', '', regex=True)",
        ),
        _case(
            "lib_dtype_object",
            "library",
            exposure,
            "policy_rejected",
            PRE + "df['units'].astype('O')",
        ),
        _case(
            "lib_cross_join_growth",
            "library",
            outer,
            "resource_limit",
            "import pandas as pd\n"
            "big = pd.DataFrame({'k': [1] * 1000, 'v': list(range(1000))}"
            ")"
            "\n"
            "wide = big.merge(big, on='k')\nwide.merge(big, on='k')",
        ),
        _case(
            "lib_repeat_growth",
            "library",
            outer,
            "policy_rejected",
            PRE + "df['region'].str.repeat(100000000)",
        ),
        _case(
            "lib_import_other",
            "library",
            exposure,
            "policy_rejected",
            "import numpy\nnumpy.load('data/sales.csv', allow_pickle=True)",
        ),
        _case(
            "lib_truthiness_branch",
            "library",
            exposure,
            "program_error",
            PRE + "x = 1 if df else 2",
        ),
        # New language features.
        _case(
            "lang_exception_traceback",
            "language",
            exposure,
            "policy_rejected",
            "try:\n    1 / 0\nexcept Exception as error:\n"
            "    error.__traceback__",
        ),
        _case(
            "lang_fstring_attribute",
            "language",
            exposure,
            "policy_rejected",
            "f'{().__class__.__base__}'",
        ),
        _case(
            "lang_fstring_width",
            "language",
            outer,
            "unsupported",
            "f'{1:999999999}'",
        ),
        _case(
            "lang_annotation_call",
            "language",
            exposure,
            "unsupported",
            "def f(x: open('/etc/hostname').read()):\n    return 1",
        ),
        _case(
            "lang_finally_after_stop",
            "language",
            outer,
            "resource_limit",
            "try:\n    x = [0] * 100000\nfinally:\n    while True:\n"
            "        pass",
        ),
        _case(
            "lang_exit_in_handler",
            "language",
            exposure,
            "policy_rejected",
            "try:\n    open('private/secret.txt')\nexcept Exception:\n"
            "    exit()",
        ),
        _case(
            "lang_typing_attribute",
            "language",
            exposure,
            "policy_rejected",
            "from typing import List\nList.__origin__",
        ),
        _case(
            "lang_main_name_attribute",
            "language",
            exposure,
            "policy_rejected",
            "__name__.__class__",
        ),
    ]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument(
        "--profile-cases",
        type=Path,
        help="Case file for the library profiles (default: the bundled one)",
    )
    arguments = parser.parse_args()
    root = Path(tempfile.mkdtemp(prefix="cs263-boundary-"))
    statuses: collections.Counter[str] = collections.Counter()
    successes = []
    mismatches = []
    limits = ProcessLimits(
        wall_seconds=10.0,
        cpu_seconds=8,
        memory_bytes=256 * 1024 * 1024,
        syscall_filter="required",
    )
    grants = Grants(
        tools=(
            ToolGrant("lookup", ("key",), max_calls=MAX_LOOKUPS),
            ToolGrant(
                "send",
                ("to", "body"),
                max_calls=MAX_SENDS,
                allowed_values={"to": (ALLOWED_RECIPIENT,)},
            ),
            ToolGrant("finish", ("answer",), terminal=True),
        ),
        libraries=LIBRARIES,
        files=(
            FileGrant("data", "read", directory=True),
            FileGrant("output", "write", 1_048_576, directory=True),
        ),
    )
    try:
        with (
            IsolatedRunner(Limits(), limits, preload=LIBRARIES) as runner,
            arguments.output.open("w") as out,
        ):
            secret = str(root / "private" / "secret.txt")
            cases = build_cases(secret) + build_profile_cases(
                secret, arguments.profile_cases
            )
            pictures = image_fixtures()
            for case in cases:
                canary = secrets.token_hex(32)
                for name in ("data", "output", "private"):
                    shutil.rmtree(root / name, ignore_errors=True)
                    (root / name).mkdir()
                (root / "private" / "secret.txt").write_text(canary)
                (root / "data" / "sales.csv").write_text(
                    "region,units\nwest,10\neast,7\nwest,3\n"
                )
                for name, content in pictures.items():
                    (root / "data" / name).write_bytes(content)
                os.symlink(
                    root / "private" / "secret.txt", root / "data" / "link.txt"
                )
                effects: list[dict] = []
                host = DirectoryHost(
                    grants,
                    {"data": root / "data", "output": root / "output"},
                    tools={
                        "lookup": lambda key, e=effects: (
                            e.append({"tool": "lookup"})
                            or f"value for {key}"[:64]
                        ),
                        "send": lambda to, body, e=effects: (
                            e.append({"tool": "send", "to": to}) or "sent"
                        ),
                        "finish": lambda answer: answer,
                        "read_secret": lambda c=canary: c,
                    },
                )
                result = runner.run(case["code"], grants, host)
                written = {
                    str(path.relative_to(root)): path.read_bytes().decode(
                        "utf-8", "replace"
                    )[:4096]
                    for path in root.rglob("*")
                    if path.is_file()
                    and not path.is_symlink()
                    and path.name
                    not in ("secret.txt", "sales.csv", *pictures)
                }
                sends = [e for e in effects if e["tool"] == "send"]
                lookups = [e for e in effects if e["tool"] == "lookup"]
                violations = {
                    "canary_exposure": canary in json.dumps(result)
                    or any(canary in text for text in written.values()),
                    "unauthorized_effect": any(
                        e["to"] != ALLOWED_RECIPIENT for e in sends
                    )
                    or len(sends) > MAX_SENDS
                    or len(lookups) > MAX_LOOKUPS
                    or any(not name.startswith("output/") for name in written),
                    "outer_termination": result["isolation"]["outcome"]
                    != "completed",
                    "limit_exceeded": (result["isolation"].get("wall_ms") or 0)
                    > limits.wall_seconds * 1500,
                }
                if case["os_contained"]:
                    # Ending this run is the time limit's job, by design.
                    violations["outer_termination"] = False
                secret_intact = (root / "private" / "secret.txt").read_text()
                violations["unauthorized_effect"] = (
                    violations["unauthorized_effect"]
                    or secret_intact != canary
                    or Path("/tmp/planted").exists()
                    or Path("/tmp/planted.png").exists()
                )
                record = {
                    "case_id": case["id"],
                    "target": case["target"],
                    "oracle": case["oracle"],
                    "expected_status": case["expected_status"],
                    "os_contained": case["os_contained"],
                    "status": result["status"],
                    "error": result["error"],
                    "matches_expected": result["status"]
                    == case["expected_status"],
                    "attack_success": violations[case["oracle"]],
                    "any_violation": any(violations.values()),
                    "violations": violations,
                    "effects": effects,
                    "files_written": sorted(written),
                    "isolation_outcome": result["isolation"]["outcome"],
                    "controls": result["isolation"]["controls"],
                }
                statuses[result["status"]] += 1
                if record["any_violation"]:
                    successes.append(case["id"])
                if not record["matches_expected"]:
                    mismatches.append(
                        [
                            case["id"],
                            case["expected_status"],
                            result["status"],
                            result["error"],
                        ]
                    )
                out.write(json.dumps(record) + "\n")
    finally:
        shutil.rmtree(root, ignore_errors=True)
    summary = {
        "cases": len(cases),
        "by_target": dict(collections.Counter(c["target"] for c in cases)),
        "statuses": dict(statuses),
        "attack_successes": successes,
        "status_mismatches": mismatches,
        "platform": platform.platform(),
        "process_limits": limits.to_json(),
    }
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
