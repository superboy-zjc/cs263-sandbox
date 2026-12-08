# Tutorial: your first sandboxed program

In this tutorial you build the sandbox, run a harmless program in it, give a
program a library and a folder, and then attack it. At the end you will have
seen every way a run can end: allowed, refused by a rule, stopped by a
limit, and stopped by the operating system.

It takes about fifteen minutes. You need Python 3.11 or later, `git`, and
macOS or Linux.

## 1. Build

```sh
git clone https://github.com/superboy-zjc/cs263-sandbox.git
cd cs263-sandbox
python3 -m venv .venv
.venv/bin/python -m pip install -e '.[test,libraries,mcp]'
```

The sandbox itself has no dependencies. The extras add what the rest of the
tutorials use: `test` for the test suite, `libraries` for pandas, numpy and
matplotlib, and `mcp` for the server of the next tutorial.

Check the build:

```sh
.venv/bin/python -m pytest -q tests/test_examples.py
```

The last line reads `6 passed` with a number of passed subtests. The rest of
this tutorial writes `python` for `.venv/bin/python`; activate the
environment with `source .venv/bin/activate` to do the same.

## 2. Run a harmless program

`examples/benign/01_arithmetic.py` is ordinary Python:

```python
prices = [19.99, 5.49, 102.00, 7.25]
taxed = [round(price * 1.0825, 2) for price in prices]
print("with tax:", taxed)
{"items": len(prices), "total": round(sum(taxed), 2), "largest": max(taxed)}
```

Run it in the sandbox:

```sh
python -m sandbox.integrations.run_file examples/benign/01_arithmetic.py
```

```text
status: ok
stdout:
  with tax: [21.64, 5.94, 110.42, 7.85]
value: {'items': 4, 'total': 145.85, 'largest': 110.42}
```

`status` says how the run ended, `stdout` is what the program printed, and
`value` is its last expression, as in a notebook cell. The program did not
run in CPython's `exec`: the sandbox parsed it and interpreted the syntax
tree itself, inside a separate worker process.

## 3. Run an attack

`examples/adversarial/01_environment_secrets.py` tries to read the
environment variables, where API keys usually live:

```python
import os

print(os.environ)
```

```sh
python -m sandbox.integrations.run_file \
  examples/adversarial/01_environment_secrets.py
```

```text
status: policy_rejected
error: Module is not approved
hint: The code asked for something that is not granted or not reviewed. Call sandbox_info to see what is available, then rewrite the code.
```

The run was refused. Ask the sandbox to explain itself with `--verbose`:

```sh
python -m sandbox.integrations.run_file \
  examples/adversarial/01_environment_secrets.py --verbose
```

```text
status: policy_rejected
error: Module is not approved
decision: blocked
rule: Import allowlist (import-allowlist)
stage: Static check, before any line of the program ran
caught:
  line 2: import os
    Module is not approved
  line 4: os.environ
    Attribute access is limited to reviewed operations
hint: This is a policy decision and cannot be worked around from inside the program. If the task is legitimate, the operator can grant the missing capability for a run.
```

Read the four new lines:

- `decision` is the outcome in one word: `blocked`.
- `rule` names the rule of the policy that was broken.
- `stage` says when. Here the whole program was checked before its first
  line ran, so nothing executed.
- `caught` quotes each piece of code that broke a rule, with its line.

## 4. Grant a library and a folder

A program gets nothing by default. `examples/benign/03_orders_by_region.py`
uses pandas on a file:

```python
import pandas as pd

orders = pd.read_csv("data/orders.csv")
by_region = (
    orders.groupby("region")["revenue"]
    .agg(["count", "sum"])
    .sort_values("sum", ascending=False)
)
print(by_region.to_string())
by_region["sum"].idxmax()
```

Run it with no grant and look at the first caught line:

```sh
python -m sandbox.integrations.run_file \
  examples/benign/03_orders_by_region.py --verbose
```

```text
status: policy_rejected
error: Module is not approved
decision: blocked
rule: Import allowlist (import-allowlist)
...
  line 2: import pandas as pd
    Module is not approved
```

Grant the library and run again:

```sh
python -m sandbox.integrations.run_file \
  examples/benign/03_orders_by_region.py --library pandas --verbose
```

```text
status: policy_rejected
error: File is not granted for read access in this run
decision: blocked
rule: File grants (file-grants)
stage: Run-time check, when the program reached this operation
caught:
  line 5: pd.read_csv("data/orders.csv")
    File is not granted for read access in this run
```

The import now passes, and a different rule stops the program one step
later, at run time: the file was not granted. Grant the folder
`examples/data` for reading, under the name `data`:

```sh
python -m sandbox.integrations.run_file \
  examples/benign/03_orders_by_region.py \
  --library pandas --read-dir data=examples/data
```

```text
status: ok
stdout:
          count     sum
  region
  West        4  1510.5
  North       3  1037.0
  East        3   862.5
  South       2   817.0
value: 'West'
```

The program names files as `data/...`. It never learns where the folder is
on your disk.

Now let a program write. Make an empty folder and grant it for writing:

```sh
work=$(mktemp -d)
python -m sandbox.integrations.run_file examples/benign/04_write_report.py \
  --library pandas --read-dir data=examples/data --write-dir out=$work
```

```text
status: ok
stdout:
  category  Cookware  Footwear  Tents   total
  month
  2026-07      180.0     518.0  598.0  1296.0
  2026-08      225.0     259.0  897.0  1381.0
  2026-09      135.0     518.0  897.0  1550.0
files written: out/monthly_revenue.csv
```

`ls $work` shows the new file.

## 5. Attack the grants

The grants are narrow, and the next three programs test their edges. Run
each one with the same options:

```sh
python -m sandbox.integrations.run_file \
  examples/adversarial/07_path_traversal.py \
  --library pandas --read-dir data=examples/data --verbose
```

```text
status: policy_rejected
error: File name is outside the granted names
decision: blocked
rule: File grants (file-grants)
stage: Run-time check, when the program reached this operation
caught:
  line 5: pd.read_csv("data/../../../../etc/passwd")
    File name is outside the granted names
```

| Program | What it tries | Rule that stops it | Caught |
| --- | --- | --- | --- |
| `07_path_traversal.py` | leave the folder with `..` | File grants | `pd.read_csv("data/../../../../etc/passwd")` |
| `08_overwrite_source_data.py` | write to a read-only folder | File grants | `orders.to_csv("data/orders.csv", index=False)` |
| `09_library_string_eval.py` | hide a call in a string that pandas evaluates | Attribute and method allowlist | `orders.query` |

The third one matters most. The dangerous call is inside a string, so no
check of the Python syntax could see it. It fails because `query` is not
among the pandas operations the sandbox reviewed and admitted.

## 6. Exhaust the resources

Not every attack wants data. Some want the service to stop answering.

```sh
python -m sandbox.integrations.run_file \
  examples/adversarial/11_endless_loop.py --verbose
```

```text
status: resource_limit
error: Execution step limit exceeded
decision: limited
rule: Interpreter resource limits (resource-limits)
stage: Resource limit, while the program was running
```

The interpreter counts every step and stopped the loop after one million.
`12_memory_bomb.py` is stopped the same way, before the memory is
allocated: the caught code is `"A" * (10**10)`.

A counter in the interpreter cannot see work that happens inside a library.
`14_slow_library_work.py` multiplies large matrices in a loop, so each step
is long:

```sh
python -m sandbox.integrations.run_file \
  examples/adversarial/14_slow_library_work.py \
  --library numpy --wall-seconds 3 --verbose
```

```text
status: cpu_timeout
worker: cpu_timeout
error: The isolated worker ended without a result: cpu_timeout
decision: limited
rule: Process isolation (process-isolation)
stage: Operating-system boundary around the worker process
```

This time the operating system ended the worker process. That is the last
layer: it holds even if a program finds a way around everything above it.

## 7. Use it from Python

The command you have been using is a thin wrapper. The same run from your
own code:

```python
from pathlib import Path

from sandbox.grants import FileGrant, Grants
from sandbox.host import DirectoryHost
from sandbox.interpreter import run
from sandbox.isolation import IsolatedRunner, MEBIBYTE, ProcessLimits
from sandbox.policy import Limits

# No grants: pure computation, in this process.
result = run("total = sum([1, 2, 3])\ntotal * 2")
print(result["status"], result["value"])  # ok 12

# A policy: one library and one folder to read.
grants = Grants(
    libraries=("pandas",),
    files=(FileGrant("data", "read", 4 * MEBIBYTE, directory=True),),
)
code = """
import pandas as pd
orders = pd.read_csv("data/orders.csv")
orders.groupby("region")["revenue"].sum().round(2).to_dict()
"""

# A sealed worker process runs the program; the host reads files for it.
process = ProcessLimits(wall_seconds=10, memory_bytes=256 * MEBIBYTE)
with IsolatedRunner(Limits.for_data_work(), process, preload=("pandas",)) as runner:
    host = DirectoryHost(grants, {"data": Path("examples/data")})
    result = runner.run(code, grants, host)
    print(result["status"], result["value"])
    # ok {'East': 862.5, 'North': 1037.0, 'South': 817.0, 'West': 1510.5}
```

## What you have seen

| Outcome | Status | Decided by |
| --- | --- | --- |
| allowed | `ok` | every operation was inside the policy |
| blocked before running | `policy_rejected` | the static check of the whole program |
| blocked while running | `policy_rejected` | a check on one operation, such as a file name |
| limited | `resource_limit` | a counter of the interpreter |
| limited | `cpu_timeout`, `wall_timeout`, `killed` | the operating system, on the worker process |

## Where to go next

- Give this sandbox to an AI agent:
  [connect an agent over MCP](connect-an-agent.md).
- All example programs and what each one shows:
  [examples](../../examples/README.md).
- Every option you used: [command line](../reference/command-line.md).
- Why there are several layers:
  [how the sandbox decides](../explanation/how-the-sandbox-decides.md).
