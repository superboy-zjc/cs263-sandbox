# How to run programs in the sandbox

There are four ways in. They share one interpreter and one policy model;
choose by who calls the sandbox.

| Caller | Use |
| --- | --- |
| a person at a terminal, a shell script | [the command line](#from-the-command-line) |
| an AI agent or an IDE assistant | [the MCP server](#as-an-mcp-server) |
| your Python service, one program at a time | [a sealed worker](#from-python-in-a-sealed-worker) |
| a unit test, a trusted batch job | [the in-process call](#from-python-in-this-process) |

The policy options (`--library`, `--read-dir`, and the rest) are described
in [configure a policy](configure-a-policy.md).

## From the command line

```sh
python -m sandbox.integrations.run_file program.py \
  --library pandas --read-dir data=./data --verbose
```

- Use `-` as the file name to read the program from standard input.
- Add `--json` to get the result as JSON for another program.
- The exit status is `0` when the program ran to its end, `1` when it was
  refused, stopped, or failed, and `2` when the command line, the file, or
  the policy cannot be used.

```sh
if python -m sandbox.integrations.run_file generated.py --json > result.json
then echo "ran"; else echo "did not complete: see result.json"; fi
```

Each invocation starts one worker process, runs the program in it, and
exits. For many programs, use the server or the Python API, which keep a
loaded parent process and fork a worker per program in a few milliseconds.

## As an MCP server

```sh
python -m sandbox.integrations.mcp_server \
  --library pandas --read-dir data=./data --verbose
```

The server speaks the Model Context Protocol on standard input and output,
so it is started by the client, not by hand. The
[agent tutorial](../tutorials/connect-an-agent.md) shows the configuration
for each client, and the [server reference](../reference/mcp-server.md)
lists its tools.

## From Python, in a sealed worker

Use this in a service that runs code it did not write.

```python
from pathlib import Path

from sandbox.grants import FileGrant, Grants
from sandbox.host import DirectoryHost
from sandbox.isolation import IsolatedRunner, MEBIBYTE, ProcessLimits
from sandbox.policy import Limits

grants = Grants(
    libraries=("pandas",),
    files=(
        FileGrant("data", "read", 4 * MEBIBYTE, directory=True),
        FileGrant("out", "write", 4 * MEBIBYTE, directory=True),
    ),
)
limits = Limits.for_data_work()
process = ProcessLimits(wall_seconds=10, memory_bytes=256 * MEBIBYTE)

with IsolatedRunner(limits, process, preload=("pandas",)) as runner:
    host = DirectoryHost(
        grants, {"data": Path("examples/data"), "out": Path("/srv/results")}
    )
    result = runner.run(code, grants, host)
```

- Create the runner once and keep it. It holds a parent process that has
  the libraries of `preload` loaded; every `run` forks a fresh worker from
  it, applies the limits, and discards the worker afterwards.
- Create a new host per task. `host.audit` then lists the file requests of
  that task with their decisions, and `host.written` holds what it wrote.
- The worker cannot open files. It asks the host over a pipe, and the host
  decides by the grants.
- `runner.run` does not raise for anything the program does. It raises
  `IsolationError` only when the worker cannot be started.

### Keep variables between steps

An agent often sends several programs that build on each other. A session
keeps one worker and its variables:

```python
with runner.session(grants, host) as session:
    session.run('import pandas as pd\norders = pd.read_csv("data/orders.csv")')
    result = session.run('len(orders[orders["region"] == "West"])')
    print(result["value"])  # 4
```

Each step has its own step and output budget and its own deadline; the
CPU-time limit covers the whole session. Use one session per task:
variables of one task must not be visible to the next.

## From Python, in this process

```python
from sandbox.interpreter import Session, run

result = run("total = sum([1, 2, 3])\ntotal * 2")
print(result["status"], result["value"])  # ok 12

session = Session()
session.run("rates = {'USD': 1.0, 'EUR': 1.08}")
print(session.run("round(250 * rates['EUR'], 2)")["value"])  # 270.0
```

`run` and `Session` accept `limits=`, `grants=`, and `host=` like the
runner. The interpreter's rules and counters apply in full. What is missing
is the operating-system layer: there is no deadline on work inside a
library and no memory limit. Use it for tests and for programs you trust
not to be hostile, and the sealed worker for everything else.

## Read the result

Every way in returns the same fields:

| Field | Meaning |
| --- | --- |
| `status` | how the run ended; `ok` is the only success |
| `value` | the last expression of the program, as plain data |
| `stdout` | what the program printed, up to the output limit |
| `error` | one line that says why the run did not complete |

Treat every status other than `ok` as "no result": do not use `value` or
`stdout` of such a run. The statuses are listed in
[results and rules](../reference/results-and-rules.md).

The Python API adds `steps`, `events` (the decision trace), `elapsed_ms`,
and, from a worker, `isolation` (the controls that were active, the time to
start the worker, and its peak memory).

## Explain a refusal

On the command line and in the MCP server, add `--verbose`. In Python:

```python
from sandbox.explain import Explainer

report = Explainer(grants, limits).explain(code, result)
print(report["outcome"])        # blocked
print(report["rule"]["title"])  # File grants
print(report["stage_title"])    # Run-time check, when the program reached ...
for finding in report["findings"]:
    print(finding["line"], finding["source"], "-", finding["reason"])
```

Give the explainer the same grants and limits as the run. It re-checks the
program text against the policy without running anything, and combines that
with the events of the run.

## Rewrite a harmless program that was refused

The sandbox admits a reviewed part of Python and of each library, so some
harmless programs are refused. The explanation tells you what to change:

| The explanation says | Do this |
| --- | --- |
| rule "Supported language subset" | rewrite the construct; classes, decorators, `with` on anything but a granted file, and `yield` are outside the subset |
| rule "Attribute and method allowlist" on a library method | use an admitted method that does the same |
| rule "Reviewed call targets" or "Library profile" | the method is admitted but not with these arguments; for example use `groupby(...)[column].agg([...])` in place of named aggregation |
| rule "Import allowlist" | grant the library with `--library`, or do without the module |
| rule "File grants" | grant the folder, or use a name inside a granted folder |
| rule "Interpreter resource limits" | use `--limits data` or raise the single limit |

`examples/unsupported/01_named_aggregation.py` and
`examples/benign/03_orders_by_region.py` are such a pair.
