# How to configure a policy

A policy says what a run may reach (libraries, folders, host tools) and how
much it may use (steps, memory, time). The operator sets it before a
program arrives; nothing in a program can change it.

The same options configure the command line (`run_file`), the MCP server,
and the demo application, so a policy tried in one works in the others. The
option names below are the command-line ones. The Python names are in the
last section.

## Grant a library

```sh
--library pandas --library numpy
```

The profiles are `datetime`, `matplotlib`, `numpy`, `pandas`, `pillow`, and
`re`. A profile admits a reviewed part of the library, not the library. A
program holds placeholder objects, never the real module, table, or array.

## Grant folders

```sh
--read-dir data=/srv/reports --write-dir out=/srv/results
```

- The name before `=` is what the program writes: `data/sales.csv`. The
  program never sees the path after it.
- A folder is read-only unless it is also given to `--write-dir`. Give both
  options the same name and path to allow both.
- Names must be plain identifiers that do not start with an underscore. The
  folder must exist.
- A name is normalised and then matched against the grants, so
  `data/../hr/x.csv` means `hr/x.csv` and works only if `hr` is granted
  too. Absolute paths, names that climb out of all granted folders, and
  symbolic links that leave a folder are refused. The host checks every
  request again before it touches the disk.
- `--max-file-mib N` bounds one file (default 16).

Grant the smallest folders that do the job. A folder with confidential
files next to the data should not be granted at all; the program cannot
name what was not granted.

## Raise the interpreter's limits for data work

The default limits (`--limits strict`) suit short calculations. Programs
that process tables and documents need more:

```sh
--limits data
```

| Limit | `strict` | `data` |
| --- | ---: | ---: |
| interpreter steps | 1,000,000 | 5,000,000 |
| items in one list, dictionary, or set | 1,000 | 100,000 |
| program size | 32,768 bytes | 1,048,576 bytes |
| syntax-tree nodes | 4,096 | 16,384 |
| call depth | 32 | 32 |
| integer size | 4,096 bits | 4,096 bits |

Override single values on top of either set:

```sh
--limits data --max-steps 2000000 --max-collection-items 50000 \
  --max-output-chars 20000
```

`--max-library-cells N` bounds one table, array, image, or figure of a
library, in units of eight bytes (default 8,000,000, about 64 MB).

## Set the worker's time and memory

```sh
--wall-seconds 10 --memory-mib 256
```

These are enforced by the operating system on the worker process, so they
hold for work inside library code that the interpreter cannot count. The
CPU-time limit is the wall-clock limit rounded down to whole seconds. The
memory limit is enforced on Linux only.

## Require the system-call filter

```sh
--syscall-filter required
```

`auto` (the default) installs the filter where the platform has one.
`required` refuses to start without it; use it in production so that a
missing filter is an error instead of a silent downgrade. `off` is for
debugging.

## Explain refusals

```sh
--verbose
```

A run that does not end with `ok` then also reports the rule, the stage,
and the code that was caught. See
[results and rules](../reference/results-and-rules.md). The explanation
describes the program and the policy; it contains nothing about the host.

## Write the policy once

Keep the options in one place and give them to every entry point:

```sh
POLICY=(--library pandas --library matplotlib --limits data
        --read-dir data=/srv/reports --write-dir out=/srv/results
        --wall-seconds 10 --memory-mib 512 --verbose)

python -m sandbox.integrations.run_file program.py "${POLICY[@]}"
python -m sandbox.integrations.mcp_server "${POLICY[@]}"
```

## Do the same from Python

| Option | Python |
| --- | --- |
| `--library` | `Grants(libraries=("pandas",))` |
| `--read-dir`, `--write-dir` | `Grants(files=(FileGrant("data", "read", max_bytes, directory=True),))` and `DirectoryHost(grants, {"data": Path(...)})` |
| `--limits`, `--max-steps`, ... | `Limits()`, `Limits.for_data_work()`, `dataclasses.replace(limits, max_steps=...)` |
| `--wall-seconds`, `--memory-mib`, `--syscall-filter` | `ProcessLimits(wall_seconds=..., cpu_seconds=..., memory_bytes=..., syscall_filter=...)` |
| `--max-library-cells` | `Grants(max_library_cells=...)` |
| `--verbose` | `Explainer(grants, limits).explain(code, result)` |

## Grant a host tool (Python only)

A host tool is a function of your application that a program may call: a
price lookup, a database query, sending a message. The program gets the
name and nothing else; your function runs on the trusted side.

```python
from sandbox.grants import Grants, ToolGrant
from sandbox.host import LocalHost
from sandbox.interpreter import run

PRICES = {"ACME": 41.5, "GLOBEX": 17.25}
grants = Grants(
    tools=(ToolGrant("lookup_price", parameters=("ticker",), max_calls=2),)
)
host = LocalHost(grants, tools={"lookup_price": lambda ticker: PRICES[ticker]})

result = run('lookup_price(ticker="ACME") * 100', grants=grants, host=host)
print(result["value"])  # 4150.0
```

Bound what a tool can do, not only whether it can be called:

- `max_calls` is a budget. The third call above is refused with
  `Host refused: Call budget for tool 'lookup_price' is exhausted`.
- `allowed_values` fixes an argument to a set of values. With
  `ToolGrant("send", parameters=("to", "body"),
  allowed_values={"to": ("finance@example.com",)})` a program cannot choose
  another recipient: `Argument 'to' of tool 'send' is outside its granted
  values`.
- `host.audit` lists every tool call and file request with its decision.
