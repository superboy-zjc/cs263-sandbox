# Reference: command line and policy options

Two commands run programs under an operator's policy. They take the same
policy options.

```text
python -m sandbox.integrations.run_file PROGRAM [--json] [policy options]
python -m sandbox.integrations.mcp_server [policy options]
```

A third command, `python -m sandbox benchmark`, runs a benchmark suite and
is described in [the evaluation](../evaluation.md).

## `run_file`

Runs one program in a process-isolated worker and prints the result.

| Argument | Meaning |
| --- | --- |
| `PROGRAM` | The program file, UTF-8 text, at most 4 MiB. `-` reads standard input. |
| `--json` | Print the result as JSON instead of text. |

| Exit status | Meaning |
| ---: | --- |
| 0 | The program ran to its end (`status` is `ok`). |
| 1 | The sandbox refused or stopped the program, or the program raised an error. |
| 2 | The command line, the program file, or the policy cannot be used. Nothing ran. The reason is on standard error. |

The text output has one field per line, in this order, each only when it
applies: `status`, `worker`, `stdout`, `value`, `error`, `files written`,
and with `--verbose` for a run that did not end with `ok`: `decision`,
`rule`, `stage`, `caught`, followed by `hint`. The JSON output is the result
object of the `run_python` tool in [the server reference](mcp-server.md).

## `mcp_server`

Serves the Model Context Protocol on standard input and output until the
client closes the connection. Diagnostics go to standard error. The exit
status is 2 when the policy cannot be used or a worker cannot be started.
See [the server reference](mcp-server.md).

## Policy options

| Option | Default | Meaning |
| --- | --- | --- |
| `--library NAME` | none | Grant a library profile. Repeatable. One of `datetime`, `matplotlib`, `numpy`, `pandas`, `pillow`, `re`. |
| `--read-dir NAME=PATH` | none | Grant the folder `PATH` for reading; programs name its files `NAME/...`. Repeatable. |
| `--write-dir NAME=PATH` | none | Grant the folder `PATH` for writing under the name `NAME`. Repeatable. The same `NAME=PATH` may be given to both options. |
| `--max-file-mib N` | 16 | Largest file a run may read or write. |
| `--limits strict\|data` | `strict` | The set of interpreter limits; see the table below. |
| `--max-steps N` | by `--limits` | Interpreter steps for one run. |
| `--max-collection-items N` | by `--limits` | Largest list, dictionary, or set. |
| `--max-output-chars N` | 16384 | Characters a program may print. |
| `--max-library-cells N` | 8000000 | Largest table, array, image, or figure of a library, in units of eight bytes. From 1 to 1,000,000,000. |
| `--wall-seconds S` | 10 | Deadline for one run, enforced on the worker process. The CPU-time limit is the same value in whole seconds, at least 1. |
| `--memory-mib N` | 256 | Memory a worker may add above its baseline (Linux). |
| `--syscall-filter auto\|required\|off` | `auto` | `auto` installs the system-call filter where available, `required` refuses to start without it, `off` disables it. |
| `--verbose` | off | Explain a run that did not end with `ok`: the rule, the stage, and the code that was caught. |

Constraints: at most 16 granted folders; a folder name is an identifier
that does not start with an underscore; a folder must exist; one name
cannot map to two paths.

## Interpreter limits

| Limit | `strict` | `data` | Option |
| --- | ---: | ---: | --- |
| steps | 1,000,000 | 5,000,000 | `--max-steps` |
| items in one collection | 1,000 | 100,000 | `--max-collection-items` |
| printed characters | 16,384 | 16,384 | `--max-output-chars` |
| program size in bytes | 32,768 | 1,048,576 | |
| syntax-tree nodes | 4,096 | 16,384 | |
| call depth | 32 | 32 | |
| integer size in bits | 4,096 | 4,096 | |

## Environment

The commands read no environment variables of their own. A worker inherits
the environment of the command; the interpreter gives programs no way to
read it. Library profiles honour the usual variables of their libraries,
such as `MPLCONFIGDIR` for matplotlib's cache folder.
