# Reference: results, statuses, and rules

## Statuses

`status` is the first thing to read in a result. `ok` is the only success.

| Status | Decision | Set by | Meaning |
| --- | --- | --- | --- |
| `ok` | allowed | interpreter | The program ran to its end. |
| `policy_rejected` | blocked | interpreter, or the host for a file or tool request | An operation was outside the policy of this run. |
| `unsupported` | unsupported | interpreter | The program uses syntax outside the supported subset. Not a sign of an attack. |
| `resource_limit` | limited | interpreter | A counter was exceeded: steps, output, collection, string or integer size, call depth, program size. |
| `program_error` | failed | interpreter | The program was allowed to run and raised an error, as it would in ordinary Python. This includes invalid syntax and a size limit of a library profile. |
| `wall_timeout` | limited | worker's parent | The run passed its deadline and the worker was killed. |
| `cpu_timeout` | limited | operating system | The worker used up its CPU time. |
| `killed` | limited | operating system | The worker was killed, usually for memory. |
| `os_violation` | limited | operating system | The worker made a system call that the filter forbids and was ended. |
| `crashed` | limited | operating system | The worker process ended abnormally. |
| `protocol_error`, `internal_error` | infrastructure | sandbox | The sandbox did not complete the run. No result of the program was accepted. |

For every status other than `ok`, `value` is `null` and `error` holds one
line with the reason.

## Stages

A verbose explanation says at which stage the outcome was decided.

| Stage | When |
| --- | --- |
| Static check | Before any line of the program ran. The whole program was checked first, so nothing executed. |
| Run-time check | When the program reached the operation. Earlier lines did run. |
| Host check | When a file or tool request reached the trusted host, which refused it. |
| Resource limit | While the program was running, when a counter was exceeded. |
| Operating-system boundary | Outside the interpreter, on the worker process. |
| Program execution | The program ran and failed by itself. |
| Sandbox infrastructure | The sandbox itself failed; nothing can be said about the program. |

## Rules

Each refusal names one rule. The identifier is stable and meant for
programs; the title is meant for people.

| Identifier | Title | What it enforces |
| --- | --- | --- |
| `import-allowlist` | Import allowlist | A program can import only reviewed modules, and only their reviewed members. An import never returns a real module object. |
| `forbidden-names` | Forbidden names | Names that reach the interpreter's own machinery are refused: any name that starts with an underscore, the builtins `exec`, `compile`, `getattr`, `setattr`, `globals`, `locals`, `vars`, `dir`, `object`, `super`, and `open` without a file grant. |
| `attribute-allowlist` | Attribute and method allowlist | A program can use only reviewed methods and attributes. This closes the escape through `__class__`, `__subclasses__`, `__globals__`, and keeps library features that run code or name files (`query`, `eval`, pickles) out of reach. |
| `call-targets` | Reviewed call targets | A call is permitted by what the callee is, not by its name. Only reviewed functions, methods, and granted tools can be called, with reviewed arguments. |
| `file-grants` | File grants | A program can read or write only the files granted for this run, by logical name. A name is normalised first (`data/../hr/x` means `hr/x`); an absolute path or a name that leads out of the granted folders is refused, and the host checks every request again. |
| `tool-grants` | Host tool grants | A program can call only the granted host tools, within their call budget and allowed argument values. |
| `library-profile` | Library profile | A granted library exposes a reviewed subset of its operations. An operation, argument, or result type outside it is refused. |
| `language-subset` | Supported language subset | The interpreter implements a subset of Python; syntax outside it is refused before the program starts. |
| `resource-limits` | Interpreter resource limits | Every run has a budget of steps, output, collection size, string and integer size, and call depth. |
| `process-isolation` | Process isolation | Each run has its own worker process with a deadline, CPU and memory limits, no new files, sockets, or processes, and a system-call filter. |
| `program-error` | Program error | The program was allowed to run and failed by itself. |
| `infrastructure` | Sandbox infrastructure | The sandbox itself did not complete the run. |
| `allowed` | Within policy | Every operation of the program was inside the policy. |

## Explanation report

`sandbox.explain.Explainer(grants, limits).explain(code, result)` returns:

| Field | Type | Meaning |
| --- | --- | --- |
| `outcome` | string | `allowed`, `blocked`, `limited`, `unsupported`, `failed`, or `infrastructure` |
| `status` | string | the status of the run |
| `stage`, `stage_title` | string | the stage as an identifier and as a sentence |
| `rule` | object | `id`, `title`, `summary` of the rule that decided |
| `reason` | string | the reason in one line |
| `executed` | boolean | whether any line of the program ran |
| `findings` | list | at most 12 entries, one per piece of code that was caught |
| `summary` | string | one sentence that combines the above |
| `hint` | string | what the author of the program can do |

Each finding has `rule`, `rule_title`, `status`, `reason`, `line`, `column`,
`end_line`, `end_column` (1-based lines, 0-based columns), and `source`, the
text of the expression, at most 240 characters. For a program that was
refused by the static check, the findings list every violation in the
program, not only the first.

## Decision trace

The Python API returns `events`: one entry per security-relevant operation,
with `line`, `column`, `end_line`, `end_column`, `operation`, `decision`
(`allowed`, `rejected`, `failed`), and `reason`. The list is bounded; the
entry that ended the run is always kept.

## Host audit

`host.audit` of a `LocalHost` or `DirectoryHost` lists every file and tool
request that reached the trusted side: `kind` (`read`, `write`, `tool`),
`name`, `decision` (`allowed`, `refused`), `reason`, and `detail` (the size
of a file, with its SHA-256 in `detail_sha256`). A request that the
interpreter already refused, such as a name with `..`, never reaches the
host and is not listed.
