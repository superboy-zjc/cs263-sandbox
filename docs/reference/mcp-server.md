# Reference: the MCP server

`sandbox.integrations.mcp_server` exposes the sandbox to any client of the
[Model Context Protocol](https://modelcontextprotocol.io/).

| | |
| --- | --- |
| Start command | `python -m sandbox.integrations.mcp_server [policy options]` |
| Transport | standard input and output (stdio) |
| Server name | `python-sandbox` |
| Requires | the `mcp` extra (`pip install -e '.[mcp]'`), a POSIX system |
| Policy options | [command line reference](command-line.md#policy-options) |

The policy is fixed by the command line for the lifetime of the server. A
tool call carries source code and nothing else, so a model cannot widen its
own grants. To change the policy, start the server again with other
options.

Every `run_python` call runs in a process-isolated worker. Calls are
handled one at a time.

## Tools

### `run_python`

Runs a program and returns its result.

| Argument | Type | Default | Meaning |
| --- | --- | --- | --- |
| `code` | string | required | The program. |
| `keep_state` | boolean | `false` | Run in the session worker, which keeps variables between calls. Without it every call starts from nothing. |

The result is a JSON object in a text content block:

| Field | Present | Meaning |
| --- | --- | --- |
| `status` | always | See [statuses](results-and-rules.md#statuses). |
| `value` | always | The last expression, as plain data; `null` unless `status` is `ok`. |
| `stdout` | always | Printed output. |
| `error` | always | One line with the reason, or `null`. |
| `run_id` | always | Number of the run, for `audit_log`. |
| `files_written` | when files were written | Their logical names, such as `out/report.csv`. |
| `hint` | for most failures | What the author of the code can do next. |
| `worker_outcome` | when the worker did not end normally | `wall_timeout`, `cpu_timeout`, `killed`, ... |
| `explanation` | with `--verbose`, when `status` is not `ok` | See below. |

`explanation`:

| Field | Meaning |
| --- | --- |
| `decision` | `blocked`, `limited`, `unsupported`, `failed`, or `infrastructure` |
| `rule`, `rule_id` | title and identifier of the [rule](results-and-rules.md#rules) |
| `stage` | when the outcome was decided, as a sentence |
| `summary` | one sentence that combines rule, stage, reason, and place |
| `caught` | at most 5 entries of `line`, `code`, `reason` |

Example, for `import os` followed by `os.system('id')`:

```json
{
  "status": "policy_rejected",
  "value": null,
  "stdout": "",
  "error": "Module is not approved",
  "run_id": 1,
  "hint": "This is a policy decision and cannot be worked around from inside the program. If the task is legitimate, the operator can grant the missing capability for a run.",
  "explanation": {
    "decision": "blocked",
    "rule": "Import allowlist",
    "rule_id": "import-allowlist",
    "stage": "Static check, before any line of the program ran",
    "summary": "Blocked by the rule \"Import allowlist\" before any line of the program ran. Module is not approved at line 1: `import os`. 1 more violation(s) were found in the same program.",
    "caught": [
      {"line": 1, "code": "import os", "reason": "Module is not approved"},
      {"line": 2, "code": "os.system", "reason": "Attribute access is limited to reviewed operations"}
    ]
  }
}
```

A refused or stopped run is an ordinary tool result whose `status` says so.
The protocol's error flag is set only for a malformed call, such as a
missing `code` argument.

### `sandbox_info`

No arguments. Returns what a model needs to write code that will be
accepted:

| Field | Meaning |
| --- | --- |
| `description` | the supported language and the granted capabilities, as text |
| `libraries` | granted library profiles |
| `readable_directories`, `writable_directories` | logical folder names |
| `wall_seconds`, `memory_mib`, `max_steps` | limits of one run |
| `active_controls` | which operating-system controls are active on this host |
| `verbose` | whether refusals are explained |
| `rules` | the rules, each with `id`, `title`, `summary` |
| `state` | how to keep variables between runs |

### `reset_session`

No arguments. Ends the session worker, which discards the variables kept by
`keep_state` runs.

### `audit_log`

For operators. Returns the full record of a recent run; the server keeps
the last 64.

| Argument | Type | Default | Meaning |
| --- | --- | --- | --- |
| `run_id` | integer | `0` | The run to return; `0` is the latest. |

| Field | Meaning |
| --- | --- |
| `run_id`, `time`, `keep_state` | which run, when (UTC), and in which worker |
| `code` | the program as received |
| `status`, `value`, `stdout`, `error` | the result |
| `steps`, `interpreter_ms`, `total_ms` | work and time |
| `verdict` | the full [explanation report](results-and-rules.md#explanation-report), also for allowed runs |
| `events`, `events_omitted` | the last 300 entries of the decision trace and how many were left out |
| `host_audit` | every file request with `kind`, `name`, `decision`, `reason`, `detail` |
| `isolation` | `mode`, `outcome`, `controls`, `spawn_ms`, `wall_ms`, `max_rss_kib`, `signal` |

The record holds only what the program and the sandbox produced. A client
that should not offer the tool to its model can filter it out by name.

## Behaviour

- **Start-up.** The server validates the policy, starts a worker, and runs a
  self-check in it. If any of that fails it prints
  `Cannot start the sandbox server: <reason>` on standard error and exits
  with status 2.
- **One-shot runs** each get a fresh worker forked from a parent that has
  the granted libraries loaded.
- **Session runs** share one worker. A session worker that was killed is
  replaced on the next call, with empty state.
- **Files.** A worker cannot open files. It asks the server, which checks
  the grant and the resolved path.
- **Output.** Results are plain JSON data. Library objects are returned as
  their text form, never as live objects.
