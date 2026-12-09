<img width="2486" height="1310" alt="cb13867bdf31719aa33717e9449bd715" src="https://github.com/user-attachments/assets/f7bf6bed-fc6f-4409-889a-8836a78b75e6" /># Lightweight, Secure Python Execution for AI-Generated Code

A resource-constrained, interpreter-based sandbox for Python 3.11. It runs
code written by an AI agent with static AST analysis, dynamic security checks
during interpretation, and LLM-assisted allowlists for third-party libraries.
CS263 course project.

## Motivation

- **Code generation.** AI agents generate and execute code to accomplish
  tasks such as financial calculations and data analysis.
- **Existing approaches.** Conventional approaches isolate AI-generated code
  using virtual machines or container-based sandboxes.
- **Resource overhead.** These isolation mechanisms can introduce substantial
  resource overhead, particularly on resource-constrained devices.
- **Goal.** Enable lightweight, secure Python execution with minimal overhead
  and high compatibility.

## Project overview

**Survey.** We studied Python sandbox escape techniques collected from pyjail
cheat sheets, sandbox unit tests, and cybersecurity benchmarks, and identified
four security challenges:

1. Python's dynamic reflection and access to internal attributes, such as
   `__init__.__globals__`.
2. Indirect access to dangerous modules and methods through benign modules,
   such as `random._os`.
3. Limited understanding of the security implications of third-party
   libraries.
4. Resource exhaustion attacks that are hard to detect, such as
   `while True: pass` and `[0] * 10 ** 9`.

**Implementation.** The sandbox interprets the program's AST itself; the code
never reaches CPython's `exec`, `compile`, or `eval`.

- Static AST analysis rejects a program before any statement runs when it uses
  a name, attribute, module, or syntax outside the allowed set.
- Dynamic checks during interpretation decide every attribute access and call
  from the real type of the value, its arguments, and what the run was
  granted. The program holds plain data and placeholder objects, never real
  modules or library objects.
- Third-party libraries (pandas, numpy, matplotlib) are reached through
  allowlists of individual methods. The operations the two benchmarks use were
  labelled by an LLM for security-sensitive behaviour and checked against the
  real signatures and with probe programs.
- Resource limits cover the whole run: step, size, and output counters in the
  interpreter, and a worker process with time and memory limits and a
  system-call filter.

**Evaluation.**

- Security: 559 sandbox escape payload variants from a pyjail cheat sheet and
  existing sandbox unit tests.
- Usability: 4,623 financial-QA programs and 386 DS-1000 problems.
- Performance: per-request latency, CPU time, and memory against native
  Python and a Docker-based sandbox.

## Findings

- **Security.** 0 of 559 attack programs succeeded (469 cheat-sheet payloads,
  90 escape unit tests).
- **Usability.** Financial QA matches plain Python on 4,601 of 4,601 programs.
  On DS-1000, 77% of the model-written solutions that pass in plain Python
  also pass in the sandbox (298 of 386).
- **Performance.** About 50 times faster per request than a Docker-based
  sandbox (5 ms against 275 ms), using 15 times less CPU, at 1.6 times the
  memory (19 against 12 MiB). Against native Python without a sandbox, a
  request takes about 3 times as long (5 ms against 1.5 ms).

![559 attack programs, none succeeded](figures/eval-security-attacks.png)

![Pass rate against plain Python](figures/eval-usability-pass-rate.png)

![Time, CPU time and memory per request](figures/eval-performance.png)

## Challenges

- A Python-based interpreter can only check operations in Python space. It
  has no visibility into native code implemented in C.
- CPython-level binary bugs can still violate the security assumptions of the
  sandbox.
- Scalability is limited, because every module needs to be audited and
  allowlisted.
- Security cannot be formally proven or fully guaranteed.

## Quick start

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -e '.[test,libraries,mcp]'
.venv/bin/python -m pytest -q
.venv/bin/ruff check sandbox tests scripts demo examples
```

Run a program file under a policy, and ask why an attack was refused:

```sh
.venv/bin/python -m sandbox.integrations.run_file \
  examples/benign/03_orders_by_region.py \
  --library pandas --read-dir data=examples/data

.venv/bin/python -m sandbox.integrations.run_file \
  examples/adversarial/04_class_walk.py --verbose
```

```text
status: policy_rejected
error: Attribute access is limited to reviewed operations
decision: blocked
rule: Attribute and method allowlist (attribute-allowlist)
stage: Static check, before any line of the program ran
caught:
  line 3: ().__class__.__base__.__subclasses__
  ...
```

Three more ways to use it:

- **From an AI agent.** `python -m sandbox.integrations.mcp_server` serves
  the sandbox over the Model Context Protocol; see
  [connect an agent](docs/tutorials/connect-an-agent.md).
- **In a demo application.** `python -m demo` starts a data-analyst chatbot
  driven by a real model, whose code runs in the sandbox. A malicious user's
  prompt injection gets the model to run hostile code, and the sandbox stops
  it; see [run the demo](docs/tutorials/run-the-demo.md).
- **From Python:**

```python
from sandbox.grants import FileGrant, Grants
from sandbox.host import LocalHost
from sandbox.interpreter import run

result = run("total = sum([1, 2, 3])\ntotal * 2")
print(result["status"], result["value"])  # ok 12

# A library and a file are available only when the run is granted them.
grants = Grants(
    libraries=("pandas",),
    files=(FileGrant("data", "read", 1_000_000, directory=True),),
)
host = LocalHost(
    grants, files={"data/sales.csv": b"region,amount\nwest,3\neast,4\nwest,5\n"}
)
code = """
import pandas as pd
table = pd.read_csv("data/sales.csv")
table.groupby("region")["amount"].sum().to_dict()
"""
print(run(code, grants=grants, host=host)["value"])  # {'east': 4, 'west': 8}

# Refused: a path outside the grant, and a loop that never ends.
print(run('import pandas as pd\npd.read_csv("/etc/passwd")',
          grants=grants, host=host)["status"])  # policy_rejected
print(run("while True:\n    pass")["status"])  # resource_limit
```

## Repository layout

| Path | Contents |
| --- | --- |
| `sandbox/interpreter.py`, `sandbox/policy.py` | The AST interpreter and the static check with its allowlists |
| `sandbox/grants.py`, `sandbox/host.py`, `sandbox/hosting.py` | Per-run grants, the trusted host, and mediated tools and files |
| `sandbox/libraries/` | Method allowlists for the libraries |
| `sandbox/explain.py` | The explanation of a refusal: rule, stage, and the code that was caught |
| `sandbox/integrations/` | The MCP server and the command that runs one program file |
| `sandbox/isolation.py`, `sandbox/seccomp.py` | The worker process, its limits, and the system-call filter |
| `sandbox/evaluation/` | The container harness used by the evaluation |
| `containers/` | Image build files for the sandbox, without and with the libraries |
| `examples/` | Benign and adversarial example programs with their expected outcomes |
| `demo/` | The demo application: a data-analyst chatbot on the sandbox's MCP server |
| `benchmarks/` | The 90 escape unit tests, the library boundary attacks, and the operation labels |
| `scripts/` | Evaluation runners: `pyjail/`, `isolation/`, `financial_qa/`, `ds1000/`, `baselines/`, `evaluation/` |
| `evidence/` | The recorded results behind every number above, with checksums |
| `figures/` | Charts drawn from `evidence/` |
| `docs/` | Tutorials, how-to guides, reference, and explanation |
| `tests/` | Unit tests |

## Documentation

[docs/README.md](docs/README.md) is the index, organised by the Diátaxis
framework.

- Tutorials: [your first sandboxed
  program](docs/tutorials/first-sandboxed-program.md), [connect an agent
  over MCP](docs/tutorials/connect-an-agent.md), [run the
  demo](docs/tutorials/run-the-demo.md), [run the
  benchmarks](docs/tutorials/run-the-benchmarks.md).
- How-to guides: [build](docs/how-to/build-the-sandbox.md),
  [configure a policy](docs/how-to/configure-a-policy.md), [run
  programs](docs/how-to/run-programs.md), [reproduce every
  number](docs/evaluation.md).
- Reference: [command line](docs/reference/command-line.md), [MCP
  server](docs/reference/mcp-server.md), [results and
  rules](docs/reference/results-and-rules.md), [examples](examples/README.md),
  [execution policy](docs/policy.md).
- Explanation: [how the sandbox
  decides](docs/explanation/how-the-sandbox-decides.md),
  [storyline](docs/storyline.md), [financial QA](docs/financial-report-qa.md), [Threat model](docs/threat-model.md).
- Supplementary evaluation: [memory management and long-lived sessions](docs/memory-management.md).
