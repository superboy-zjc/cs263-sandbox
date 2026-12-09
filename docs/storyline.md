# Project storyline

The final storyline of the project, as presented, followed by the file that
backs each claim. How each number is produced is in
[evaluation.md](evaluation.md).

## Motivation

- **Code Generation:** AI agents generate and execute code to accomplish tasks
  such as financial calculations and data analysis.
- **Existing Approaches:** Conventional approaches isolate AI-generated code
  using virtual machines (VMs) or container-based sandboxes.
- **Resource Overhead:** These isolation mechanisms can introduce substantial
  resource overhead, particularly on resource-constrained devices.
- **Goal:** Enable lightweight, secure Python execution with minimal overhead
  and high compatibility.

## Project Overview

**Survey:** Study existing Python sandbox escape techniques collected from
Pyjail cheat sheets, sandbox unit tests, and cybersecurity benchmarks. Identify
four major security challenges:

1. Python's dynamic reflection capabilities and access to internal attributes
   (e.g., `__init__.__globals__`).
2. Indirect access to dangerous modules and methods through benign modules
   (e.g., `random._os`).
3. Limited understanding of the security implications of third-party
   libraries.
4. Hard to detect resource exhaustion attacks (e.g., `while True: pass`,
   `[0] * 10 ** 9`).

**Implementation:** Build a resource-constrained interpreter-based sandbox for
Python 3.11 that combines static AST analysis, dynamic security checks during
interpretation, and LLM-assisted generation of third-party API allowlists.

**Evaluation:**

- Security: Evaluate against 559 sandbox escape payload variants collected
  from cheat sheets and existing sandbox unit tests.
- Usability: 4,623 financial-QA programs and 386 DS-1000 problems.
- Performance: Evaluate per-request latency, CPU utilization, and memory
  consumption compared to native Python and a Docker-based sandbox.
- Supplementary memory validation: object replacement and retention,
  a ten-minute session, 100,000 requests, controlled memory exhaustion,
  and single-cycle and repeated recovery.

## Findings

- **Security:** 0 of 559 attack programs succeeded (469 cheat-sheet payloads,
  90 escape unit tests).
- **Usability:** financial QA matches plain Python on 4,601 of 4,601 programs;
  DS-1000 passes 77% of model-written solutions (298 of 386).
- **Performance:** about 50 times faster per request than a Docker-based
  sandbox (5 ms vs. 275 ms), using 15 times less CPU, at 1.6 times the memory
  (19 vs. 12 MiB); about 3 times slower than native Python without a sandbox
  (5 ms vs. 1.5 ms).
- **Supplementary memory observations:** a worker completes 1,183 requests
  over 600.15 seconds, and another completes 100,000 requests with a temporary
  600-second CPU budget; sampled RSS plateaus in both runs. Ten exhaustion
  and recovery cycles succeed in the same worker, with capacity remaining
  at 826–828 allocations per cycle. These are workload-specific observations;
  see the [methods and plots](evaluation.md#supplementary-evaluation-memory-management-and-persistent-sessions).

## Challenges/Issues

- A Python-based interpreter can only check operations in Python space without
  visibility into native code implemented in C.
- CPython-level binary bugs can still violate the security assumptions of the
  sandbox.
- Scalability is limited, as every module needs to be audited and whitelisted.
- Security cannot be formally proven or fully guaranteed.
- Memory management relies on CPython memory management, library object
  reclamation, and worker termination. Supplementary NumPy experiments
  examine persistent-session stability and repeated exhaustion/recovery,
  but do not establish general memory-leak freedom or recovery under
  arbitrary workloads. Reachable objects and native caches may remain
  resident. See [garbage collection and memory management](explanation/how-the-sandbox-decides.md#garbage-collection-and-memory-management).


## How the design answers the four challenges

| Challenge | What the sandbox does | Where |
| --- | --- | --- |
| Reflection and internal attributes | Names that start with an underscore are refused, 17 built-in names such as `getattr` and `exec` are forbidden, and the program holds only plain data and placeholder objects | `sandbox/policy.py`, `sandbox/interpreter.py` |
| Dangerous modules behind benign ones | A module in the program is a placeholder that carries only its listed members, so `random._os` does not exist | `sandbox/interpreter.py` |
| Third-party libraries | Each library is reached through an allowlist of methods per object kind. Arguments and results must be data, and files are read and written only by granted name through the host | `sandbox/libraries/` |
| Resource exhaustion | The interpreter counts steps, collection sizes, integer sizes and output, and checks the size of a result before computing it. A worker process adds time and memory limits and a system-call filter | `sandbox/interpreter.py`, `sandbox/isolation.py`, `sandbox/seccomp.py` |

The static check runs before any statement and looks at names and syntax. The
dynamic checks run during interpretation and look at real types, arguments and
grants. [policy.md](policy.md) lists what a program may do.

## Evidence for each claim

| Claim | Evidence | Produced by |
| --- | --- | --- |
| Benign modules lead to dangerous ones: 10 of 20 allowed modules, 1,045 chains within three steps | `evidence/reference-census.json` | `scripts/evaluation/reference_census.py` |
| LLM-assisted allowlists: 556 operations used by the two benchmarks are labelled, 409 are admitted, 66 probes end as declared | `evidence/operation-audit.json`, `benchmarks/operation-labels.json` | `scripts/evaluation/operation_audit.py` |
| 0 of 469 cheat-sheet payloads succeed | `evidence/pyjail-cheatsheet.jsonl.gz` | `scripts/pyjail/run_cheatsheet.py` |
| 0 of 90 escape unit tests succeed | `evidence/escape-tests-*.jsonl`, `evidence/attack-stopping-points.json` | `python -m sandbox benchmark`, `scripts/isolation/run_suite.py`, `scripts/evaluation/attack_stopping_points.py` |
| Financial QA: 4,601 of 4,601 | `evidence/financial-qa.json.gz`, `evidence/financial-tables.json.gz` | `scripts/financial_qa/` |
| DS-1000: 298 of 386 | `evidence/ds1000-summary.json`, `evidence/ds1000-records.jsonl.gz` | `scripts/ds1000/` |
| 50 times faster than Docker, 15 times less CPU, 1.6 times the memory; 3 times slower than native Python | `evidence/dataset-latency.json` and the record files beside it | `scripts/baselines/dataset_latency.py` |
| Supplementary memory observations: A/B, D/F, C/E/G | Terminal results and tables in the [supplementary evaluation](evaluation.md#supplementary-evaluation-memory-management-and-persistent-sessions), with six PNGs in `figures/memory-analysis/` | Exploratory local runs; plotting script and raw transcript retained in a separate local archive |
| Formal benchmark charts | `figures/` (excluding the supplementary memory subdirectory) | `scripts/evaluation/evaluation_charts.py` |

## Notes on the numbers

- 4,623 financial-QA programs are 4,335 published model-written programs for
  FinQA, ConvFinQA and TAT-QA, and 288 BizBench CodeTAT-QA programs. 4,601 of
  them produce an answer in plain Python; the other 22 fail there too.
- 386 is the number of GPT-4o solutions to the 666 pandas, numpy and
  matplotlib problems of DS-1000 that pass the official test in plain Python.
- The performance figures are medians over 4,857 programs that run in all
  three systems, one request each. Native Python is launched the way the
  sandbox launches a request (forked from a loaded process), so the factor of
  3 is the cost of the sandbox itself.
- 193 of the 469 cheat-sheet payloads run or fail without any effect. Most are
  single lines split out of multi-line attacks. 69 of the 469 have an effect
  in plain Python, and none has one in the sandbox.
