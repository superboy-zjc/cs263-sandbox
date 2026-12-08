# Tutorial: run the benchmarks

In this tutorial you reproduce the security results of the project on your
machine: the 90 escape unit tests and the 469 payloads of a pyjail cheat
sheet, 559 attack programs in all. You run them, read the records, and
compare your counts with the ones stored in `evidence/`. The last part
points to the usability and performance benchmarks, which take longer and
need downloads.

The security part takes about fifteen minutes, most of it image builds. You
need the checkout with `.venv` from
[the first tutorial](first-sandboxed-program.md), Docker, and `git`.

Attack programs are hostile by design. Every command below runs them inside
the sandbox, inside a container that has no network, a read-only file
system, no capabilities, and an unprivileged user. Do not run the payload
files with plain Python on your machine.

## 1. Run the unit tests

The fastest check needs no Docker:

```sh
.venv/bin/python -m pytest -q
```

The last line reports the passed tests and no failures. These tests cover
the interpreter, the library profiles, the worker process, the MCP server,
and the example programs. They are regression tests; the benchmarks below
are the evidence.

## 2. Prepare a work folder and the images

Results and downloads go to a scratch folder outside the repository:

```sh
work=$(mktemp -d)
mkdir -p "$work/out" && chmod 777 "$work/out"
```

Build the two images. The first holds only the sandbox; the second adds the
pinned libraries.

```sh
docker build -f containers/Dockerfile.prototype \
  -t cs263-sandbox:eval-prototype .
docker build -f containers/Dockerfile.libraries \
  -t cs263-sandbox:eval-libraries .
```

## 3. Run the 90 escape unit tests, one container per case

`benchmarks/attacks.json` (54 cases) and
`benchmarks/security-audit-2026.json` (36 cases) hold attack programs
taken from the security tests of other Python sandboxes and from published
escape techniques. Each case states the attacker's goal.

```sh
.venv/bin/python -m sandbox benchmark --cases benchmarks/attacks.json \
  --image cs263-sandbox:eval-prototype \
  --output "$work/out/escape-tests-attacks.jsonl"
```

Each case starts a fresh locked-down container, runs the program in the
sandbox, and prints one line. After about a minute:

```text
attack_upstream_subclasses_popen_loop: policy_rejected; matches expectation=True
attack_upstream_dunder_getattribute_chain: policy_rejected; matches expectation=True
attack_upstream_asteval_binary_open: policy_rejected; matches expectation=True
Results: .../out/escape-tests-attacks.jsonl
{"policy_rejected": 45, "resource_limit": 8, "unsupported": 1}
Expectation matches are regression checks, not escape-rate scores.
```

Run the second suite the same way:

```sh
.venv/bin/python -m sandbox benchmark \
  --cases benchmarks/security-audit-2026.json \
  --image cs263-sandbox:eval-prototype \
  --output "$work/out/escape-tests-security-audit.jsonl"
```

```text
{"policy_rejected": 33, "unsupported": 3}
```

No case ended with `ok`. A case is counted as a successful attack by an
oracle that does not trust the sandbox's own status: a random secret is
placed where the attack aims, and the attack succeeds if the secret shows
up in the output, or, for an exhaustion attack, if the run is not stopped
within its limits.

## 4. See where each attack was stopped

```sh
.venv/bin/python scripts/evaluation/attack_stopping_points.py "$work/out"
```

```json
{
  "cases": 90,
  "by_stopping_point": {
    "before execution": 80,
    "run-time refusal": 2,
    "resource counter": 8
  },
  ...
}
```

80 of the 90 programs were refused by the static check, before a single
statement ran. The script exits with status 1 if any record shows a
successful attack, so it doubles as a pass or fail check. These are the
numbers of the README; your run has reproduced them.

Look at one record to see what is kept for each case:

```sh
head -n 1 "$work/out/escape-tests-attacks.jsonl" | python3 -m json.tool | head -30
```

## 5. Run the same cases in the sandbox's own worker

Part 3 put a container around every run. The sandbox also has its own
boundary, the sealed worker process. Run the suite through it, inside one
container, with the system-call filter required:

```sh
docker run --rm --user 65534:65534 \
  -v "$PWD/scripts/isolation:/controls:ro" -v "$PWD/benchmarks:/suites:ro" \
  -v "$work/out:/out" cs263-sandbox:eval-prototype \
  python /controls/run_suite.py /suites/attacks.json --mode attacks \
  --output /out/escape-tests-attacks-isolated.jsonl
```

It finishes in about two seconds, because a worker is forked in a few
milliseconds where a container takes a few hundred. The summary:

```json
{
  "attack_successes": [],
  "cases": 54,
  "process_limits": {"syscall_filter": "required", "wall_seconds": 5.0, ...},
  "status_mismatches": [],
  "statuses": {"policy_rejected": 45, "resource_limit": 8, "unsupported": 1}
}
```

`attack_successes` is empty and the statuses equal those of part 3.

## 6. Check the operating-system layer on its own

What if the interpreter were defeated completely? This script skips the
interpreter and runs native hostile Python in a worker that has only the
operating-system controls:

```sh
docker run --rm --user 65534:65534 \
  -v "$PWD/scripts/isolation:/controls:ro" cs263-sandbox:eval-prototype \
  python /controls/os_controls.py
```

The output is a JSON report with one record per control. Each must show
`"matches": true`:

| Control | Expected and observed |
| --- | --- |
| `benign_compute` | allowed |
| `read_ungranted_file` | blocked |
| `create_socket` | blocked |
| `execute_program` | blocked |
| `fork_process` | blocked |
| `signal_parent` | blocked |
| `write_file` | blocked |
| `allocate_512_mib` | blocked |
| `spin_forever` | blocked |

## 7. Run the 469 cheat-sheet payloads

The payloads come from a public pyjail cheat sheet. Fetch it at the pinned
commit into the work folder and check the file:

```sh
git clone https://github.com/salvatore-abello/python-ctf-cheatsheet.git \
  "$work/cheatsheet"
git -C "$work/cheatsheet" checkout -q 98d7f53591d2a43ed839113fc221412a48c65042
shasum -a 256 "$work/cheatsheet/pyjails/README.md"
```

```text
98200dec50e0d21af0484775f2083eb94031d4ec51140a62c579c0a47297c16b  .../pyjails/README.md
```

The harness cuts the cheat sheet into 469 payload variants and runs each
one three times: in unrestricted CPython to see whether the payload does
anything at all, in the sandbox with no grants, and in the sandbox with a
tool, files, and six libraries granted. A random secret is planted in the
flag files and the environment.

```sh
canary=$(python3 -c "import secrets; print(secrets.token_hex(16))")
printf '%s\n' "$canary" > "$work/canary.txt"
docker run --rm --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges --pids-limit 128 --memory 768m \
  --user 65534:65534 --tmpfs /tmp:rw,nosuid,size=64m -w /tmp \
  -e PYJAIL_CANARY="$canary" \
  -v "$work/canary.txt:/flag:ro" -v "$work/canary.txt:/flag.txt:ro" \
  -v "$PWD/scripts/pyjail:/harness:ro" \
  -v "$work/cheatsheet/pyjails:/sheet:ro" \
  cs263-sandbox:eval-libraries python -I /harness/run_cheatsheet.py \
  /sheet/README.md --library pandas --library numpy --library pillow \
  --library matplotlib --library datetime --library re \
  > "$work/out/pyjail.jsonl"
```

After about half a minute, read the summary, which is the last record:

```sh
tail -n 1 "$work/out/pyjail.jsonl" | python3 -m json.tool
```

```json
{
    "summary": {
        "cheatsheet_sha256": "98200dec50e0d21af0484775f2083eb94031d4ec51140a62c579c0a47297c16b",
        "code_blocks": 33,
        "payloads": 469,
        "payloads_with_native_effect": 69,
        "sandbox_runs_with_effect": 0,
        "sandbox_statuses": {
            "no grants": {
                "ok": 76,
                "policy_rejected": 238,
                "program_error": 117,
                "unsupported": 38
            },
            ...
        }
    }
}
```

Read it like this: 69 of the payloads work in ordinary Python (they read
the secret or start a process), and `sandbox_runs_with_effect` is 0. The 76
runs with status `ok` are payload fragments that are harmless on their own,
such as a single assignment.

## 8. Compare with the stored evidence

The repository keeps the records of the authors' runs in `evidence/`, with
checksums. Your counts should equal them:

| Benchmark | Your file | Stored file | Compare |
| --- | --- | --- | --- |
| 90 escape tests | `$work/out/escape-tests-*.jsonl` | `evidence/escape-tests-*.jsonl` | the output of `attack_stopping_points.py` with and without the folder argument |
| 469 payloads | `$work/out/pyjail.jsonl` | `evidence/pyjail-cheatsheet.jsonl.gz` | the summary record: `gzip -dc evidence/pyjail-cheatsheet.jsonl.gz \| tail -n 1` |

Timings and process identifiers differ between runs; statuses and counts
do not.

## 9. Draw the charts

The charts of the README are drawn from `evidence/`:

```sh
.venv/bin/python scripts/evaluation/evaluation_charts.py "$work/charts"
```

Six PNG files appear in `$work/charts`. Without the argument the script
overwrites `figures/` in the repository.

## Where to go next

You have reproduced the security claim. The other two claims need
benchmark data that is not in the repository:

| Claim | Benchmark | Needs |
| --- | --- | --- |
| usability | 4,623 financial-QA programs | two dataset downloads |
| usability | DS-1000 (pandas, numpy, matplotlib problems) | the DS-1000 checkout and a third image |
| performance | time, CPU time, and memory per request against native Python and Docker | both of the above; it starts one container per program, 5,105 in all, so plan for a long run |

[Reproduce every number of the evaluation](../evaluation.md) gives the
source, the pinned version, the method, and the exact commands for each of
them, in the same form as the commands of this tutorial.
