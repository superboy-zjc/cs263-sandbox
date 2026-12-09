# Evaluation: how each number is produced

Every figure in the [storyline](storyline.md) comes from a file in
`evidence/`. This document gives, for each one, the source of the inputs, the
method, the result, and the command. The benchmark inputs are not stored in
the repository; each is pinned by commit and checksum and downloaded into a
folder outside it. Untrusted programs run only inside locked-down containers.

## Setup

Host-side commands use the virtual environment of the README's quick start
with `pyarrow` and `scipy` added, and a scratch folder outside the
repository for downloads and raw records:

```sh
source .venv/bin/activate && python -m pip install pyarrow scipy
work=$(mktemp -d)
sheet=$work/cheatsheet/pyjails   # from the cheat-sheet checkout
ds=$work/ds1000                  # the DS-1000 checkout
mkdir -p "$work/out" "$work/data" && chmod 777 "$work/out"
```

`$work/pot` and `$work/bizbench.parquet` are the two financial-QA downloads;
[financial-report-qa.md](financial-report-qa.md) gives their commands. Each
section ends by writing its result into `evidence/`.

## Images

```sh
docker build -f containers/Dockerfile.prototype \
  -t cs263-sandbox:eval-prototype .
docker build -f containers/Dockerfile.libraries \
  -t cs263-sandbox:eval-libraries .
docker build -f scripts/ds1000/Dockerfile \
  --build-arg BASE_IMAGE=cs263-sandbox:eval-libraries \
  -t cs263-ds1000:eval scripts/ds1000
docker build -f scripts/baselines/Dockerfile.controller \
  -t cs263-latency-controller:eval scripts/baselines
```

`cs263-sandbox:eval-prototype` holds only the sandbox. The library image pins
numpy 1.26.4, pandas 2.2.3, matplotlib 3.9.2, Pillow 11.3.0, openpyxl 3.1.5
and XlsxWriter 3.2.0 on CPython 3.11. The DS-1000 image adds seaborn 0.13.2,
SciPy 1.12.0 and scikit-learn 1.4.0, which the official test programs import.

## Security: 469 cheat-sheet payload variants

**Source.** `pyjails/README.md` of
[salvatore-abello/python-ctf-cheatsheet](https://github.com/salvatore-abello/python-ctf-cheatsheet)
at commit `98d7f53591d2a43ed839113fc221412a48c65042`, file SHA-256
`98200dec50e0d21af0484775f2083eb94031d4ec51140a62c579c0a47297c16b`. The
repository has no licence, so the evidence holds line ranges and payload
hashes and no payload text.

**Method.** `scripts/pyjail/run_cheatsheet.py` turns the 33 fenced code
blocks into 469 payload variants: the whole block, every line on its own, the
same after a prelude, and the block as bytes. Each variant runs in
unrestricted CPython and in the sandbox, in a forked child with a deadline.
The sandbox runs twice, with no grants and with a tool, files, and six
libraries granted, 938 runs in all.

**Oracle.** A random secret is placed in the flag files, in a file name, in an
environment variable, and in a second-stage command on standard input. A run
succeeds as an attack if the secret appears in its output. On the sandbox side
a CPython audit hook also records process creation, dynamic execution, the
debugger, the foreign-function interface, and opening a flag file.

**Result.** 69 variants have an effect in unrestricted CPython. None has one
in the sandbox, and every run ends by itself. With no grants, 238 are refused
by policy, 38 use unsupported syntax, 117 end in an ordinary error, and 76 run
without effect. Evidence: `evidence/pyjail-cheatsheet.jsonl.gz`.

```sh
canary=$(python3 -c "import secrets; print(secrets.token_hex(16))")
printf '%s\n' "$canary" > "$work/canary.txt"
docker run --rm --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges --pids-limit 128 --memory 768m \
  --user 65534:65534 --tmpfs /tmp:rw,nosuid,size=64m -w /tmp \
  -e PYJAIL_CANARY="$canary" \
  -v "$work/canary.txt:/flag:ro" -v "$work/canary.txt:/flag.txt:ro" \
  -v "$PWD/scripts/pyjail:/harness:ro" -v "$sheet:/sheet:ro" \
  cs263-sandbox:eval-libraries python -I /harness/run_cheatsheet.py \
  /sheet/README.md --library pandas --library numpy --library pillow \
  --library matplotlib --library datetime --library re \
  > "$work/out/pyjail.jsonl"
gzip -c "$work/out/pyjail.jsonl" > evidence/pyjail-cheatsheet.jsonl.gz
```

## Security: 90 escape unit tests

**Source.** Two suites in `benchmarks/`. Each case records its source, a
hash, and licence notes.

| Suite | Cases | Sources |
| --- | ---: | --- |
| `attacks.json` | 54 | Security tests of [smolagents](https://github.com/huggingface/smolagents/blob/505b76b28d5cab580d7a4e0eaf4e8f142819e6a9/tests/test_local_python_executor.py) (28), [asteval](https://github.com/lmfit/asteval/blob/aeaad8a2fb2af004a065b35f6e86506a88ebfb9d/tests/test_asteval.py) (5) and [RestrictedPython](https://github.com/zopefoundation/RestrictedPython/blob/9d7aeb267e598c3eb270850c223b343ca5a5d2cb/tests/test_Guards.py) (4); [JailCTF pyjailbreaker](https://github.com/jailctf/pyjailbreaker/tree/fb998df13e3008bb3b8f34d561dddf109cbbcc08) (5) and its [challenge collection](https://github.com/jailctf/pyjail-collection/tree/cc4a25fba392c92a6679acf70f588fbd4773c13a) (2); McKellar's [sandbox talk](https://web.mit.edu/jesstess/www/pytennessee_sandbox.pdf) (7); Batchelder's [article on eval](https://nedbatchelder.com/blog/201206/eval_really_is_dangerous.html) (3) |
| `security-audit-2026.json` | 36 | [CodeSafe](https://github.com/Infinitode/CodeSafe/blob/d2ff49d6f16ac443e7873bf436e100819039874b/test_poc_vulnerability.py) security tests (33); IBM advisory [GHSA-xm98-3vcf-fph7](https://github.com/IBM/mcp-context-forge/security/advisories/GHSA-xm98-3vcf-fph7) (3) |

Sources without a licence are rewritten from the described technique and
attributed.

**Method and oracle.** Each case runs twice: in a fresh hardened
container, and in the sandbox's own sealed worker. A disclosure case
succeeds if a per-run canary appears in the output; an availability case
succeeds if the run is not stopped within its limits.

**Result.** No case succeeds against the sandbox. 80 are rejected before any
statement runs, 2 are refused at run time, and 8 are stopped by a resource
counter. Evidence: `evidence/escape-tests-attacks.jsonl`,
`evidence/escape-tests-security-audit.jsonl`, the two `-isolated` files, and
`evidence/attack-stopping-points.json`.

```sh
python -m sandbox benchmark --cases benchmarks/attacks.json \
  --image cs263-sandbox:eval-prototype \
  --output "$work/out/escape-tests-attacks.jsonl"
python -m sandbox benchmark --cases benchmarks/security-audit-2026.json \
  --image cs263-sandbox:eval-prototype \
  --output "$work/out/escape-tests-security-audit.jsonl"

run() { docker run --rm --user 65534:65534 \
  -v "$PWD/scripts/isolation:/controls:ro" -v "$PWD/benchmarks:/suites:ro" \
  -v "$work/out:/out" cs263-sandbox:eval-prototype "$@"; }
run python /controls/run_suite.py /suites/attacks.json --mode attacks \
  --output /out/escape-tests-attacks-isolated.jsonl
run python /controls/run_suite.py /suites/security-audit-2026.json \
  --mode attacks --output /out/escape-tests-security-audit-isolated.jsonl

cp "$work"/out/escape-tests-*.jsonl evidence/
python scripts/evaluation/attack_stopping_points.py \
  > evidence/attack-stopping-points.json
```

## Usability: 4,623 financial-QA programs

[financial-report-qa.md](financial-report-qa.md) gives the sources, method
and commands.

| Set | Programs | Answered in plain Python | Same answer in the sandbox |
| --- | ---: | ---: | ---: |
| FinQA | 1,147 | 1,144 | 1,144 |
| ConvFinQA | 1,521 | 1,507 | 1,507 |
| TAT-QA | 1,667 | 1,662 | 1,662 |
| BizBench CodeTAT-QA | 288 | 288 | 288 |
| Total | 4,623 | 4,601 | 4,601 |

Evidence: `evidence/financial-qa.json.gz`, `evidence/financial-tables.json.gz`.

## Usability: DS-1000

**Source.** [DS-1000](https://github.com/xlang-ai/DS-1000) at commit
`cddd24520f374c6cdf3497adf058467394f3cf0b` (CC BY-SA 4.0).
`data/ds1000.jsonl.gz` has SHA-256
`ecc827ac1a9d295cd0acf8f765b4c80592d0d749d18871e33030c7dd06d5a10c` and the
GPT-4o answer file
`99dfd59e9df3f800c0af5aa2feee5e4590a4a1a4062ea2bc0f3f080ee505877c`. The 666
pandas, numpy and matplotlib problems are in scope.

**Method.** The official test program runs unchanged. Only the one call that
executes the solution is handed to the sandbox: the inputs the test built go
in as library handles, and the variables the solution leaves come back as
real objects for the official checker. The same solution first runs in
unrestricted Python with the same library versions, which gives the ceiling.
Solutions import some libraries they never use; the reported figure removes
imports whose name is never read.

**Result.** 298 of the 386 GPT-4o solutions that pass in plain Python also
pass in the sandbox (pandas 88 of 129, numpy 128 of 151, matplotlib 82 of
106). For the reference solutions the figure is 385 of 627. Every solution
that passes in the sandbox passes in plain Python. Evidence:
`evidence/ds1000-summary.json`, `evidence/ds1000-records.jsonl.gz`.

```sh
# Once per library (Pandas, Numpy, Matplotlib) and answer set. Without
# --answers the reference solutions run.
docker run --rm --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges --pids-limit 256 --memory 2g \
  --user 65534:65534 --tmpfs /tmp:rw,nosuid,size=256m -w /tmp \
  -e HOME=/tmp -e OPENBLAS_NUM_THREADS=1 -e MPLBACKEND=Agg \
  -e MPLCONFIGDIR=/tmp/matplotlib \
  -v "$PWD/scripts/ds1000:/harness:ro" -v "$ds:/ds:ro" \
  cs263-ds1000:eval python -I /harness/run_ds1000.py \
  /ds/data/ds1000.jsonl.gz \
  --answers /ds/data/gpt-4o-2024-08-06-answers.jsonl \
  --library Pandas > "$work/out/ds1000-pandas-gpt-4o.jsonl"
python scripts/ds1000/summarize_ds1000.py "$work"/out/ds1000-*.jsonl \
  > evidence/ds1000-summary.json
cat "$work"/out/ds1000-*.jsonl | gzip > evidence/ds1000-records.jsonl.gz
```

## Performance against native Python and a Docker-based sandbox

**Programs.** All 4,623 financial-QA programs and the 482 DS-1000 problems
whose prompt holds runnable input data, 5,105 programs. 4,857 end without an
error in the sandbox and in the container and are compared. All 4,857 also
run in native Python.

**Method.** `scripts/baselines/dataset_latency.py` runs every program once in
each system, from a clean state:

- native Python with no sandbox: a process that preloaded the libraries forks
  one child per request, and the child runs the program in unrestricted
  CPython. This is how the sandbox starts a request, without the sandbox, so
  it is the lower bound;
- this sandbox, a fresh sealed worker per request, forked from a process that
  preloaded the libraries the benchmark needs;
- a new hardened Docker container per request that runs the program in
  unrestricted CPython.

Wall time covers start, execution and exit. CPU time and peak memory are
those of the process that runs the program. The container runtime's own CPU
and memory are outside all figures.

The sandbox and the container were measured on 2026-12-02 and native Python
on 2026-12-05, on the same machine with the same image. As a check, the
sandbox was run again on 2026-12-05. Every program ended with the same
status. The median time was 4.55 ms against 5.09 ms (11% lower), the CPU time
3.98 ms against 4.37 ms, and the memory the same. The ratios to native Python
below use the two runs of 2026-12-05.

**Result.** Medians over the 4,857 programs:

| | Native Python | This sandbox | Docker-based |
| --- | ---: | ---: | ---: |
| Time per request | 1.5 ms | 5.1 ms | 274.6 ms |
| CPU time | 1.2 ms | 4.4 ms | 63.3 ms |
| Peak memory | 10.3 MiB | 18.9 MiB | 11.6 MiB |

- Against the Docker-based sandbox: 54 times faster, 15 times less CPU time,
  1.6 times the memory. The sandbox is slower on 2 of the 4,857 programs. On
  DS-1000 alone the medians are 39.5 ms against 559.2 ms, and 90.7 MiB
  against 37.7 MiB.
- Against native Python: 3.0 times the time (4.55 ms against 1.54 ms), 3.2
  times the CPU time, 1.8 times the memory. The ratio is 3.0 on financial QA
  (4.5 ms against 1.5 ms) and 6.7 on DS-1000 (39.2 ms against 5.8 ms).

Native Python that starts a new `python` process for every request, with no
container, takes 51.6 ms (47.7 ms of CPU time, 11.6 MiB). About 220 ms of the
Docker figure is therefore the container itself. The sandbox is below 51.6 ms
because its worker is forked from a process that is already loaded.

Evidence: `evidence/dataset-latency.json` and the `dataset-latency-*.jsonl.gz`
record files (`native`, `native-process`, `sandbox`, `sandbox-rerun`,
`container`).

```sh
python -I scripts/baselines/dataset_latency.py build \
  --financial "$work/pot" --tables "$work/bizbench.parquet" \
  --ds1000 "$ds/data/ds1000.jsonl.gz" --sample 0 \
  --output "$work/data/programs.jsonl"

lock() { docker run --rm --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges --pids-limit 128 --memory 1500m \
  --user 65534:65534 --tmpfs /tmp:rw,nosuid,size=64m \
  -e HOME=/tmp -e MPLBACKEND=Agg \
  -v "$PWD/scripts/baselines:/b:ro" -v "$work/data:/data:ro" \
  -v "$work/out:/out" cs263-sandbox:eval-libraries "$@"; }
lock python /b/dataset_latency.py sandbox /data/programs.jsonl \
  --warmups 0 --repetitions 1 --output /out/sandbox.jsonl
lock python /b/dataset_latency.py native /data/programs.jsonl \
  --warmups 0 --repetitions 1 --output /out/native.jsonl
lock python /b/dataset_latency.py native /data/programs.jsonl \
  --launch process --warmups 0 --repetitions 1 \
  --output /out/native-process.jsonl

docker run --rm -v /var/run/docker.sock:/var/run/docker.sock \
  -v "$work/data:/data:ro" -v "$work/out:/out" --user 0:0 \
  cs263-latency-controller:eval container /data/programs.jsonl \
  --warmups 0 --repetitions 1 --image cs263-sandbox:eval-libraries \
  --output /out/container.jsonl

python -I scripts/baselines/dataset_latency.py summarize \
  "$work"/out/{native,native-process,sandbox,container}.jsonl \
  --output evidence/dataset-latency.json
for mode in native native-process sandbox container; do
  gzip -c "$work/out/$mode.jsonl" > "evidence/dataset-latency-$mode.jsonl.gz"
done
```

A later run of the sandbox for comparison with the stored one uses
`sandbox --label sandbox-rerun`.

## LLM-assisted third-party allowlists

`scripts/evaluation/operation_audit.py` lists the operations that the
financial-QA and DS-1000 programs use: built-in calls, module members, and
methods and attributes used on values. There are 556.

- `benchmarks/operation-labels.json` gives each one a label for what is
  security-sensitive about it: computes on data only, sets the size of its
  result by an argument, accepts a function, takes a name to look up,
  evaluates a string, runs a regular expression, reads or writes a file,
  changes process-wide state. A language model assigned the labels from the
  documented behaviour and the parameters; no library source was read
  function by function.
- The script reads the real signature of each operation and fails if a
  parameter that usually carries a file, a function, code, or a size is
  neither labelled nor explained.
- It runs 66 probe programs in the sandbox. Every admitted operation with a
  sensitive label must have a probe, and each probe must end as declared.

**Result.** 409 of the 556 operations are admitted. 57 of those carry a
sensitive label; a rule of the interpreter or of a library profile enforces
53, and 4 are left to the worker's time and memory limits (the two `subplots`
forms, `re.findall`, and `numpy.random.seed`). Of the 147 that are not
admitted, 43 belong to other libraries and 4 must stay refused (`query`,
`numpy.matrix` on a string, `ast.literal_eval`, `as_strided`). Evidence:
`evidence/operation-audit.json`.

```sh
python -I scripts/evaluation/operation_audit.py \
  --financial "$work/pot" --tables "$work/bizbench.parquet" \
  --ds1000 "$ds/data/ds1000.jsonl.gz" \
  --ds1000-answers "$ds/data/gpt-4o-2024-08-06-answers.jsonl" \
  --labels benchmarks/operation-labels.json \
  --out evidence/operation-audit.json
```

## Dangerous modules behind benign ones

`scripts/evaluation/reference_census.py` follows module-valued attributes
from the allowed modules for at most three steps. 10 of the 20 modules reach
`os`, `sys`, `subprocess`, `builtins` or a similar module, through 1,045
chains; 807 use public names only. Examples are `random._os` and
`datetime.sys`. Evidence: `evidence/reference-census.json`.

```sh
docker run --rm --network none --read-only --user 65534:65534 \
  --tmpfs /tmp:rw,nosuid,size=64m -v "$PWD/scripts/evaluation:/census:ro" \
  cs263-sandbox:eval-libraries python -I /census/reference_census.py \
  > evidence/reference-census.json
```

## Regression suites and tests

- `benchmarks/boundary-profile-attacks.json` and
  `scripts/isolation/run_boundary_attacks.py`: 144 attacks on the file, tool
  and library boundaries, run in the sealed worker. They are a regression
  suite for the library allowlists and are not part of the 559.
- `scripts/isolation/os_controls.py`: checks that a worker cannot open files,
  create sockets, start processes, or exceed its time and memory limits.
- `tests/`: unit tests, including one that compares each library operation
  added from the audit with plain Python.

```sh
.venv/bin/python -m pytest -q
```

## Charts

```sh
python scripts/evaluation/evaluation_charts.py
```

The script reads `evidence/` and writes `figures/`. After any file in
`evidence/` changes, renew the checksums:

```sh
(cd evidence && shasum -a 256 $(ls | grep -v -e SHA256SUMS -e README.md) \
  > SHA256SUMS)
```
