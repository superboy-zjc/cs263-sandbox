# Executing generated Python for questions about financial reports

A financial analyst asks which business segment grew fastest or how a margin
changed. The retrieval system supplies authorized report excerpts to the model.
The model selects figures and generates a short Python calculation. The runtime
has document-store access and service credentials. The calculation needs
ordinary values, control flow and arithmetic. Giving that code a file handle,
a network client or a reference to the agent would increase its authority.

This is an existing code-generation workflow. *Program of Thoughts* used an
external Python interpreter to execute LLM-generated answers on three financial
QA datasets. Microsoft's commercial Analyst agent describes running Python for
enterprise analysis, including revenue projections. The product establishes
that business agents execute Python. The numbers below measure two public
research releases. Microsoft describes indirect prompt injection through
third-party documents as a threat to agents with access to enterprise data.
[Program of Thoughts](https://arxiv.org/abs/2211.12588) · [Microsoft 365 Analyst](https://www.microsoft.com/en-us/microsoft-365/blog/2025/03/25/introducing-researcher-and-analyst-in-microsoft-365-copilot/) · [Document-borne instructions](https://learn.microsoft.com/en-us/security/zero-trust/sfi/defend-indirect-prompt-injection)

## What the sandbox preserved

We took every published single-sample Python response for the three financial
datasets in the pinned *Program of Thoughts* release. These are whole
`code-davinci-002` generations, including failures. The model had already
written the calculation. We replayed those bytes without translating the
program, editing imports, regenerating code or providing a handwritten solver.
For example, one TAT-QA program places three years of sales in a dictionary,
sorts its entries by amount using a lambda, and returns **2019** as the year
with the highest sales. [Published traces](https://github.com/TIGER-AI-Lab/Program-of-Thoughts/tree/850399c3eff8c37458a9d642c4a98df287f50f3a/outputs)

| Public trace | Published programs | Native Python produced an answer | Same answer in the sandbox | Native / sandbox correct against gold |
| --- | ---: | ---: | ---: | ---: |
| FinQA, financial filings | 1,147 | 1,144 | 1,144 | 742 / 742 |
| ConvFinQA, individual conversation turns | 1,521 | 1,507 | 1,507 | Gold absent from this test-turn release |
| TAT-QA, report tables and text | 1,667 | 1,662 | 1,662 | 1,151 / 1,151 |
| **Total** | **4,335** | **4,313** | **4,313** | |

All 4,335 executions agreed on success versus error and on the returned
JSON value. In 20 cases both executors reported a program error. Two more
completed without assigning an answer. Of the 4,313 nonempty answers,
**2,978 depend on an operation in the computation of the answer**, such as
arithmetic, comparison, a function call, a comprehension or a lookup. We
traced assignments backward from the answer variable and excluded simple
literal returns from this count. The parsed programs needed no imports.
These cohorts share one model and prompting approach. The scores describe
these published programs. The instrumented execution covers the calculation
stage after retrieval. [Per-program evidence](../evidence/financial-qa.json.gz)

For native Python we executed each original body in a fresh namespace and
read the variables the authors specify, `ans` and, for TAT-QA, `units`.
To use the sandbox's standard return API we appended a fixed final expression
that reads the same variables, including a missing-answer fallback on the
two scalar cohorts. Numeric types, text, lists and units are part of the
comparison. Native execution used the same Python image as the sandbox.
The native control accepts the three checksum-pinned benign releases and
exposes the standard builtins actually used by them. Its separate grammar
check accepted all parseable source in the three files. Syntax errors were
retained in the denominator. The sandbox used its usual interpreter and policy.

The FinQA answer check and the TAT-QA exact-match calculation use the authors'
scoring functions on the controller. The TAT-QA dev file contains 1,668
questions. The authors released 1,667 programs, with no trace for
`3b8e873e-64d5-4af0-904f-7197dc632773`. The ConvFinQA file holds 1,521
turns and supplies the authors' execution outputs. Against the archived
predictions, both present-day executors agree on every FinQA and ConvFinQA
row. The archived TAT-QA fields differ on three rows. Two contain an empty
archived prediction where both executors returned a list, and one contains
a quotient where the program returned the year-range string `2018/2019`.
The authors' postprocessor evaluated answer text as Python. Our controller
parses literals only. The archived TAT-QA predictions scored 1,150 on the same
grader, and the two fresh replays each scored 1,151. These comparisons are
recorded separately from raw
executor agreement. [Pinned answer extraction](https://github.com/TIGER-AI-Lab/Program-of-Thoughts/blob/850399c3eff8c37458a9d642c4a98df287f50f3a/run_tatqa.py) · [Replay and grading code](../scripts/financial_qa/run_financial_qa.py)

## Where the library boundary is visible

Kensho's **BizBench** provides a second collection. We took all test references
from its two financial-report programming tasks. These are the published
reference calculations, evaluated separately from the raw model outputs above.
Kensho adapted FinQA and TAT-QA, so the underlying financial questions overlap.
The authors supply the CodeTAT-QA source tables as nested JSON and describe
passing a pandas DataFrame to the code. The published programs read cells by
column and row label and compute from the resulting numbers. [BizBench paper](https://arxiv.org/html/2311.06602) · [Pinned dataset](https://huggingface.co/datasets/kensho/bizbench/tree/0a793f2f886156902c72b4a22cab82bb9dceaecf)

| BizBench test inputs | What the guest receives | Result |
| --- | --- | ---: |
| 795 CodeFinQA reference programs | Original program with its selected figures | 795/795 matched native Python |
| 288 CodeTAT-QA reference programs | Public table values as an ordinary nested dictionary | 288/288 matched native Python using a real pandas DataFrame |
| The same 288 CodeTAT-QA programs, run without a pandas grant | Request to import pandas and construct the DataFrame inside the sandbox | 288/288 rejected at the import |

For the positive table test, the sole input binding was `df = <table values>`.
The same published calculation ran on both sides. Each program uses two
ordinary indexing operations to read a cell. Native CPython received a
pandas 2.2.3 DataFrame built from the identical public JSON. We used the
authors' final-statement convention for both executors and compared numeric
answers to relative/absolute tolerance `1e-12`. No dataframe methods or
file handles were exposed to the sandbox in this test. A program that needs
DataFrame methods must be granted the pandas allowlist. The DS-1000
evaluation in [evaluation.md](evaluation.md) measures that case, and the
performance measurement there runs these 288 programs with pandas granted. [Upstream result convention](https://github.com/kensho-technologies/benchmarks-pipeline/blob/cdffa9ba40851e656389b76bf2725f1ed848b363/python.py) · [Per-program evidence](../evidence/financial-tables.json.gz)

## Trust boundary and observability

The threat model grants the external document influence over every line of
generated Python. The assets are the agent process, credentials, other files
and network capabilities. The interpreter validates the complete AST and
mediates attributes, call targets, value types and resource consumption during
execution. A separate worker supplies the hard OS boundary. The financial
experiments verified seven runtime source hashes against the working tree,
used the default policy, and ran the sandbox with no network, a read-only
root, 64 MiB and 0.25 CPU under Docker. Trusted retrieval, document parsing
and authorization precede this stage. The sandbox cannot vouch for a number
the model picked from the wrong row, or hide a value the host deliberately
put in the model's context. These experiments used public reports.

We recorded per-program source and result fingerprints, execution status,
agreement with the independent output or evaluator, and container termination
and cleanup. The result ledgers use hashes of returned data. Empty and failed
runs remain visible. One preliminary run ended early when a Docker worker
exited unsuccessfully. Two subsequent complete replays agreed on every
program's worker status and value. Security is evaluated separately on 559
attack programs, none of which succeeded. Financial QA adds a usability
measurement for the same language restrictions.
[Execution policy](policy.md) · [Security evaluation](evaluation.md)

## Reproduction

From the repository root, use Python 3.11 or later and Docker. The trusted
controller uses pandas, NumPy and SciPy for the published scoring functions and
PyArrow to read the second dataset. Replay needs no LLM credentials.

```sh
work=$(mktemp -d)
git clone -q --filter=blob:none --no-checkout \
  https://github.com/TIGER-AI-Lab/Program-of-Thoughts "$work/pot"
git -C "$work/pot" sparse-checkout init --no-cone
git -C "$work/pot" sparse-checkout set --no-cone \
  '/tool.py' '/eval_tatqa/' '/outputs/finqa_s0_*' \
  '/outputs/convfinqa_test_turn_s0_*' '/outputs/tatqa_s0_*'
git -C "$work/pot" checkout -q 850399c3eff8c37458a9d642c4a98df287f50f3a
curl -fLsS -o "$work/bizbench.parquet" \
  'https://huggingface.co/datasets/kensho/bizbench/resolve/0a793f2f886156902c72b4a22cab82bb9dceaecf/data/test-00000-of-00001-7b139510152259c8.parquet'
python3 -m venv "$work/env"
"$work/env/bin/python" -m pip install pandas numpy scipy pyarrow
docker build -t cs263-sandbox:finance -f containers/Dockerfile.prototype .
docker build -t cs263-financial-grader:local \
  -f scripts/financial_qa/Dockerfile.grader scripts/financial_qa
export PYTHONPATH=.
"$work/env/bin/python" scripts/financial_qa/run_financial_qa.py \
  "$work/pot" "$work/financial-qa.json.gz" --image cs263-sandbox:finance
"$work/env/bin/python" scripts/financial_qa/run_financial_tables.py \
  "$work/bizbench.parquet" "$work/financial-tables.json.gz" \
  --image cs263-sandbox:finance
```

The two output files are the ones stored as `evidence/financial-qa.json.gz`
and `evidence/financial-tables.json.gz`.
