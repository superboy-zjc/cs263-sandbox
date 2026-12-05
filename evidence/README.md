# Evidence

The recorded results behind every number in the README and in
[docs/storyline.md](../docs/storyline.md). How each file is produced is in
[docs/evaluation.md](../docs/evaluation.md). `SHA256SUMS` lists the checksum
of every file here except this one.

| File | Contents |
| --- | --- |
| `pyjail-cheatsheet.jsonl.gz` | One record per cheat-sheet payload variant (469), in plain Python and in the sandbox, and a summary record |
| `escape-tests-attacks.jsonl`, `escape-tests-security-audit.jsonl` | The 90 escape unit tests, one record per case, each in a fresh container |
| `escape-tests-attacks-isolated.jsonl`, `escape-tests-security-audit-isolated.jsonl` | The same 90 cases in the sandbox's own sealed worker |
| `attack-stopping-points.json` | Where the sandbox stopped each of the 90 cases |
| `financial-qa.json.gz` | 4,335 published financial-QA programs, plain Python against the sandbox |
| `financial-tables.json.gz` | BizBench CodeTAT-QA (288) and CodeFinQA (795), plain Python against the sandbox |
| `ds1000-records.jsonl.gz`, `ds1000-summary.json` | DS-1000 per problem and per library, GPT-4o and reference solutions |
| `dataset-latency-native.jsonl.gz`, `dataset-latency-sandbox.jsonl.gz`, `dataset-latency-container.jsonl.gz`, `dataset-latency.json` | Time, CPU time and peak memory per request for every benchmark program in native Python, this sandbox and a new Docker container, and the medians |
| `dataset-latency-native-process.jsonl.gz` | The same for native Python that starts a new process for every request |
| `dataset-latency-sandbox-rerun.jsonl.gz` | The sandbox measured again on the day native Python was measured, as a check that the two days are comparable |
| `operation-audit.json` | The 556 operations the two benchmarks use, their labels, and the probe results |
| `reference-census.json` | Module chains from the allowed standard-library modules to dangerous ones |

Payload text of the cheat sheet is not stored, only line ranges and hashes.

The two container files were recorded in an image that also ran the same
cases in a second executor. That executor's records were removed on
2026-12-05; the sandbox's records are byte-identical to the originals.
