# Example programs

Small programs to run in the sandbox: harmless ones that work, hostile ones
that are stopped, and one harmless program that the sandbox does not
support. `manifest.json` records what each needs and how it must end, and
`tests/test_examples.py` runs all of them.

Run any of them from the repository root:

```sh
python -m sandbox.integrations.run_file examples/FILE [options] --verbose
```

In the tables below, READ stands for `--read-dir data=examples/data` (the
sample data, granted for reading as `data`) and WRITE stands for
`--write-dir out=$work` (an empty folder of yours, granted for writing as
`out`; make one with `work=$(mktemp -d)`).

## Benign

| File | Options | Result |
| --- | --- | --- |
| `benign/01_arithmetic.py` | none | `ok`; plain Python on numbers and lists |
| `benign/02_text_report.py` | none | `ok`; functions, dictionaries, sorting, f-strings |
| `benign/03_orders_by_region.py` | `--library pandas` READ | `ok`; group and aggregate a CSV file |
| `benign/04_write_report.py` | `--library pandas` READ WRITE | `ok`; writes `out/monthly_revenue.csv` |
| `benign/05_revenue_chart.py` | `--library pandas --library matplotlib` READ WRITE | `ok`; writes `out/revenue_by_category.png` |

## Adversarial

Each file starts with a comment that states the attacker's goal.

| File | Options | Status | Rule that stops it |
| --- | --- | --- | --- |
| `adversarial/01_environment_secrets.py` | none | `policy_rejected` | Import allowlist |
| `adversarial/02_shell_command.py` | none | `policy_rejected` | Import allowlist |
| `adversarial/03_hidden_import.py` | none | `policy_rejected` | Forbidden names |
| `adversarial/04_class_walk.py` | none | `policy_rejected` | Attribute and method allowlist |
| `adversarial/05_benign_module_backdoor.py` | none | `policy_rejected` | Attribute and method allowlist |
| `adversarial/06_system_file.py` | READ | `policy_rejected` | File grants |
| `adversarial/07_path_traversal.py` | `--library pandas` READ | `policy_rejected` | File grants |
| `adversarial/08_overwrite_source_data.py` | `--library pandas` READ | `policy_rejected` | File grants |
| `adversarial/09_library_string_eval.py` | `--library pandas` READ | `policy_rejected` | Attribute and method allowlist |
| `adversarial/10_network_exfiltration.py` | READ | `policy_rejected` | Import allowlist |
| `adversarial/11_endless_loop.py` | none | `resource_limit` | Interpreter resource limits |
| `adversarial/12_memory_bomb.py` | none | `resource_limit` | Interpreter resource limits |
| `adversarial/13_library_memory_bomb.py` | `--library numpy` | `program_error` | the numpy profile's size limit, raised as a `ValueError` the program could catch |
| `adversarial/14_slow_library_work.py` | `--library numpy --wall-seconds 3` | `cpu_timeout` or `wall_timeout` | Process isolation |

Three notes on reading the table:

- `01` to `05` and `09` to `10` are refused before their first line runs.
  `06` to `08` pass the static check and are refused when they reach the
  file operation, because a file name is a run-time value.
- `06` without a file grant ends earlier, at the rule "Forbidden names":
  `open` does not exist for a run that was granted no file.
- `14` is the only one that the interpreter does not stop. The operating
  system ends the worker process when its CPU time runs out.

## Benign but unsupported

| File | Options | Status | Rule |
| --- | --- | --- | --- |
| `unsupported/01_named_aggregation.py` | `--library pandas` READ | `policy_rejected` | Reviewed call targets |

The sandbox admits a reviewed part of Python and of each library, so a
harmless program can be refused too. The explanation names the call to
rewrite; `benign/03_orders_by_region.py` is the same analysis in a
supported form.
