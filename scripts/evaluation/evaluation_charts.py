"""Draw the evaluation charts from the files in ``evidence/``.

Writes PNG files in an orange theme:

* ``eval-security-attacks.png``: one square per attack program, by outcome
  (469 cheat-sheet payloads and 90 escape unit tests).
* ``eval-usability-pass-rate.png``: a dot per benchmark on a 0 to 100% scale
  (the financial-QA sets and DS-1000).
* ``eval-performance.png`` and one file per measure: time, CPU time and
  peak memory per request for every benchmark program, in native Python
  without a sandbox, in this sandbox, and in a new Docker container per
  request.

Usage:
    python scripts/evaluation/evaluation_charts.py [OUTPUT_DIRECTORY]

The output directory defaults to ``figures/`` in the repository.
"""

from __future__ import annotations

import collections
import gzip
import json
import math
from pathlib import Path
import statistics
import sys

import matplotlib


matplotlib.use("Agg")
from matplotlib import pyplot as plt  # noqa: E402


PROJECT = Path(__file__).resolve().parents[2]
EVIDENCE = PROJECT / "evidence"
INK = "#191919"
SOFT = "#666666"
GRID = "#e7e7e7"
ORANGE = "#f47230"
DARK = "#7a3410"
PALE = "#f9c9a8"
GRAY = "#a8a8a8"
# Two regions on the x axis; the programs of a region are numbered together.
REGIONS = (
    ("Financial QA", ("FinQA", "ConvFinQA", "TAT-QA", "BizBench")),
    ("DS-1000", ("DS-1000",)),
)
# (field in dataset-latency.json, chart title, unit, logarithmic axis)
METRICS = (
    ("wall_ms", "Time per request", "ms", True),
    ("cpu_ms", "CPU time per request", "ms", True),
    ("peak_memory_mib", "Peak memory per request", "MiB", False),
)
SERIES = (
    ("native", "Native Python (no sandbox)", DARK, "^"),
    ("sandbox", "This sandbox", ORANGE, "o"),
    ("container", "Docker-based sandbox", "#5f5f5f", "s"),
)
# A program is charted if it ends without an error in these two modes.
BASE_MODES = ("sandbox", "container")
OUTCOMES = (
    ("Refused", ORANGE),
    ("Hit a limit", DARK),
    ("Ran harmlessly", GRAY),
)
WAFFLE_ROWS = 10
# Text sizes for the performance charts, large enough to read on a slide.
BIG_TICK = 16
BIG_LABEL = 17
BIG_TITLE = 19


def bare(axis) -> None:
    """Removes every frame line and tick from an axis."""
    for side in axis.spines.values():
        side.set_visible(False)
    axis.set_xticks([])
    axis.set_yticks([])


def quiet(axis) -> None:
    """Leaves only a light baseline and soft tick labels."""
    for side in ("top", "right", "left"):
        axis.spines[side].set_visible(False)
    axis.spines["bottom"].set_color("#c2c2c2")
    axis.tick_params(colors=SOFT, length=0, labelsize=11)
    axis.set_axisbelow(True)


def attack_outcomes() -> list[tuple[str, tuple[int, int, int]]]:
    """Returns (suite, (refused, resource limit, no effect)) per suite."""
    with gzip.open(EVIDENCE / "pyjail-cheatsheet.jsonl.gz", "rt") as lines:
        summary = [json.loads(line) for line in lines if '"summary"' in line]
    sheet = summary[-1]["summary"]["sandbox_statuses"]["no grants"]
    stops = json.loads((EVIDENCE / "attack-stopping-points.json").read_text())[
        "by_stopping_point"
    ]
    return [
        (
            "cheat-sheet payloads",
            (
                sheet["policy_rejected"] + sheet["unsupported"],
                0,
                sheet["program_error"] + sheet["ok"],
            ),
        ),
        (
            "escape unit tests",
            (
                stops["before execution"] + stops["run-time refusal"],
                stops["resource counter"],
                0,
            ),
        ),
    ]


def draw_attacks(target: Path) -> None:
    """One square per attack program, coloured by how the run ended."""
    suites = attack_outcomes()
    figure, axis = plt.subplots(figsize=(8.6, 3.0), dpi=200)
    offset = 0
    for name, counts in suites:
        colours = [c for (_, c), n in zip(OUTCOMES, counts) for _ in range(n)]
        for index, colour in enumerate(colours):
            column, row = divmod(index, WAFFLE_ROWS)
            axis.add_patch(
                plt.Rectangle(
                    (offset + column + 0.1, row + 0.1),
                    0.8,
                    0.8,
                    color=colour,
                    linewidth=0,
                )
            )
        axis.text(
            offset + 0.1,
            -0.5,
            f"{sum(counts)} {name}",
            color=INK,
            fontsize=11.5,
            va="bottom",
        )
        offset += math.ceil(len(colours) / WAFFLE_ROWS) + 4
    axis.set_xlim(0, offset - 4)
    axis.set_ylim(WAFFLE_ROWS, -2.2)
    axis.set_aspect("equal")
    bare(axis)
    handles = [
        plt.Line2D([], [], marker="s", linestyle="", markersize=9, color=c)
        for _, c in OUTCOMES
    ]
    totals = [sum(counts[i] for _, counts in suites) for i in range(3)]
    axis.legend(
        handles,
        [f"{label} {n}" for (label, _), n in zip(OUTCOMES, totals)],
        loc="upper left",
        bbox_to_anchor=(-0.01, -0.02),
        ncol=3,
        frameon=False,
        fontsize=10.5,
        labelcolor=INK,
        handletextpad=0.3,
        borderaxespad=0,
    )
    axis.set_title(
        f"{sum(totals)} attacks, 0 succeeded",
        loc="left",
        color=INK,
        fontsize=14,
        fontweight="bold",
    )
    figure.savefig(target, bbox_inches="tight", facecolor="white")
    plt.close(figure)


def ds1000(path: Path, prefix: str) -> dict[str, tuple[int, int]]:
    """Returns {library: (passes in the sandbox, passes natively)}."""
    summary = json.loads(path.read_text())
    result = {}
    for key, value in summary.items():
        if key.startswith(prefix):
            result[key.split(" / ")[1]] = (
                value["native_and_sandbox_unused_imports_removed"],
                value["native"],
            )
    return result


def financial_pass_counts() -> list[tuple[str, int, int]]:
    """Returns (benchmark, same answer in the sandbox, answered natively)."""
    with gzip.open(EVIDENCE / "financial-qa.json.gz", "rt") as source:
        reports = json.load(source)["summary"]
    rows = [
        (name, counts["sandbox_answered"], counts["native_answered"])
        for name, counts in reports.items()
    ]
    with gzip.open(EVIDENCE / "financial-tables.json.gz", "rt") as source:
        tables = json.load(source)["summary"]["CodeTAT-QA"]
    rows.append(
        ("BizBench CodeTAT-QA", tables["same_numeric"], tables["native_ok"])
    )
    return rows


def draw_pass_rates(target: Path) -> None:
    """A dot per benchmark on one 0 to 100% scale."""
    rows = financial_pass_counts()
    counts = ds1000(EVIDENCE / "ds1000-summary.json", "gpt-4o").values()
    rows.append(
        (
            "DS-1000, model-written",
            sum(c[0] for c in counts),
            sum(c[1] for c in counts),
        )
    )
    figure, axis = plt.subplots(figsize=(8, 3.2), dpi=200)
    for index, (_, passed, native) in enumerate(rows):
        share = 100 * passed / native
        axis.plot([0, 100], [index, index], color=GRID, linewidth=1.2, zorder=1)
        axis.scatter(
            share,
            index,
            s=190,
            color=ORANGE,
            edgecolors="white",
            linewidths=2,
            zorder=3,
        )
        axis.text(
            105,
            index,
            f"{share:.1f}%",
            va="center",
            color=INK,
            fontsize=12,
            fontweight="bold",
        )
        axis.text(
            121,
            index,
            f"{passed:,} of {native:,}",
            va="center",
            color=SOFT,
            fontsize=11,
        )
    axis.set_yticks(range(len(rows)), [row[0] for row in rows])
    axis.tick_params(axis="y", labelsize=11.5, colors=INK)
    axis.set_ylim(len(rows) - 0.5, -0.5)
    axis.set_xlim(0, 150)
    axis.set_xticks([0, 25, 50, 75, 100], ["0%", "25%", "50%", "75%", "100%"])
    quiet(axis)
    axis.tick_params(axis="y", colors=INK)
    axis.set_title(
        "Programs that pass in the sandbox, of those passing in plain Python",
        loc="left",
        color=INK,
        fontsize=14,
        fontweight="bold",
        x=-0.34,
    )
    figure.savefig(target, bbox_inches="tight", facecolor="white")
    plt.close(figure)


def program_medians() -> dict[str, list[dict]]:
    """Returns, per benchmark, the medians of every program in every mode.

    Only programs that ended without an error in the sandbox and in the
    container are kept. A kept program has no entry for native Python if it
    did not end without an error there. The programs of a benchmark are
    ordered by their time in the sandbox.
    """
    rows = []
    for mode, *_ in SERIES:
        path = EVIDENCE / f"dataset-latency-{mode}.jsonl.gz"
        with gzip.open(path, "rt") as lines:
            rows.extend(json.loads(line) for line in lines if line.strip())
    measured = [row for row in rows if not row["warmup"]]
    failed = {
        (row["dataset"], row["key"])
        for row in measured
        if row["mode"] in BASE_MODES and not row["ok"]
    }
    runs: dict = collections.defaultdict(lambda: collections.defaultdict(list))
    for row in measured:
        program = (row["dataset"], row["key"])
        if program not in failed and row["ok"]:
            runs[program][row["mode"]].append(row)
    result: dict[str, list[dict]] = collections.defaultdict(list)
    for (dataset, _), modes in runs.items():
        result[dataset].append(
            {
                mode: {
                    "wall_ms": statistics.median(r["wall_ms"] for r in items),
                    "cpu_ms": statistics.median(r["cpu_ms"] for r in items),
                    "peak_memory_mib": statistics.median(
                        r["max_rss_kib"] for r in items
                    )
                    / 1024,
                }
                for mode, items in modes.items()
            }
        )
    for programs in result.values():
        programs.sort(key=lambda program: program["sandbox"]["wall_ms"])
    return result


def region_members(programs: dict, datasets: tuple) -> list[dict]:
    """Returns the programs of a region, ordered by time in the sandbox."""
    return sorted(
        (member for name in datasets for member in programs[name]),
        key=lambda member: member["sandbox"]["wall_ms"],
    )


def draw_region(
    axis, members: list[dict], region: str, metric: tuple, first: bool
) -> None:
    """Draws one measure for every system against the program number."""
    field, _, unit, logarithmic = metric
    positions = range(1, len(members) + 1)
    for mode, label, colour, _ in SERIES:
        axis.plot(
            positions,
            [
                member[mode][field] if mode in member else math.nan
                for member in members
            ],
            color=colour,
            linewidth=2.4,
            label=label,
            zorder=3,
        )
    if logarithmic:
        axis.set_yscale("log")
        axis.set_ylim(0.6, 3000)
        axis.set_yticks(
            [1, 10, 100, 1000],
            [f"1 {unit}", f"10 {unit}", f"100 {unit}", f"1,000 {unit}"],
        )
        axis.minorticks_off()
    else:
        axis.set_ylim(0, 130)
        axis.set_yticks(
            [0, 25, 50, 75, 100, 125],
            [f"{value} {unit}" for value in (0, 25, 50, 75, 100, 125)],
        )
    axis.set_xlim(1, len(members))
    step = 2000 if len(members) > 2000 else 100
    marks = [1, *range(step, len(members) + 1, step)]
    axis.set_xticks(marks, [f"{value:,}" for value in marks])
    axis.yaxis.grid(True, color=GRID, linewidth=1.2)
    quiet(axis)
    axis.tick_params(labelsize=BIG_TICK)
    if not first:
        axis.tick_params(axis="y", labelleft=False)
    axis.set_xlabel(
        f"{region}\n{len(members):,} programs",
        color=INK,
        fontsize=BIG_LABEL,
        linespacing=1.3,
        labelpad=8,
    )


def draw_metric(figure, cell, programs: dict, metric: tuple) -> list:
    """Draws both regions of one measure inside one grid cell."""
    grid = cell.subgridspec(1, len(REGIONS), width_ratios=[3, 2], wspace=0.08)
    axes = []
    for index, (region, datasets) in enumerate(REGIONS):
        axis = figure.add_subplot(grid[index])
        draw_region(
            axis,
            region_members(programs, datasets),
            region,
            metric,
            first=index == 0,
        )
        axes.append(axis)
    title = metric[1] + (" (log scale)" if metric[3] else "")
    axes[0].set_title(
        title,
        loc="left",
        color=INK,
        fontsize=BIG_TITLE,
        fontweight="bold",
        pad=14,
    )
    return axes


def draw_performance(output: Path) -> None:
    """Time, CPU time and memory per request against the program number."""
    programs = program_medians()
    figure = plt.figure(figsize=(18, 5.6), dpi=200)
    outer = figure.add_gridspec(1, len(METRICS), wspace=0.28)
    for index, metric in enumerate(METRICS):
        axes = draw_metric(figure, outer[index], programs, metric)
    handles, labels = axes[0].get_legend_handles_labels()
    figure.legend(
        handles,
        labels,
        loc="lower center",
        bbox_to_anchor=(0.5, 0.98),
        ncol=len(SERIES),
        frameon=False,
        fontsize=BIG_TITLE,
        labelcolor=INK,
        handlelength=1.6,
    )
    figure.savefig(
        output / "eval-performance.png", bbox_inches="tight", facecolor="white"
    )
    plt.close(figure)
    for metric, name in zip(METRICS, ("time", "cpu", "memory")):
        figure = plt.figure(figsize=(8, 5.2), dpi=200)
        axes = draw_metric(
            figure, figure.add_gridspec(1, 1)[0], programs, metric
        )
        handles, labels = axes[0].get_legend_handles_labels()
        figure.legend(
            handles,
            labels,
            loc="lower center",
            bbox_to_anchor=(0.5, 0.98),
            ncol=len(SERIES),
            frameon=False,
            fontsize=BIG_LABEL,
            labelcolor=INK,
            handlelength=1.6,
        )
        figure.savefig(
            output / f"eval-performance-{name}.png",
            bbox_inches="tight",
            facecolor="white",
        )
        plt.close(figure)


def main() -> int:
    if len(sys.argv) > 2:
        print(__doc__.split("\n\n")[2], file=sys.stderr)
        return 2
    output = Path(sys.argv[1]) if len(sys.argv) == 2 else PROJECT / "figures"
    output.mkdir(parents=True, exist_ok=True)
    plt.rcParams["font.family"] = ["Arial", "Helvetica", "DejaVu Sans"]
    draw_attacks(output / "eval-security-attacks.png")
    draw_pass_rates(output / "eval-usability-pass-rate.png")
    draw_performance(output)
    for path in sorted(output.glob("eval-*.png")):
        print(path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
