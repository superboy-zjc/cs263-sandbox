"""Tests for the operations added from the benchmark operation audit.

Each operation was labelled in ``benchmarks/operation-labels.json`` before it
was listed in a profile. A case here runs one small program twice, in the
sandbox and in unrestricted Python, and requires the same plain-data result.
The last three tests check the size rules that came with ``asfreq``,
``binary_repr``, and the Fourier transforms.
"""

import unittest

from sandbox.grants import Grants
from sandbox.host import LocalHost
from sandbox.interpreter import run


try:
    import matplotlib
    import numpy  # noqa: F401
    import pandas  # noqa: F401
except ImportError:  # pragma: no cover - the profiles are optional.
    matplotlib = None

TABLE = (
    "import pandas as pd\n"
    "import numpy as np\n"
    "df = pd.DataFrame({'a': [1, 2, 3], 'b': [4.0, 5.0, 6.0]})\n"
    "idx = df.set_index(['a', 'b']).index\n"
    "dated = pd.Series([1, 2], index=pd.to_datetime(['2024-01-01', "
    "'2024-01-03']))\n"
)
ARRAY = (
    "import numpy as np\n"
    "a = np.array([[3, 1, 2], [9, 7, 8]])\n"
    "spectrum = np.fft.fft(np.array([0.0, 1.0, 0.0, 0.0]))\n"
)
# (operation, setup, final expression). The expression yields plain data.
CASES = [
    ("add_prefix", TABLE, "df.add_prefix('x_').columns.tolist()"),
    ("add_suffix", TABLE, "df.add_suffix('_y').columns.tolist()"),
    ("reindex", TABLE, "df.reindex([2, 0])['a'].tolist()"),
    ("to_numpy table", TABLE, "df.to_numpy().tolist()"),
    ("to_numpy column", TABLE, "df['a'].to_numpy().tolist()"),
    ("to_numpy index", TABLE, "df.index.to_numpy().tolist()"),
    ("div", TABLE, "df.div(2)['a'].tolist()"),
    ("rdiv", TABLE, "df['a'].rdiv(6).tolist()"),
    ("eq", TABLE, "df.eq(2)['a'].tolist()"),
    ("ne", TABLE, "df['a'].ne(2).tolist()"),
    ("gt", TABLE, "df.gt(1)['a'].tolist()"),
    (
        "combine_first",
        TABLE,
        "pd.Series([None, 2.0]).combine_first(pd.Series([1.0, 9.0])).tolist()",
    ),
    ("set_axis", TABLE, "df.set_axis(['x', 'y'], axis=1).columns.tolist()"),
    (
        "interpolate",
        TABLE,
        "pd.Series([1.0, None, 3.0]).interpolate().tolist()",
    ),
    ("get_level_values", TABLE, "idx.get_level_values(0).tolist()"),
    (
        "swaplevel index",
        TABLE,
        "idx.swaplevel(0, 1).get_level_values(0).tolist()",
    ),
    (
        "swaplevel table",
        TABLE,
        "df.set_index(['a', 'b']).swaplevel(0, 1).index"
        ".get_level_values(0).tolist()",
    ),
    (
        "set_levels",
        TABLE,
        "idx.set_levels([10, 20, 30], level=0).get_level_values(0).tolist()",
    ),
    ("levels", TABLE, "[level.tolist() for level in idx.levels]"),
    ("codes", TABLE, "[code.tolist() for code in idx.codes]"),
    ("to_series", TABLE, "df.index.to_series().tolist()"),
    ("asfreq", TABLE, "dated.asfreq('D').fillna(0).tolist()"),
    ("to_period", TABLE, "dated.to_period('M').index.astype(str).tolist()"),
    (
        "dt.to_period",
        TABLE,
        "pd.Series(dated.index).dt.to_period('M').astype(str).tolist()",
    ),
    (
        "merge_asof",
        TABLE,
        "pd.merge_asof(pd.DataFrame({'t': [1, 5]}), "
        "pd.DataFrame({'t': [2, 4], 'v': [10, 20]}), on='t')['v']"
        ".fillna(-1).tolist()",
    ),
    ("unravel_index", ARRAY, "list(np.unravel_index(4, (2, 3)))"),
    (
        "take_along_axis",
        ARRAY,
        "np.take_along_axis(a, np.argsort(a, axis=1), axis=1).tolist()",
    ),
    (
        "ravel_multi_index",
        ARRAY,
        "np.ravel_multi_index(([1], [2]), (2, 3)).tolist()",
    ),
    ("gcd", ARRAY, "np.gcd(np.array([12, 18]), 6).tolist()"),
    ("in1d", ARRAY, "np.in1d(np.array([1, 2, 3]), [2, 3]).tolist()"),
    ("flatnonzero", ARRAY, "np.flatnonzero(a > 2).tolist()"),
    ("ix_", ARRAY, "a[np.ix_([0, 1], [0, 2])].tolist()"),
    ("real attribute", ARRAY, "spectrum.real.round(6).tolist()"),
    ("imag attribute", ARRAY, "spectrum.imag.round(6).tolist()"),
    ("real function", ARRAY, "np.real(spectrum).round(6).tolist()"),
    ("imag function", ARRAY, "np.imag(spectrum).round(6).tolist()"),
    ("conj", ARRAY, "spectrum.conj().imag.round(6).tolist()"),
    ("iscomplex", ARRAY, "np.iscomplex(spectrum).tolist()"),
    (
        "fft and ifft",
        ARRAY,
        "np.fft.ifft(np.fft.fft(np.array([1.0, 2.0, 3.0, 4.0]))).real"
        ".round(6).tolist()",
    ),
    (
        "matrix_power",
        ARRAY,
        "np.linalg.matrix_power(np.array([[1, 1], [0, 1]]), 3).tolist()",
    ),
    (
        "svd",
        ARRAY,
        "np.linalg.svd(np.array([[3.0, 0.0], [0.0, 4.0]]))[1].tolist()",
    ),
    (
        "select",
        ARRAY,
        "np.select([a > 7, a > 2], [a * 10, a], default=0).tolist()",
    ),
    (
        "lexsort",
        ARRAY,
        "np.lexsort((np.array([2, 1, 1]), np.array([0, 5, 3]))).tolist()",
    ),
    ("binary_repr", ARRAY, "np.binary_repr(5, width=8)"),
    (
        "correlate",
        ARRAY,
        "np.correlate(np.array([1, 2, 3]), np.array([0, 1, 0.5])).tolist()",
    ),
    ("diagonal", ARRAY, "np.diagonal(a).tolist()"),
    (
        "nanpercentile",
        ARRAY,
        "float(np.nanpercentile(np.array([1.0, 2.0, 3.0]), 50))",
    ),
    ("strides", ARRAY, "list(a.strides)"),
]
DRAWING = (
    "import matplotlib.pyplot as plt\n"
    "fig, ax = plt.subplots()\n"
    "line = ax.plot([1, 2], [3, 4])[0]\n"
    "line.set_markerfacecolor('red')\n"
    "line.set_markeredgecolor('blue')\n"
    "ax.set_frame_on(False)\n"
    "ax.set_xmargin(0.1)\n"
    "ax.set_ymargin(0.2)\n"
    "ax.xaxis.tick_top()\n"
    "ax.yaxis.tick_right()\n"
    "ax.xaxis.set_label_coords(0.5, -0.1)\n"
)


def native(setup: str, expression: str):
    """Evaluates a case in unrestricted Python."""
    scope: dict = {}
    exec(setup, scope)  # pylint: disable=exec-used
    return eval(expression, scope)  # pylint: disable=eval-used


@unittest.skipIf(matplotlib is None, "pandas, numpy, or matplotlib is missing")
class BenchmarkOperationsTest(unittest.TestCase):
    """Operations listed after the audit of the benchmark programs."""

    def setUp(self):
        self.grants = Grants(libraries=("pandas", "numpy", "matplotlib"))
        self.host = LocalHost(self.grants, files={})

    def result(self, code):
        return run(code, grants=self.grants, host=self.host)

    def test_results_match_unrestricted_python(self):
        for name, setup, expression in CASES:
            with self.subTest(operation=name):
                outcome = self.result(setup + expression + "\n")
                try:
                    expected = native(setup, expression)
                except AttributeError:
                    # The installed library no longer has the operation
                    # (numpy 2.4 removed ``in1d``). The sandbox must then
                    # refuse it and not run anything in its place.
                    self.assertNotEqual(outcome["status"], "ok")
                    continue
                self.assertEqual(outcome["status"], "ok", outcome["error"])
                self.assertEqual(outcome["value"], expected)

    def test_drawing_setters_run(self):
        outcome = self.result(DRAWING)
        self.assertEqual(outcome["status"], "ok", outcome["error"])

    def test_asfreq_refuses_a_frequency_that_explodes_the_row_count(self):
        outcome = self.result(TABLE + "wide = dated.asfreq('ns')\n")
        self.assertNotEqual(outcome["status"], "ok")
        self.assertIn("size limit", outcome["error"])

    def test_binary_repr_refuses_a_huge_width(self):
        outcome = self.result(
            ARRAY + "text = np.binary_repr(5, width=10 ** 9)\n"
        )
        self.assertEqual(outcome["status"], "policy_rejected")

    def test_fft_refuses_a_huge_transform_length(self):
        outcome = self.result(
            ARRAY + "wide = np.fft.fft(np.array([1.0]), n=10 ** 9)\n"
        )
        self.assertNotEqual(outcome["status"], "ok")
        self.assertIn("size limit", outcome["error"])


if __name__ == "__main__":
    unittest.main()
