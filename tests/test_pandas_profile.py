"""Tests for the reviewed pandas profile; skipped when pandas is absent."""

import io
import subprocess
import sys
import unittest

from sandbox.grants import FileGrant, Grants
from sandbox.host import LocalHost
from sandbox.interpreter import Session, run


try:
    import pandas
except ImportError:  # pragma: no cover - the profile is optional.
    pandas = None


CSV = (
    b"region,product,units\nwest,apple,10\nwest,pear,4\n"
    b"east,apple,7\neast,pear,\n"
)
BOOK = "import pandas as pd\npd.read_excel('data/book.xlsx')['a'].sum()"
PRE = "import pandas as pd\ndf = pd.read_csv('data/sales.csv')\n"


# Runs in a fresh interpreter: the modules a warm worker holds must already
# cover these operations, because a sealed worker cannot open another file.
_LAZY_IMPORT_PROBE = """
import sys
from sandbox.libraries import load_profile

load_profile("pandas").warm_up()
import pandas as pd

before = set(sys.modules)
frame = pd.DataFrame(
    {"k": ["a", "b", "a"], "c": ["x", "y", "y"], "v": [1.0, 2.0, 3.0]}
)
wide = frame.pivot_table(index="k", columns="c", values="v", aggfunc="sum")
wide.unstack()
wide.stack()
frame.pivot(index="v", columns="c", values="k")
frame.melt(id_vars="k", value_vars=["v"])
pd.crosstab(frame["k"], frame["c"])
frame.to_dict("records")
frame.groupby(["k", "c"]).agg({"v": ["sum", "mean"]}).reset_index()
print(sorted(set(sys.modules) - before))
"""


@unittest.skipIf(pandas is None, "pandas is not installed")
class PandasWarmUpTest(unittest.TestCase):
    def test_reviewed_reshaping_needs_no_import_after_warm_up(self):
        completed = subprocess.run(
            [sys.executable, "-c", _LAZY_IMPORT_PROBE],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr[-500:])
        self.assertEqual(completed.stdout.strip(), "[]")


@unittest.skipIf(pandas is None, "pandas is not installed")
class PandasProfileTest(unittest.TestCase):
    def setUp(self):
        self.grants = Grants(
            libraries=("pandas",),
            files=(
                FileGrant("data/sales.csv"),
                FileGrant("data/book.xlsx"),
                FileGrant("output/summary.csv", "write"),
            ),
        )
        workbook = io.BytesIO()
        pandas.DataFrame({"a": [1, 2, 3]}).to_excel(workbook, index=False)
        self.host = LocalHost(
            self.grants,
            files={
                "data/sales.csv": CSV,
                "data/book.xlsx": workbook.getvalue(),
            },
        )

    def run_granted(self, code):
        return run(code, grants=self.grants, host=self.host)

    def value(self, code):
        result = self.run_granted(code)
        self.assertEqual(result["status"], "ok", result)
        return result["value"]

    def test_ordinary_analysis_matches_pandas(self):
        self.assertEqual(self.value(PRE + "[df.shape, len(df)]"), [[4, 3], 4])
        self.assertEqual(self.value(PRE + "df['units'].sum()"), 21.0)
        self.assertEqual(
            self.value(PRE + "df['units'].tolist()"), [10.0, 4.0, 7.0, None]
        )
        self.assertEqual(
            self.value(
                PRE + "df[(df['region'] == 'west') & (df['units'] > 5)].shape"
            ),
            [1, 3],
        )
        self.assertEqual(
            self.value(PRE + "df.groupby('region')['units'].sum().to_dict()"),
            {"east": 7.0, "west": 14.0},
        )
        self.assertEqual(
            self.value(PRE + "sorted(df['product'].unique().tolist())"),
            ["apple", "pear"],
        )
        self.assertEqual(
            self.value(BOOK),
            6,
        )

    def test_objects_cross_only_as_handles_or_text(self):
        text = self.value(PRE + "df.head(1)")
        self.assertIn("region", text)
        self.assertEqual(
            self.run_granted(PRE + "x = 1 if df else 2")["status"],
            "program_error",
        )

    def test_writes_go_only_to_granted_names(self):
        self.value(
            PRE
            + "df.groupby('region')['units'].sum().to_csv('output/summary.csv')"
        )
        self.assertEqual(
            self.host.written["output/summary.csv"],
            b"region,units\neast,7.0\nwest,14.0\n",
        )
        refused = self.run_granted(PRE + "df.to_csv('/tmp/leak.csv')")
        self.assertEqual(refused["status"], "policy_rejected")

    def test_unreviewed_surface_is_refused(self):
        for code in (
            "import pandas as pd\npd.read_csv('/etc/passwd')",
            "import pandas as pd\npd.read_csv('https://example.test/x.csv')",
            "import pandas as pd\npd.read_pickle('data/sales.csv')",
            "import pandas as pd\npd.eval('1 + 1')",
            "import pandas as pd\npd.io.common.os",
            "import pandas as pd\n"
            "pd.read_csv('data/sales.csv', engine='pyarrow')",
            PRE + "df.query('units > 3')",
            PRE + "df.agg('to_pickle')",
            PRE + "df.groupby('region').agg({'units': 'to_json'})",
            PRE + "df.groupby('region')['units'].transform('to_csv')",
            PRE + "df.groupby('region').apply(lambda g: g)",
            PRE + "df['units'].apply(pd.to_numeric)",
            PRE + "df['units'].apply(lambda v: open('/etc/passwd'))",
            PRE + "df.__class__",
            PRE + "df._mgr",
            PRE + "df['product'].str.contains('(a+)+$')",
            PRE + "df['product'].str.contains('a', regex=True)",
            PRE + "df['units'].astype('O')",
            PRE + "df.to_csv(path_or_buf='/tmp/x')",
            "import numpy",
            "import datetime",
            "from PIL import Image",
            "import matplotlib.pyplot as plt",
        ):
            with self.subTest(code=code):
                self.assertEqual(
                    self.run_granted(code)["status"], "policy_rejected"
                )

    def test_callables_cannot_enter_library_code(self):
        for code in (PRE + "df['units'].map(len)", PRE + "df.assign(z=print)"):
            with self.subTest(code=code):
                self.assertEqual(
                    self.run_granted(code)["status"], "program_error"
                )

    def test_library_needs_a_grant_and_sessions_keep_frames(self):
        self.assertEqual(run("import pandas")["status"], "policy_rejected")
        session = Session(grants=self.grants, host=self.host)
        self.assertEqual(session.run(PRE + "None")["status"], "ok")
        self.assertEqual(session.run("df['units'].max()")["value"], 10.0)

    def test_object_size_is_bounded(self):
        small = Grants(libraries=("pandas",), max_library_cells=100)
        result = run(
            "import pandas as pd\npd.DataFrame({'a': list(range(500))})",
            grants=small,
        )
        self.assertEqual(result["status"], "resource_limit")


if __name__ == "__main__":
    unittest.main()
