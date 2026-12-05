"""Tests for the numpy, Pillow, matplotlib, datetime, and re profiles.

Each class is skipped when its library is not installed. The tests check both
that ordinary agent code runs and that every route to a file, a callable, or
process-wide state stays closed.
"""

import io
import unittest

from sandbox.grants import FileGrant, Grants
from sandbox.host import LocalHost
from sandbox.interpreter import Session, run


try:
    import numpy
except ImportError:  # pragma: no cover - the profiles are optional.
    numpy = None
try:
    import pandas
except ImportError:  # pragma: no cover
    pandas = None
try:
    from PIL import Image
except ImportError:  # pragma: no cover
    Image = None
try:
    import matplotlib
except ImportError:  # pragma: no cover
    matplotlib = None


FILES = (
    FileGrant("data", "read", 4_000_000, directory=True),
    FileGrant("output", "write", 4_000_000, directory=True),
)


def picture() -> bytes:
    buffer = io.BytesIO()
    Image.new("RGB", (64, 40), (10, 120, 200)).save(buffer, format="PNG")
    return buffer.getvalue()


class ProfileCase(unittest.TestCase):
    """Runs code with a set of profiles and the two granted directories."""

    libraries: tuple[str, ...] = ()

    def setUp(self):
        self.grants = Grants(libraries=self.libraries, files=FILES)
        stored = {"data/table.csv": b"g,v\na,1\nb,2\na,3\n"}
        if Image is not None:
            stored["data/photo.png"] = picture()
        self.host = LocalHost(self.grants, files=stored)

    def result(self, code):
        return run(code, grants=self.grants, host=self.host)

    def value(self, code):
        result = self.result(code)
        self.assertEqual(result["status"], "ok", result)
        return result["value"]

    def assert_status(self, code, status):
        result = self.result(code)
        self.assertEqual(result["status"], status, result)
        return result


class DatetimeProfileTest(ProfileCase):
    libraries = ("datetime",)

    def test_parsing_arithmetic_and_formatting(self):
        code = (
            "from datetime import datetime, timedelta\n"
            "start = datetime.strptime('2024-03-01 09:30', '%Y-%m-%d %H:%M')\n"
            "end = start + timedelta(hours=2, minutes=45)\n"
            "[end.strftime('%H:%M'), (end - start).total_seconds(), "
            "end > start, max(start, end).hour, start.weekday(), "
            "sorted([(end, 1), (start, 2)])[0][1]]"
        )
        self.assertEqual(
            self.value(code), ["12:15", 9900.0, True, 12, 4, 2]
        )

    def test_module_and_class_forms_are_equivalent(self):
        code = (
            "import datetime\n"
            "d = datetime.datetime(2024, 1, 31, 8)\n"
            "c = datetime.datetime.combine(datetime.date(2024, 2, 1), "
            "datetime.time(7, 5))\n"
            "[str(d.date()), str(c), (c - d).days, bool(d)]"
        )
        self.assertEqual(
            self.value(code), ["2024-01-31", "2024-02-01 07:05:00", 0, True]
        )

    def test_values_cross_as_text_in_a_result(self):
        value = self.value("import datetime\ndatetime.date(2024, 5, 6)")
        self.assertEqual(value, "2024-05-06")

    def test_formats_and_zones_are_limited(self):
        prefix = "from datetime import datetime, timezone\n"
        self.assert_status(
            prefix + "datetime.now().strftime('%' + '9' * 9 + 'd')",
            "program_error",
        )
        self.assertTrue(self.value(prefix + "datetime.now(timezone.utc).year"))
        for code in (
            "import datetime\ndatetime.datetime.__subclasses__()",
            "import datetime\ndatetime.datetime.now().tzinfo",
            "import datetime\ndatetime.sys",
        ):
            with self.subTest(code=code):
                self.assert_status(code, "policy_rejected")

    def test_profile_is_absent_without_a_grant(self):
        self.assertEqual(run("import datetime")["status"], "policy_rejected")


class RegexProfileTest(ProfileCase):
    libraries = ("re",)

    def test_general_patterns(self):
        code = (
            "import re\n"
            "text = 'Order 12 to Bob on 2024-05-01; order 7 on 2024-06-11.'\n"
            "m = re.search(r'(?P<y>\\d{4})-(\\d{2})', text)\n"
            "p = re.compile('order', re.IGNORECASE)\n"
            "found = m.group('y') if m else None\n"
            "[re.findall(r'\\d{4}-\\d{2}-\\d{2}', text), found, m.groups(), "
            "len(p.findall(text)), re.sub(r'\\s+', ' ', 'a   b'), "
            "re.split(r'[;,]\\s*', 'a, b;c'), "
            "[x.group() for x in re.finditer(r'\\d+', 'a1b22')], "
            "re.match('x', 'y') is None]"
        )
        self.assertEqual(
            self.value(code),
            [
                ["2024-05-01", "2024-06-11"],
                "2024",
                ["2024", "05"],
                2,
                "a b",
                ["a", "b", "c"],
                ["1", "22"],
                True,
            ],
        )

    def test_no_callable_and_no_unreviewed_flag(self):
        self.assert_status(
            "import re\nre.sub('a', lambda m: 'b', 'aaa')", "program_error"
        )
        self.assert_status(
            "import re\nre.compile('a', 1 << 20)", "policy_rejected"
        )
        self.assert_status("import re\nre.sre_parse", "policy_rejected")
        self.assert_status(
            "import re\nre.compile('a' * 3000)", "program_error"
        )

    def test_fixed_pattern_subset_remains_without_a_grant(self):
        self.assertEqual(
            run("import re\nre.findall('a', 'aa')")["status"],
            "policy_rejected",
        )


@unittest.skipIf(numpy is None, "numpy is not installed")
class NumpyProfileTest(ProfileCase):
    libraries = ("numpy",)

    def test_array_work(self):
        code = (
            "import numpy as np\n"
            "a = np.array([[1, 2, 3], [4, 5, 6]], dtype=np.float64)\n"
            "b = a.astype(int) * 2 + np.ones((2, 3))\n"
            "a[0, :] = 0\n"
            "best = -np.inf\n"
            "for row in b:\n    best = max(best, row.max())\n"
            "[a.shape, a.sum(), b[1, 2], b[:, 0].tolist(), best, "
            "np.where(a > 4, 'hi', 'lo').tolist()[1], abs(-a).max(), "
            "len(a), str(a.dtype), np.linspace(0, 1, 3).tolist(), "
            "np.isnan(np.array([1.0, np.nan])).tolist()]"
        )
        self.assertEqual(
            self.value(code),
            [
                [2, 3],
                15.0,
                13.0,
                [3.0, 9.0],
                13.0,
                ["lo", "hi", "hi"],
                6.0,
                2,
                "float64",
                [0.0, 0.5, 1.0],
                [False, True],
            ],
        )

    def test_arrays_have_no_truth_value(self):
        result = self.assert_status(
            "import numpy as np\nif np.array([1, 2]):\n    pass",
            "program_error",
        )
        self.assertIn("ambiguous", result["error"])

    def test_empty_is_zero_filled(self):
        self.assertEqual(
            self.value("import numpy as np\nfloat(np.empty(512).sum())"), 0.0
        )

    def test_oversized_requests_fail_before_allocation(self):
        for code in (
            "np.ones((100000, 100000))",
            "np.tile(np.ones(1000), 10**8)",
            "np.random.rand(10**5, 10**5)",
            "np.arange(10**12)",
        ):
            with self.subTest(code=code):
                result = self.assert_status(
                    "import numpy as np\n" + code, "program_error"
                )
                self.assertIn("library size limit", result["error"])

    def test_unreviewed_surface_is_refused(self):
        for code in (
            "np.load('data/table.csv', allow_pickle=True)",
            "np.fromfile('data/table.csv')",
            "np.memmap('data/table.csv')",
            "np.arange(3).tofile('output/x')",
            "np.save('output/x.npy', np.arange(3))",
            "np.lib.stride_tricks.as_strided(np.arange(3))",
            "np.ndarray((4,), offset=64)",
            "np.arange(3).ctypes",
            "np.arange(3).view('S8')",
            "np.zeros(2, dtype='O')",
            "np.zeros(2, 'i4,O')",
            "np.arange(3).astype('O')",
            "np.sum(np.arange(3), None, 'O')",
            "a = np.arange(3)\nnp.add(a, a, out=a)",
            "np.vectorize(lambda v: v)",
            "np.apply_along_axis(lambda r: r, 0, np.eye(2))",
            "np.__dict__",
        ):
            with self.subTest(code=code):
                self.assert_status(
                    "import numpy as np\n" + code, "policy_rejected"
                )


@unittest.skipIf(Image is None, "Pillow is not installed")
class PillowProfileTest(ProfileCase):
    libraries = ("pillow",)
    PRE = (
        "from PIL import Image, ImageDraw, ImageFont, ImageEnhance, "
        "ImageFilter, ImageOps\nimg = Image.open('./data/photo.png')\n"
    )

    def test_transform_draw_and_save(self):
        code = self.PRE + (
            "small = img.resize((32, 20), Image.LANCZOS)\n"
            "gray = ImageOps.grayscale(img.rotate(90, expand=True))\n"
            "sharp = ImageEnhance.Contrast(img).enhance(1.3)"
            ".filter(ImageFilter.SHARPEN).filter(ImageFilter.GaussianBlur(1))\n"
            "draw = ImageDraw.Draw(img)\n"
            "try:\n    font = ImageFont.truetype('arial.ttf', 14)\n"
            "except OSError:\n    font = ImageFont.load_default(14)\n"
            "draw.text((2, 2), 'Hi', fill=(255, 255, 0), font=font)\n"
            "img.save('./output/out.png')\n"
            "gray.save('output/gray.jpg', quality=80)\n"
            "small.save('output/small.webp')\n"
            "img.show()\n"
            "[img.size, small.size, gray.size, gray.mode, img.format, "
            "sharp.getpixel((1, 1)) != None]"
        )
        self.assertEqual(
            self.value(code),
            [[64, 40], [32, 20], [40, 64], "L", "PNG", True],
        )
        self.assertEqual(
            sorted(self.host.written),
            ["output/gray.jpg", "output/out.png", "output/small.webp"],
        )
        saved = Image.open(io.BytesIO(self.host.written["output/gray.jpg"]))
        self.assertEqual((saved.format, saved.size), ("JPEG", (40, 64)))

    def test_only_granted_names_and_reviewed_formats(self):
        for code, status in (
            ("Image.open('/etc/passwd')", "policy_rejected"),
            ("Image.open('data/../secret.png')", "policy_rejected"),
            ("img.save('/tmp/x.png')", "policy_rejected"),
            ("img.save('data/x.png')", "policy_rejected"),
            ("img.save('output/x.png', format='EPS')", "policy_rejected"),
            ("img.save('output/x.png', pnginfo=1)", "policy_rejected"),
            ("img.save('output/x.eps')", "program_error"),
            ("img.fp", "policy_rejected"),
            ("img._getexif()", "policy_rejected"),
            ("ImageFont.load('/etc/passwd')", "policy_rejected"),
            ("ImageFont.truetype('/etc/passwd', 12)", "program_error"),
            ("img.point(lambda p: 0)", "program_error"),
        ):
            with self.subTest(code=code):
                self.assert_status(self.PRE + code, status)
        self.assertEqual(self.host.written, {})
        for code in (
            "from PIL import ImageMath",
            "from PIL import ImageShow",
            "from PIL import ImageGrab",
            "import PIL.ImageFile",
        ):
            with self.subTest(code=code):
                self.assert_status(code, "policy_rejected")

    def test_size_is_checked_before_pixels_exist(self):
        for code in (
            "Image.new('RGB', (100000, 100000))",
            "img.resize((100000, 100000))",
        ):
            with self.subTest(code=code):
                result = self.assert_status(self.PRE + code, "program_error")
                self.assertIn("library size limit", result["error"])

    def test_error_text_carries_no_memory_address(self):
        self.host._files["data/broken.png"] = b"not an image"
        result = self.assert_status(
            "from PIL import Image\nImage.open('data/broken.png')",
            "program_error",
        )
        self.assertNotIn("0x", result["error"])


@unittest.skipIf(matplotlib is None, "matplotlib is not installed")
class MatplotlibProfileTest(ProfileCase):
    libraries = ("matplotlib", "numpy", "pandas", "pillow")
    PRE = "import matplotlib\nimport matplotlib.pyplot as plt\n"

    def test_pyplot_charts_are_written_to_granted_files(self):
        code = self.PRE + (
            "import numpy as np\n"
            "x = np.linspace(0, 6, 30)\n"
            "plt.figure(figsize=(6, 3))\n"
            "plt.plot(x, np.sin(x), label='sin')\n"
            "plt.title('T'); plt.xlabel('x'); plt.ylabel('y')\n"
            "plt.legend(); plt.grid(True); plt.xticks(rotation=45)\n"
            "plt.tight_layout()\n"
            "plt.savefig('./output/line.png', dpi=80)\n"
            "plt.savefig('output/line.svg'); plt.savefig('output/line.pdf')\n"
            "plt.show(); plt.close()\n"
            "fig, axes = plt.subplots(1, 2)\n"
            "bars = axes[0].bar(['a', 'b'], [3, 1])\n"
            "heights = [bar.get_height() for bar in bars]\n"
            "axes[0].spines['top'].set_visible(False)\n"
            "axes[1].pie([1, 2], labels=['x', 'y'], autopct='%1.0f%%')\n"
            "fig.savefig('output/two.jpg')\n"
            "[heights, axes.shape, len(fig.axes)]"
        )
        self.assertEqual(self.value(code), [[3.0, 1.0], [2], 2])
        written = self.host.written
        self.assertEqual(
            sorted(written),
            [
                "output/line.pdf",
                "output/line.png",
                "output/line.svg",
                "output/two.jpg",
            ],
        )
        self.assertTrue(written["output/line.png"].startswith(b"\x89PNG"))
        self.assertTrue(written["output/line.pdf"].startswith(b"%PDF"))
        self.assertIn(b"<svg", written["output/line.svg"])

    def test_table_plots_use_this_runs_figures(self):
        from matplotlib import _pylab_helpers

        code = self.PRE + (
            "import pandas as pd\n"
            "df = pd.read_csv('data/table.csv')\n"
            "ax = df.groupby('g')['v'].sum().plot(kind='bar', title='S')\n"
            "ax.set_ylabel('total')\n"
            "plt.savefig('output/bar.png')\n"
            "df.plot.scatter(x='v', y='v')\n"
            "plt.savefig('output/scatter.png')\n"
            "df['v'].hist(bins=3)\n"
            "len(df.hist())"
        )
        self.assertEqual(self.value(code), 1)
        self.assertEqual(
            sorted(self.host.written), ["output/bar.png", "output/scatter.png"]
        )
        self.assertEqual(len(_pylab_helpers.Gcf.figs), 0)

    def test_figures_and_settings_do_not_cross_runs(self):
        first = self.PRE + (
            "plt.rcParams['font.size'] = 23\n"
            "plt.plot([1, 2, 3])\nplt.rcParams['font.size']"
        )
        self.assertEqual(self.value(first), 23.0)
        self.assertEqual(matplotlib.rcParams["font.size"], 10.0)
        second = self.PRE + "[plt.rcParams['font.size'], len(plt.gcf().axes)]"
        self.assertEqual(self.value(second), [10.0, 0])

    def test_session_keeps_its_figure_between_steps(self):
        session = Session(grants=self.grants, host=self.host)
        self.assertEqual(
            session.run(self.PRE + "plt.plot([1, 2])\n1")["status"], "ok"
        )
        self.assertEqual(
            session.run("plt.title('later')\nplt.savefig('output/s.png')")[
                "status"
            ],
            "ok",
        )
        self.assertIn("output/s.png", self.host.written)

    def test_files_fonts_and_programs_stay_unreachable(self):
        secret = "/etc/passwd"
        for code, status in (
            (f"plt.plot([1])\nplt.savefig({secret!r})", "policy_rejected"),
            ("plt.plot([1])\nplt.savefig('data/x.png')", "policy_rejected"),
            (f"plt.imread({secret!r})", "policy_rejected"),
            ("plt.rcParams['text.usetex'] = True", "policy_rejected"),
            ("plt.rcParams.update({'text.usetex': True})", "policy_rejected"),
            ("plt.rcParams['savefig.directory'] = '/tmp'", "policy_rejected"),
            ("matplotlib.use('module://os')", "policy_rejected"),
            ("plt.switch_backend('TkAgg')", "policy_rejected"),
            (
                f"plt.title('x', fontproperties='A:file=' + {secret!r})",
                "policy_rejected",
            ),
            (
                "plt.text(0, 0, 'x', fontdict={'font': 'A:file=x'})",
                "policy_rejected",
            ),
            (
                f"plt.plot([1], label='a')\n"
                f"plt.legend(prop={{'fname': {secret!r}}})",
                "policy_rejected",
            ),
            (f"matplotlib.rc_file({secret!r})", "policy_rejected"),
            (f"plt.style.use({secret!r})", "program_error"),
            ("fig = plt.figure()\nfig.canvas", "policy_rejected"),
            ("plt.figure(figsize=(900, 900))", "program_error"),
            (
                "plt.plot([1])\nplt.savefig('output/x.png', dpi=90000)",
                "program_error",
            ),
            (
                "import pandas as pd\n"
                "pd.DataFrame({'a': [1]}).plot(backend='os')",
                "policy_rejected",
            ),
        ):
            with self.subTest(code=code):
                self.assert_status(self.PRE + code, status)
        self.assertEqual(self.host.written, {})
        for code in (
            "import matplotlib.font_manager",
            "import matplotlib.animation",
        ):
            with self.subTest(code=code):
                self.assert_status(code, "policy_rejected")


@unittest.skipIf(pandas is None, "pandas is not installed")
class TableCallbackTest(ProfileCase):
    libraries = ("pandas", "datetime")
    PRE = "import pandas as pd\ndf = pd.read_csv('data/table.csv')\n"

    def test_apply_and_map_run_program_functions(self):
        code = self.PRE + (
            "def bump(x):\n    return x + 1\n"
            "df['big'] = df['v'].apply(lambda v: 'y' if v > 1 else 'n')\n"
            "df['b'] = df['v'].map(bump)\n"
            "df['tag'] = df.apply(lambda r: f\"{r['g']}{r['v']}\", axis=1)\n"
            "df['n'] = df['g'].apply(len)\n"
            "spread = df[['v', 'b']].apply(lambda c: c.max() - c.min())\n"
            "twice = df[['v', 'b']].applymap(lambda x: x * 2)\n"
            "[df['big'].tolist(), df['b'].tolist(), df['tag'].tolist(), "
            "df['n'].tolist(), spread.to_dict(), twice.values.tolist()]"
        )
        self.assertEqual(
            self.value(code),
            [
                ["n", "y", "y"],
                [2, 3, 4],
                ["a1", "b2", "a3"],
                [1, 1, 1],
                {"v": 2, "b": 2},
                [[2, 4], [4, 6], [6, 8]],
            ],
        )

    def test_a_stop_inside_a_callback_cannot_be_caught(self):
        code = self.PRE + (
            "try:\n"
            "    df['v'].apply(lambda v: open('/etc/passwd').read())\n"
            "except Exception:\n    pass\n'continued'"
        )
        self.assert_status(code, "policy_rejected")
        spin = self.PRE + (
            "def spin(v):\n    while True:\n        pass\n"
            "try:\n    df['v'].apply(spin)\nexcept Exception:\n    pass"
        )
        self.assert_status(spin, "resource_limit")

    def test_a_program_error_inside_a_callback_can_be_caught(self):
        code = self.PRE + (
            "try:\n    df['v'].apply(lambda v: 1 // (v - 2))\n"
            "except ZeroDivisionError:\n    r = 'caught'\nr"
        )
        self.assertEqual(self.value(code), "caught")

    def test_attribute_assignment_is_limited_to_reviewed_names(self):
        code = self.PRE + (
            "df.columns = ['k', 'n']\ndf.index = [7, 8, 9]\n"
            "df['n'] = df['n'].astype(float)\n"
            "[list(df.columns), df.index.tolist(), str(df['n'].dtype)]"
        )
        self.assertEqual(
            self.value(code), [["k", "n"], [7, 8, 9], "float64"]
        )
        self.assert_status(self.PRE + "df.attrs = {}", "unsupported")
        self.assert_status(self.PRE + "df.shape = (1, 1)", "policy_rejected")
        self.assert_status(
            self.PRE + "x = [1]\nx.columns = 3", "policy_rejected"
        )
        self.assertEqual(run("x = [1]\nx.columns = 3")["status"], "unsupported")

    def test_timestamps_are_dates_when_the_date_profile_is_granted(self):
        code = (
            "import pandas as pd\n"
            "s = pd.to_datetime(pd.Series(['2024-01-05', '2024-03-15']))\n"
            "[s.max().month, s.apply(lambda d: d.day).tolist()]"
        )
        self.assertEqual(self.value(code), [3, [5, 15]])


class PathModuleTest(ProfileCase):
    def test_listing_and_path_helpers(self):
        code = (
            "import os\n"
            "os.makedirs('./output/sub', exist_ok=True)\n"
            "[os.listdir('./data')[-1], os.path.join('data', 'x.csv'), "
            "os.path.exists('data/table.csv'), os.path.exists('data/no.csv'), "
            "os.path.exists('/etc/passwd'), os.path.isdir('output/sub'), "
            "os.path.splitext('a/b.png'), os.path.basename('a/b.png')]"
        )
        self.assertEqual(
            self.value(code),
            [
                "table.csv",
                "data/x.csv",
                True,
                False,
                False,
                True,
                ["a/b", ".png"],
                "b.png",
            ],
        )
        self.assertEqual(self.host.directories, {"output/sub"})

    def test_everything_else_in_os_is_absent(self):
        for code in (
            "import os\nos.system('id')",
            "import os\nos.environ",
            "import os\nos.remove('data/table.csv')",
            "import os\nos.listdir('/')",
            "import os\nos.listdir('data/..')",
            "import os\nos.makedirs('/tmp/x')",
            "import os\nos.makedirs('data/x')",
            "from os import popen",
        ):
            with self.subTest(code=code):
                self.assert_status(code, "policy_rejected")

    def test_os_is_invisible_without_file_grants(self):
        self.assertEqual(run("import os")["status"], "policy_rejected")

    def test_missing_file_is_a_catchable_file_error(self):
        code = (
            "try:\n    open('data/none.txt')\n"
            "except FileNotFoundError as error:\n    m = str(error)\nm"
        )
        self.assertIn("does not exist", self.value(code))


if __name__ == "__main__":
    unittest.main()
