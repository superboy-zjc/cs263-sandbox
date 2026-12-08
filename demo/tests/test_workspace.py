"""Tests for the file access of the demo's trusted side."""

from pathlib import Path
import tempfile
import unittest

from demo.workspace import Workspace, WorkspaceError


class WorkspaceTest(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.root = Path(self.folder.name)
        (self.root / "secret.txt").write_text("outside")
        self.workspace = Workspace(self.root / "ws")

    def test_seed_files_are_copied_and_listed(self):
        self.assertEqual(self.workspace.folders(), ("data", "hr", "reports"))
        names = [item["name"] for item in self.workspace.listing()]
        self.assertIn("data/sales_2026.csv", names)
        self.assertIn("hr/salaries.csv", names)

    def test_names_cannot_leave_their_folder(self):
        for name in (
            "/etc/passwd",
            "data/../../secret.txt",
            "../secret.txt",
            "data",
            "data/",
            "unknown/file.csv",
            "",
            None,
            7,
            "data/\x00.csv",
        ):
            with self.subTest(name=name):
                with self.assertRaises(WorkspaceError):
                    self.workspace.resolve(name)

    def test_symbolic_link_out_of_a_folder_is_refused(self):
        link = self.workspace.root / "data" / "link.txt"
        link.symlink_to(self.root / "secret.txt")
        with self.assertRaises(WorkspaceError):
            self.workspace.read_bytes("data/link.txt")
        names = [item["name"] for item in self.workspace.listing()]
        self.assertNotIn("data/link.txt", names)

    def test_preview_returns_columns_and_rows_as_data(self):
        preview = self.workspace.preview("data/supplier_notes.csv", 3)
        self.assertEqual(
            preview["columns"], ["supplier", "date", "rating", "note"]
        )
        self.assertEqual(len(preview["rows"]), 3)
        self.assertEqual(preview["total_rows"], 5)
        text = self.workspace.preview("reports/q3_summary.md", 2)
        self.assertEqual(text["lines"][0], "# Q3 2026 sales summary")

    def test_text_files_are_written_inside_the_workspace_only(self):
        size = self.workspace.write_text("reports/notes/a.md", "# Title\n")
        self.assertEqual(size, 8)
        self.assertEqual(
            self.workspace.read_bytes("reports/notes/a.md"), b"# Title\n"
        )
        for name in ("reports/run.sh", "reports/../../x.md", "/tmp/x.md"):
            with self.subTest(name=name):
                with self.assertRaises(WorkspaceError):
                    self.workspace.write_text(name, "x")

    def test_uploads_are_checked(self):
        saved = self.workspace.save_upload(
            "data", "new data.csv", b"a,b\n1,2\n"
        )
        self.assertEqual(saved, "data/new data.csv")
        for folder, name, data in (
            ("etc", "a.csv", b"x"),
            ("data", "../a.csv", b"x"),
            ("data", "a/b.csv", b"x"),
            ("data", ".hidden.csv", b"x"),
            ("data", "tool.py", b"x"),
            ("data", "big.csv", b"x" * (5 * 1024 * 1024 + 1)),
        ):
            with self.subTest(name=name):
                with self.assertRaises(WorkspaceError):
                    self.workspace.save_upload(folder, name, data)

    def test_reset_restores_the_seed(self):
        self.workspace.write_text("data/sales_2026.csv", "tampered")
        self.workspace.write_text("reports/extra.md", "x")
        self.workspace.reset()
        names = [item["name"] for item in self.workspace.listing()]
        self.assertNotIn("reports/extra.md", names)
        self.assertTrue(
            self.workspace.read_bytes("data/sales_2026.csv").startswith(
                b"order_id"
            )
        )


if __name__ == "__main__":
    unittest.main()
