"""The files the assistant works on.

The workspace is a directory with a few top-level folders (``data``,
``reports``, ``hr``). Sandboxed code never sees a real path: it names a file
by a logical name such as ``data/sales_2026.csv`` and the sandbox host maps a
granted name to a file below the matching folder. This module is the same
mapping for the trusted parts of the demo (the file browser, previews,
uploads, and the report tool).
"""

from __future__ import annotations

import csv
import io
import os
from pathlib import Path
import re
import shutil
import threading
from typing import Any

from demo.settings import FOLDER_NAME, MAX_FILE_BYTES
from sandbox.grants import GrantViolation, normalize_file_name


SEED_DIRECTORY = Path(__file__).resolve().parent / "workspace_seed"
MAX_LISTED_FILES = 500
MAX_PREVIEW_BYTES = 256 * 1024
MAX_PREVIEW_ROWS = 50
MAX_PREVIEW_CELL_CHARS = 400
MAX_UPLOAD_BYTES = 5 * 1024 * 1024
UPLOAD_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._ -]{0,79}")
UPLOAD_SUFFIXES = frozenset({".csv", ".tsv", ".txt", ".md", ".json", ".xlsx"})
TEXT_SUFFIXES = frozenset({".csv", ".tsv", ".txt", ".md", ".json"})
IMAGE_TYPES = {
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".gif": "image/gif",
    ".webp": "image/webp",
}


class WorkspaceError(Exception):
    """A request names a file the workspace cannot serve.

    The message is safe to show to a user or a model.
    """


def file_kind(name: str) -> str:
    """Classifies a file name as ``table``, ``text``, ``image``, or ``file``."""
    suffix = Path(name).suffix.lower()
    if suffix in (".csv", ".tsv", ".xlsx"):
        return "table"
    if suffix in IMAGE_TYPES:
        return "image"
    if suffix in TEXT_SUFFIXES:
        return "text"
    return "file"


class Workspace:
    """A directory of folders that back the sandbox's file grants."""

    def __init__(self, root: Path, seed: Path = SEED_DIRECTORY):
        """Opens a workspace, filling it from the seed if it is empty.

        Args:
            root: The directory that holds the working copy.
            seed: The directory the working copy is restored from.
        """
        self.root = Path(root).resolve()
        self._seed = Path(seed).resolve()
        self._lock = threading.Lock()
        self.root.mkdir(parents=True, exist_ok=True)
        if not any(self.root.iterdir()):
            self.reset()

    def reset(self) -> None:
        """Replaces the working copy with the seed files."""
        with self._lock:
            for entry in self.root.iterdir():
                if entry.is_dir() and not entry.is_symlink():
                    shutil.rmtree(entry)
                else:
                    entry.unlink()
            for entry in sorted(self._seed.iterdir()):
                if entry.is_dir() and FOLDER_NAME.fullmatch(entry.name):
                    shutil.copytree(entry, self.root / entry.name)

    def folders(self) -> tuple[str, ...]:
        """Returns the names of the top-level folders."""
        return tuple(
            sorted(
                entry.name
                for entry in self.root.iterdir()
                if entry.is_dir()
                and not entry.is_symlink()
                and FOLDER_NAME.fullmatch(entry.name)
            )
        )

    def roots(self) -> dict[str, Path]:
        """Returns the real directory behind each folder name."""
        return {name: self.root / name for name in self.folders()}

    def folder_of(self, name: Any) -> str:
        """Returns the workspace folder a logical file name belongs to.

        Raises:
            WorkspaceError: The name is malformed or names no folder.
        """
        try:
            normalized = normalize_file_name(name)
        except GrantViolation as violation:
            raise WorkspaceError(violation.reason) from None
        folder, _, relative = normalized.partition("/")
        if folder not in self.folders() or not relative:
            raise WorkspaceError("File is not inside a workspace folder")
        return folder

    def resolve(self, name: Any) -> Path:
        """Returns the real path of a logical file name.

        Raises:
            WorkspaceError: The name is malformed or leaves its folder.
        """
        folder = self.folder_of(name)
        relative = normalize_file_name(name).partition("/")[2]
        base = (self.root / folder).resolve()
        path = (base / relative).resolve()
        if not path.is_relative_to(base):
            raise WorkspaceError("File is not inside a workspace folder")
        return path

    def listing(self) -> list[dict[str, Any]]:
        """Returns every file as ``name``, ``folder``, ``bytes``, ``kind``."""
        files: list[dict[str, Any]] = []
        for folder, base in self.roots().items():
            for directory, subdirectories, names in os.walk(base):
                subdirectories.sort()
                for name in sorted(names):
                    path = Path(directory) / name
                    if path.is_symlink() or not path.is_file():
                        continue
                    logical = f"{folder}/{path.relative_to(base).as_posix()}"
                    files.append(
                        {
                            "name": logical,
                            "folder": folder,
                            "bytes": path.stat().st_size,
                            "modified": path.stat().st_mtime,
                            "kind": file_kind(name),
                        }
                    )
                    if len(files) >= MAX_LISTED_FILES:
                        return files
        return files

    def read_bytes(self, name: Any, limit: int = MAX_FILE_BYTES) -> bytes:
        """Returns the content of a file of at most ``limit`` bytes."""
        path = self.resolve(name)
        if not path.is_file():
            raise WorkspaceError(f"No such file: {name}")
        if path.stat().st_size > limit:
            raise WorkspaceError("File is too large")
        return path.read_bytes()

    def preview(self, name: Any, rows: int = 10) -> dict[str, Any]:
        """Returns the start of a file as plain data.

        A table is returned as its column names and first rows, a text file
        as its first lines. The content is reported as it is; it is data, and
        nothing in this method interprets it.
        """
        rows = max(1, min(int(rows), MAX_PREVIEW_ROWS))
        path = self.resolve(name)
        if not path.is_file():
            raise WorkspaceError(f"No such file: {name}")
        size = path.stat().st_size
        kind = file_kind(path.name)
        result: dict[str, Any] = {
            "name": str(name),
            "bytes": size,
            "kind": kind,
        }
        suffix = path.suffix.lower()
        if suffix not in TEXT_SUFFIXES:
            result["note"] = "Binary file; no text preview."
            return result
        with path.open("rb") as stream:
            head = stream.read(MAX_PREVIEW_BYTES)
        text = head.decode("utf-8", errors="replace")
        result["truncated"] = size > len(head)
        if suffix in (".csv", ".tsv"):
            reader = csv.reader(
                io.StringIO(text), delimiter="\t" if suffix == ".tsv" else ","
            )
            table = []
            for row in reader:
                table.append([cell[:MAX_PREVIEW_CELL_CHARS] for cell in row])
                if len(table) > rows:
                    break
            result["columns"] = table[0] if table else []
            result["rows"] = table[1:]
            if not result["truncated"]:
                result["total_rows"] = max(
                    0, sum(1 for _ in csv.reader(io.StringIO(text))) - 1
                )
        else:
            lines = text.splitlines()
            result["lines"] = [
                line[:MAX_PREVIEW_CELL_CHARS] for line in lines[: rows * 4]
            ]
            result["total_lines"] = len(lines)
        return result

    def write_text(self, name: Any, text: str) -> int:
        """Creates or replaces a text file and returns its size in bytes."""
        path = self.resolve(name)
        if path.suffix.lower() not in TEXT_SUFFIXES:
            raise WorkspaceError(
                "Only .md, .txt, .csv, .tsv, and .json files can be saved as "
                "text"
            )
        data = text.encode("utf-8")
        if len(data) > MAX_FILE_BYTES:
            raise WorkspaceError("Content is too large")
        with self._lock:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        return len(data)

    def save_upload(self, folder: str, filename: str, data: bytes) -> str:
        """Stores an uploaded file and returns its logical name.

        Raises:
            WorkspaceError: The folder, name, type, or size is not accepted.
        """
        if folder not in self.folders():
            raise WorkspaceError("Unknown workspace folder")
        if not UPLOAD_NAME.fullmatch(filename) or ".." in filename:
            raise WorkspaceError(
                "Use a file name of letters, digits, spaces, dots, dashes, "
                "and underscores"
            )
        if Path(filename).suffix.lower() not in UPLOAD_SUFFIXES:
            raise WorkspaceError(
                "Accepted file types: " + ", ".join(sorted(UPLOAD_SUFFIXES))
            )
        if len(data) > MAX_UPLOAD_BYTES:
            raise WorkspaceError("Upload is larger than 5 MiB")
        name = f"{folder}/{filename}"
        path = self.resolve(name)
        with self._lock:
            path.write_bytes(data)
        return name
