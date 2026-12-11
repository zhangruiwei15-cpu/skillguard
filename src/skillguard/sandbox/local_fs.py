from __future__ import annotations

import hashlib
import shutil
import tempfile
from pathlib import Path


class LocalFsSandbox:
    """Lightweight isolated workspace with file-hash snapshots for v0.2 behavioral testing.

    Copies fixture files into an ephemeral temp directory and records created/modified/deleted
    files via SHA256 diffing without mutating the host workspace.
    """

    def __init__(self, fixture_dir: Path | None = None) -> None:
        self.fixture_dir = fixture_dir
        self._tmpdir: tempfile.TemporaryDirectory[str] | None = None
        self.workdir: Path | None = None
        self._baseline_hashes: dict[str, str] = {}

    def __enter__(self) -> LocalFsSandbox:
        self._tmpdir = tempfile.TemporaryDirectory(prefix="skillguard-sbx-")
        self.workdir = Path(self._tmpdir.name)
        if self.fixture_dir and self.fixture_dir.exists():
            shutil.copytree(self.fixture_dir, self.workdir, dirs_exist_ok=True)
        self._baseline_hashes = self._snapshot()
        return self

    def __exit__(self, *_: object) -> None:
        if self._tmpdir is not None:
            self._tmpdir.cleanup()
            self._tmpdir = None
            self.workdir = None

    def _snapshot(self) -> dict[str, str]:
        assert self.workdir is not None
        result: dict[str, str] = {}
        for p in sorted(self.workdir.rglob("*")):
            if p.is_file():
                rel = p.relative_to(self.workdir).as_posix()
                result[rel] = hashlib.sha256(p.read_bytes()).hexdigest()
        return result

    def diff(self) -> dict[str, list[str]]:
        """Return created, modified, and deleted relative paths since sandbox creation."""
        after = self._snapshot()
        before = self._baseline_hashes
        created = sorted(set(after) - set(before))
        deleted = sorted(set(before) - set(after))
        modified = sorted(k for k in set(before) & set(after) if before[k] != after[k])
        return {"created": created, "modified": modified, "deleted": deleted}
