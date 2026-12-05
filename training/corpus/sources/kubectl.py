"""LeCoupa/awesome-cheatsheets — curated developer cheatsheets. SHELL register, NEUTRAL side.

This repository contains high-density cheatsheets written as heavily
commented shell scripts (``.sh``) and Markdown files. Each file covers one
tool or language with inline examples and explanations. The shell scripts
(``tools/``, ``databases/``, ``languages/bash.sh``) are particularly
valuable because they are *executable documentation* — the commands and
their comments are the same text the model must learn to produce.

The collection is small (~30 files) but every file is dense: a typical
``.sh`` cheatsheet is 5-10 KB of pure command-line examples. Combined with
the ``cheat/cheatsheets`` and ``devhints`` adapters, this fills a different
niche: tool-specific deep-dives rather than breadth.

**Licence.** MIT. Declared in the repository's ``LICENSE`` file.

Upstream: https://github.com/LeCoupa/awesome-cheatsheets
"""

from __future__ import annotations

import json
import os
import re
import shutil
import tarfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

from ..net import download
from ..source import Document, Register, Side, SourceError, SourceSpec, normalise

__all__ = ["SPEC"]

_REPO = "https://github.com/LeCoupa/awesome-cheatsheets"
_TARBALL = (
    "https://codeload.github.com/LeCoupa/awesome-cheatsheets"
    "/tar.gz/refs/heads/master"
)

_MARKER = ".fetched.json"
_MIN_FILES = 10
_MIN_CHARS = 200
_MAX_MEMBER_BYTES = 1 * 1024 * 1024

# Directories within the repo that contain shell-relevant content
_SHELL_DIRS = {"tools", "databases", "languages"}
_SHELL_EXTS = {".sh", ".bash", ".md"}

# Skip files that are purely about GUI or non-shell topics
_SKIP_STEMS = {
    "emmet", "sublime_text", "vscode", "code_review",
    "firebase_cli",
}

_FRONTMATTER = re.compile(r"\A---\s*\n.*?\n---\s*\n", re.DOTALL)


def _is_shell_relevant(member_name: str) -> bool:
    parts = Path(member_name).parts
    if len(parts) < 3:
        return False
    subdir = parts[1]
    filename = parts[-1]
    stem = Path(filename).stem.lower()
    ext = Path(filename).suffix.lower()

    if subdir not in _SHELL_DIRS:
        return False
    if ext not in _SHELL_EXTS:
        return False
    if stem in _SKIP_STEMS:
        return False
    return True


def _fetch(cache_dir: Path) -> Path:
    cache_dir.mkdir(parents=True, exist_ok=True)
    sheets_dir = cache_dir / "sheets"
    marker = cache_dir / _MARKER
    if marker.is_file() and sheets_dir.is_dir() and any(sheets_dir.iterdir()):
        return cache_dir

    archive = cache_dir / ".download.tar.gz"
    written = 0
    try:
        try:
            download(_TARBALL, archive, timeout=120)
        except Exception as exc:
            raise SourceError(f"awesomecheats: fetch failed: {exc}") from exc

        sheets_dir.mkdir(parents=True, exist_ok=True)
        with tarfile.open(archive, "r:gz") as tar:
            for member in tar:
                if not member.isfile():
                    continue
                if member.size > _MAX_MEMBER_BYTES:
                    continue
                parts = Path(member.name).parts
                if any(p in ("..", "") or os.path.isabs(p) for p in parts):
                    continue

                if parts[-1].upper().startswith("LICENSE"):
                    stream = tar.extractfile(member)
                    if stream is not None:
                        with stream, (cache_dir / "LICENSE").open("wb") as out:
                            shutil.copyfileobj(stream, out, 1 << 20)
                    continue

                if not _is_shell_relevant(member.name):
                    continue

                filename = parts[-1]
                if filename.startswith("."):
                    continue

                stream = tar.extractfile(member)
                if stream is None:
                    continue
                # Prefix with subdir to avoid collisions
                subdir = parts[1]
                target = sheets_dir / f"{subdir}_{filename}"
                with stream, target.open("wb") as out:
                    shutil.copyfileobj(stream, out, 1 << 20)
                written += 1
    finally:
        archive.unlink(missing_ok=True)

    if written < _MIN_FILES:
        raise SourceError(
            f"awesomecheats: only {written} shell-relevant files found "
            f"(expected >= {_MIN_FILES})."
        )

    marker.write_text(
        json.dumps(
            {
                "url": _TARBALL,
                "repo": _REPO,
                "fetched_utc": datetime.now(timezone.utc).isoformat(
                    timespec="seconds"
                ),
                "files": written,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    return cache_dir


def _render(stem: str, text: str) -> str:
    text = _FRONTMATTER.sub("", text)
    name = stem.removeprefix("tools_").removeprefix("databases_").removeprefix("languages_")
    lines = [f"awesome-cheatsheet: {name}", ""]
    for raw in text.splitlines():
        lines.append(raw.rstrip())
    return normalise("\n".join(lines))


def _documents(path: Path) -> Iterator[Document]:
    sheets_dir = path / "sheets"
    root = sheets_dir if sheets_dir.is_dir() else path
    files = sorted(
        f for f in root.iterdir()
        if f.is_file() and not f.name.startswith(".")
    )
    if not files:
        raise SourceError(f"awesomecheats: no files under {root}")

    for file in files:
        try:
            raw = file.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        text = _render(file.stem, raw)
        if len(text) < _MIN_CHARS:
            continue
        yield Document(
            text=text,
            source="awesomecheats",
            register=Register.SHELL,
            side=Side.NEUTRAL,
            ident=file.stem,
        )


SPEC = SourceSpec(
    name="awesomecheats",
    license="MIT (LeCoupa/awesome-cheatsheets; LICENSE copied into the cache)",
    url=_REPO,
    register=Register.SHELL,
    side=Side.NEUTRAL,
    fetch=_fetch,
    documents=_documents,
    expect_min_docs=10,
    notes=(
        "Dense developer cheatsheets: heavily commented shell scripts "
        "covering bash, curl, docker, git, nginx, databases, AWS, etc. "
        "Each file is executable documentation — commands with inline "
        "explanations. MIT licence."
    ),
)
