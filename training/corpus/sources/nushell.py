"""Nushell command reference — a modern structured shell. SHELL register, NEUTRAL side.

Nushell treats every pipeline as a stream of structured data (tables, records,
lists) rather than untyped text. Its command set overlaps traditional shells
only partially: ``ls`` returns a table, ``where`` filters it, ``get`` extracts
a column. This is a fundamentally different surface form from bash and
PowerShell, and including it teaches the model that "shell" means more than
one syntax.

The Nushell repository contains its own command reference as embedded
documentation that can be extracted from the source tree. Each command has
a name, usage description, signature, flags, examples, and category. The
book/website repository (nushell/nushell.github.io) contains the generated
command reference pages under ``commands/docs/``.

**Licence.** MIT. The repository's ``LICENSE`` file declares MIT.

Upstream: https://github.com/nushell/nushell.github.io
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

_REPO = "https://github.com/nushell/nushell.github.io"
_TARBALL = (
    "https://codeload.github.com/nushell/nushell.github.io"
    "/tar.gz/refs/heads/main"
)

_MARKER = ".fetched.json"
_MIN_FILES = 100
_MIN_CHARS = 150
_MAX_MEMBER_BYTES = 1 * 1024 * 1024

_COMMANDS_PREFIX = "commands/docs/"
_BOOK_PREFIX = "book/"

_FRONTMATTER = re.compile(r"\A---\s*\n.*?\n---\s*\n", re.DOTALL)


def _is_relevant(member_name: str) -> bool:
    parts = Path(member_name).parts
    if len(parts) < 2:
        return False
    relative = "/".join(parts[1:])
    return relative.startswith(_COMMANDS_PREFIX) or relative.startswith(_BOOK_PREFIX)


def _fetch(cache_dir: Path) -> Path:
    cache_dir.mkdir(parents=True, exist_ok=True)
    docs_dir = cache_dir / "nushell"
    marker = cache_dir / _MARKER
    if marker.is_file() and docs_dir.is_dir() and any(docs_dir.iterdir()):
        return cache_dir

    archive = cache_dir / ".download.tar.gz"
    written = 0
    try:
        try:
            download(_TARBALL, archive, timeout=300)
        except Exception as exc:
            raise SourceError(f"nushell: fetch failed: {exc}") from exc

        docs_dir.mkdir(parents=True, exist_ok=True)
        with tarfile.open(archive, "r:gz") as tar:
            for member in tar:
                if not member.isfile():
                    continue
                if member.size > _MAX_MEMBER_BYTES:
                    continue
                if not member.name.endswith(".md"):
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

                if not _is_relevant(member.name):
                    continue

                filename = parts[-1]
                if filename.startswith(".") or filename.startswith("_"):
                    continue

                stream = tar.extractfile(member)
                if stream is None:
                    continue
                # Prefix with subdirectory to avoid collisions
                relative = "/".join(parts[1:])
                if relative.startswith(_COMMANDS_PREFIX):
                    prefix = "cmd_"
                else:
                    prefix = "book_"
                target = docs_dir / f"{prefix}{filename}"
                with stream, target.open("wb") as out:
                    shutil.copyfileobj(stream, out, 1 << 20)
                written += 1
    finally:
        archive.unlink(missing_ok=True)

    if written < _MIN_FILES:
        raise SourceError(
            f"nushell: only {written} docs found (expected >= {_MIN_FILES}). "
            "The upstream layout may have changed."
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
    name = stem.removeprefix("cmd_").removeprefix("book_")
    lines = [f"nushell: {name}", ""]
    for raw in text.splitlines():
        lines.append(raw.rstrip())
    return normalise("\n".join(lines))


def _documents(path: Path) -> Iterator[Document]:
    docs_dir = path / "nushell"
    root = docs_dir if docs_dir.is_dir() else path
    files = sorted(
        f for f in root.glob("*.md")
        if not f.name.startswith(".")
    )
    if not files:
        raise SourceError(f"nushell: no .md files under {root}")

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
            source="nushell",
            register=Register.SHELL,
            side=Side.NEUTRAL,
            ident=file.stem,
        )


SPEC = SourceSpec(
    name="nushell",
    license="MIT (nushell/nushell.github.io; LICENSE copied into the cache)",
    url=_REPO,
    register=Register.SHELL,
    side=Side.NEUTRAL,
    fetch=_fetch,
    documents=_documents,
    expect_min_docs=100,
    notes=(
        "Nushell command reference and book: a modern structured shell where "
        "pipelines carry typed data (tables, records) instead of text. "
        "Teaches the model that 'shell' spans more than bash/PowerShell. "
        "MIT licence."
    ),
)
