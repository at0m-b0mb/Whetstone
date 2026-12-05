"""cheat/cheatsheets — community CLI cheatsheets. SHELL register, NEUTRAL side.

The cheat ecosystem (https://github.com/cheat/cheat) stores per-command
cheatsheets as plain-text files whose content is working shell invocations
with inline comments. Where tldr-pages gives intent-to-invocation pairs,
cheatsheets give the same commands with richer flag combinations and
real-world usage patterns — the kind of invocation an operator types from
muscle memory, not from a manual.

The repository is the community collection: 230+ files covering coreutils,
networking, package management, containers, and system administration.
Each file is named for the command it describes (``tar``, ``curl``,
``iptables``) and contains nothing but usage examples, so the register
assignment is clean — this is SHELL text, not prose about shell text.

**Licence.** CC0 1.0 Universal (public domain dedication). The repository's
``LICENSE`` file is the verbatim CC0 text.

Upstream: https://github.com/cheat/cheatsheets
"""

from __future__ import annotations

import json
import os
import shutil
import tarfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

from ..net import download
from ..source import Document, Register, Side, SourceError, SourceSpec, normalise

__all__ = ["SPEC"]

_REPO = "https://github.com/cheat/cheatsheets"
_TARBALL = (
    "https://codeload.github.com/cheat/cheatsheets"
    "/tar.gz/refs/heads/master"
)

_MARKER = ".fetched.json"
_MIN_FILES = 100
_MIN_CHARS = 80
_MAX_MEMBER_BYTES = 1 * 1024 * 1024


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
            raise SourceError(f"cheats: fetch failed: {exc}") from exc

        sheets_dir.mkdir(parents=True, exist_ok=True)
        with tarfile.open(archive, "r:gz") as tar:
            for member in tar:
                if not member.isfile():
                    continue
                if member.size > _MAX_MEMBER_BYTES:
                    continue
                parts = Path(member.name).parts
                if len(parts) < 2:
                    continue
                filename = parts[-1]
                # Skip hidden files, READMEs, and licence files
                if filename.startswith(".") or filename.upper().startswith("README"):
                    continue
                if filename.upper() in ("LICENSE", "LICENSE.txt", "LICENCE"):
                    # Copy licence into cache for verification
                    stream = tar.extractfile(member)
                    if stream is not None:
                        with stream, (cache_dir / "LICENSE").open("wb") as out:
                            shutil.copyfileobj(stream, out, 1 << 20)
                    continue
                # cheat/cheatsheets stores sheets as extensionless files at
                # the repo root (inside the tarball's top-level directory).
                # Only take files directly under the top-level dir.
                if len(parts) != 2:
                    continue
                if any(p in ("..", "") or os.path.isabs(p) for p in parts):
                    continue
                stream = tar.extractfile(member)
                if stream is None:
                    continue
                with stream, (sheets_dir / filename).open("wb") as out:
                    shutil.copyfileobj(stream, out, 1 << 20)
                written += 1
    finally:
        archive.unlink(missing_ok=True)

    if written < _MIN_FILES:
        raise SourceError(
            f"cheats: only {written} files found (expected >= {_MIN_FILES}). "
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


def _render(name: str, text: str) -> str:
    lines = [f"cheat: {name}", ""]
    for raw in text.splitlines():
        line = raw.rstrip()
        if not line:
            lines.append("")
        elif line.startswith("#"):
            # Comment lines — keep as context
            lines.append(line)
        else:
            # Command lines — keep flush
            lines.append(line)
    return normalise("\n".join(lines))


def _documents(path: Path) -> Iterator[Document]:
    sheets_dir = path / "sheets"
    root = sheets_dir if sheets_dir.is_dir() else path
    files = sorted(
        f for f in root.iterdir()
        if f.is_file() and not f.name.startswith(".")
        and f.name.upper() not in ("LICENSE", "README", "README.md")
    )
    if not files:
        raise SourceError(f"cheats: no sheet files under {root}")

    for file in files:
        try:
            raw = file.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        text = _render(file.name, raw)
        if len(text) < _MIN_CHARS:
            continue
        yield Document(
            text=text,
            source="cheats",
            register=Register.SHELL,
            side=Side.NEUTRAL,
            ident=file.name,
        )


SPEC = SourceSpec(
    name="cheats",
    license="CC0-1.0 (public domain; LICENSE copied into the cache)",
    url=_REPO,
    register=Register.SHELL,
    side=Side.NEUTRAL,
    fetch=_fetch,
    documents=_documents,
    expect_min_docs=150,
    notes=(
        "Community CLI cheatsheets: one file per command (tar, curl, "
        "iptables, etc.), each file is working shell invocations with "
        "inline comments. Richer flag combinations than tldr. CC0 "
        "licence removes all restrictions."
    ),
)
