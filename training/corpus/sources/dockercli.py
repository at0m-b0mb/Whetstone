"""Docker CLI reference documentation. SHELL register, NEUTRAL side.

Docker is the most widely deployed container runtime, and the Docker CLI
reference is dense with command invocations, flag tables, and working
examples. The documentation lives in docker/docs (formerly docker/docker.github.io)
and each subcommand page is a self-contained reference.

This adapter fetches the CLI reference pages under ``content/reference/cli/docker/``
(the directory structure used since the docs redesign). Each page yields one
document — a complete subcommand reference with its synopsis, flags, and
examples.

**Licence.** Apache-2.0. Declared in the repository's ``LICENSE`` file.

Upstream: https://github.com/docker/docs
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

_REPO = "https://github.com/docker/cli"
_TARBALL = (
    "https://codeload.github.com/docker/cli"
    "/tar.gz/refs/heads/master"
)

_MARKER = ".fetched.json"
_MIN_FILES = 30
_MIN_CHARS = 200
_MAX_MEMBER_BYTES = 2 * 1024 * 1024

_CLI_PREFIXES = [
    "docs/reference/commandline/",
    "cmd/docker-trust/docs/reference/",
    "docs/reference/",
]

_FRONTMATTER = re.compile(r"\A---\s*\n.*?\n---\s*\n", re.DOTALL)


def _is_cli_doc(member_name: str) -> bool:
    parts = Path(member_name).parts
    if len(parts) < 2:
        return False
    relative = "/".join(parts[1:])
    for prefix in _CLI_PREFIXES:
        if relative.startswith(prefix):
            return True
    return False


def _fetch(cache_dir: Path) -> Path:
    cache_dir.mkdir(parents=True, exist_ok=True)
    docs_dir = cache_dir / "docker"
    marker = cache_dir / _MARKER
    if marker.is_file() and docs_dir.is_dir() and any(docs_dir.iterdir()):
        return cache_dir

    archive = cache_dir / ".download.tar.gz"
    written = 0
    try:
        try:
            download(_TARBALL, archive, timeout=300)
        except Exception as exc:
            raise SourceError(f"dockercli: fetch failed: {exc}") from exc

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

                if not _is_cli_doc(member.name):
                    continue

                filename = parts[-1]
                if filename.startswith(".") or filename.startswith("_"):
                    continue

                stream = tar.extractfile(member)
                if stream is None:
                    continue
                # Use the full relative path as a flat filename to avoid
                # collisions from nested directories
                flat_name = "--".join(parts[1:])
                target = docs_dir / flat_name
                with stream, target.open("wb") as out:
                    shutil.copyfileobj(stream, out, 1 << 20)
                written += 1
    finally:
        archive.unlink(missing_ok=True)

    if written < _MIN_FILES:
        raise SourceError(
            f"dockercli: only {written} CLI docs found "
            f"(expected >= {_MIN_FILES}). "
            "The upstream path may have changed."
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
    # Clean up the flat filename to get a readable name
    name = stem.replace("--", "/").replace("content/", "")
    lines = [f"docker cli: {name}", ""]
    for raw in text.splitlines():
        lines.append(raw.rstrip())
    return normalise("\n".join(lines))


def _documents(path: Path) -> Iterator[Document]:
    docs_dir = path / "docker"
    root = docs_dir if docs_dir.is_dir() else path
    files = sorted(
        f for f in root.glob("*.md")
        if not f.name.startswith(".")
    )
    if not files:
        raise SourceError(f"dockercli: no .md files under {root}")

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
            source="dockercli",
            register=Register.SHELL,
            side=Side.NEUTRAL,
            ident=file.stem,
        )


SPEC = SourceSpec(
    name="dockercli",
    license="Apache-2.0 (docker/cli; LICENSE copied into the cache)",
    url=_REPO,
    register=Register.SHELL,
    side=Side.NEUTRAL,
    fetch=_fetch,
    documents=_documents,
    expect_min_docs=30,
    notes=(
        "Docker CLI reference pages: one document per subcommand, covering "
        "synopsis, flags, examples, and output formats. The most widely "
        "deployed container runtime. Apache-2.0 licence."
    ),
)
