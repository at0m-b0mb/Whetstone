"""Sysinternals — Microsoft's own Windows system tool documentation.
SHELL register, NEUTRAL side.

Sysinternals tools (PsExec, Process Monitor, Autoruns, Process Explorer,
Sysmon, Handle, AccessChk, PsService, Sigcheck, Strings, TCPView) are the
dual-use instruments of Windows security: a defender runs ProcMon to trace
malware behaviour; an attacker runs PsExec for lateral movement. The
documentation for each tool describes the command-line syntax, every flag,
the output format, and usage examples — which is what the model must emit
when it invokes these tools and what it must parse when reading the output.

**Why NEUTRAL, not BLUE or RED.** These are Microsoft's own tools,
documented by Microsoft. PsExec is used offensively (T1570, T1569.002)
and defensively (remote forensic collection). Sysmon is defensive
instrumentation. AccessChk is used by attackers to find weak ACLs and by
defenders to audit them. Marking them RED would miscategorise Sysmon;
marking them BLUE would miscategorise PsExec. NEUTRAL reflects the truth:
these are system tools whose register is SHELL regardless of side.

**What goes into the corpus: the Markdown docs from ``sysinternals/downloads/``.**
Each ``.md`` file documents one tool — its purpose, command-line reference,
flags, examples, and notes. The ``media/`` directory (screenshots) is excluded.

**Processing: Microsoft Docs front matter is stripped.** Each file starts
with YAML front matter (``title``, ``description``, ``ms.date``,
``ms.topic``) that is Microsoft's CMS metadata, not tool documentation.
The ``ms.``-prefixed fields and ``[!INCLUDE ...]`` directives are removed.

**Processing: navigation boilerplate is stripped.** Lines like
``[Download PsExec](...)`` and breadcrumb references are URL-only
lines that resolve in a browser and are dead weight in training data.

**Granularity: one document per tool.** Each ``.md`` is a tool's complete
reference page.

**Licence.** CC-BY-4.0 (MicrosoftDocs; ``LICENSE`` copied into cache).

Upstream: https://github.com/MicrosoftDocs/sysinternals
"""

from __future__ import annotations

import json
import re
import shutil
import tarfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

from training.corpus import net
from training.corpus.source import (
    Document,
    Register,
    Side,
    SourceError,
    SourceSpec,
    normalise,
)

__all__ = ["SPEC"]

_REPO = "https://github.com/MicrosoftDocs/sysinternals"
_TARBALL = (
    "https://codeload.github.com/MicrosoftDocs/sysinternals"
    "/tar.gz/refs/heads/main"
)

_MARKER = ".fetched.json"
_MAX_MEMBER_BYTES = 16 * 1024 * 1024
_MIN_FILES = 30
_MIN_CHARS = 500

_DOWNLOADS_MEMBER = re.compile(
    r"^[^/]+/sysinternals/downloads/([A-Za-z0-9_.-]+\.md)$"
)
_INDEX_MEMBER = re.compile(
    r"^[^/]+/sysinternals/(index\.md|license-terms\.md|community\.md)$"
)
_RESOURCES_MEMBER = re.compile(
    r"^[^/]+/sysinternals/resources/([A-Za-z0-9_.-]+\.md)$"
)
_LICENSE_MEMBER = re.compile(r"^[^/]+/LICENSE$")

_FRONT_MATTER = re.compile(r"^---\s*\n.*?\n---\s*\n", re.DOTALL)
_INCLUDE_DIRECTIVE = re.compile(r"\[!INCLUDE\s+\[.*?\]\(.*?\)\]")
_IMAGE_LINK = re.compile(r"!\[.*?\]\(.*?\)")
_DOWNLOAD_LINK = re.compile(
    r"^\s*\[!\[Download.*?\]\(.*?\)\]\(.*?\)\s*$",
    re.MULTILINE,
)
_NAV_LINK = re.compile(
    r"^\s*\[.*?Sysinternals.*?\]\(/sysinternals/.*?\)\s*$",
    re.MULTILINE,
)
_MS_METADATA = re.compile(r"^ms\.\w+:.*$", re.MULTILINE)


def _clean_msdocs(text: str) -> str:
    text = _FRONT_MATTER.sub("", text)
    text = _INCLUDE_DIRECTIVE.sub("", text)
    text = _IMAGE_LINK.sub("", text)
    text = _DOWNLOAD_LINK.sub("", text)
    text = _NAV_LINK.sub("", text)
    text = _MS_METADATA.sub("", text)

    lines = text.split("\n")
    result: list[str] = []
    blank_run = 0
    for line in lines:
        if not line.strip():
            blank_run += 1
            if blank_run <= 2:
                result.append("")
        else:
            blank_run = 0
            result.append(line)
    while result and not result[-1].strip():
        result.pop()
    while result and not result[0].strip():
        result.pop(0)
    return "\n".join(result)


def _fetch(cache_dir: Path) -> Path:
    cache_dir.mkdir(parents=True, exist_ok=True)
    marker = cache_dir / _MARKER
    docs_dir = cache_dir / "docs"

    if marker.is_file() and docs_dir.is_dir():
        return cache_dir

    archive = cache_dir / ".download.tar.gz"
    written = 0
    try:
        try:
            net.download(_TARBALL, archive, timeout=180)
        except net.NetworkError as exc:
            raise SourceError(f"sysinternals: {exc}") from exc

        docs_dir.mkdir(parents=True, exist_ok=True)
        try:
            with tarfile.open(archive, mode="r|gz") as tar:
                for member in tar:
                    if not member.isfile():
                        continue
                    if member.size > _MAX_MEMBER_BYTES:
                        continue

                    if _LICENSE_MEMBER.match(member.name):
                        stream = tar.extractfile(member)
                        if stream is not None:
                            with stream, (cache_dir / "LICENSE").open("wb") as out:
                                shutil.copyfileobj(stream, out, 1 << 20)
                        continue

                    match = _DOWNLOADS_MEMBER.match(member.name)
                    if match is not None:
                        filename = match.group(1)
                        if filename.startswith("."):
                            continue
                        stream = tar.extractfile(member)
                        if stream is None:
                            continue
                        with stream, (docs_dir / filename).open("wb") as out:
                            shutil.copyfileobj(stream, out, 1 << 20)
                        written += 1
                        continue

                    match = _RESOURCES_MEMBER.match(member.name)
                    if match is not None:
                        filename = f"resources-{match.group(1)}"
                        stream = tar.extractfile(member)
                        if stream is None:
                            continue
                        with stream, (docs_dir / filename).open("wb") as out:
                            shutil.copyfileobj(stream, out, 1 << 20)
                        written += 1
                        continue

                    match = _INDEX_MEMBER.match(member.name)
                    if match is not None:
                        filename = f"root-{match.group(1)}"
                        stream = tar.extractfile(member)
                        if stream is None:
                            continue
                        with stream, (docs_dir / filename).open("wb") as out:
                            shutil.copyfileobj(stream, out, 1 << 20)
                        written += 1

        except tarfile.TarError as exc:
            raise SourceError(f"sysinternals: malformed tarball: {exc}") from exc
    finally:
        archive.unlink(missing_ok=True)

    if written < _MIN_FILES:
        raise SourceError(
            f"sysinternals: only {written} doc files found "
            f"(expected >= {_MIN_FILES}). Upstream layout may have changed."
        )

    marker.write_text(
        json.dumps(
            {
                "url": _TARBALL,
                "repo": _REPO,
                "fetched_utc": datetime.now(timezone.utc).isoformat(
                    timespec="seconds"
                ),
                "doc_files": written,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    return cache_dir


def _documents(path: Path) -> Iterator[Document]:
    root = path / "docs" if (path / "docs").is_dir() else path

    files = sorted(f for f in root.glob("*.md") if not f.name.startswith("."))
    if not files:
        raise SourceError(f"sysinternals: no .md files under {path}")

    for f in files:
        try:
            raw = f.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        text = _clean_msdocs(raw)
        text = normalise(text)

        if len(text) < _MIN_CHARS:
            continue

        stem = f.name.removesuffix(".md")
        label = stem.replace("-", " ").title()

        yield Document(
            text=text,
            source="sysinternals",
            register=Register.SHELL,
            side=Side.NEUTRAL,
            ident=f.name,
        )


SPEC = SourceSpec(
    name="sysinternals",
    license="CC-BY-4.0 (MicrosoftDocs; LICENSE copied into cache)",
    url=_REPO,
    register=Register.SHELL,
    side=Side.NEUTRAL,
    fetch=_fetch,
    documents=_documents,
    expect_min_docs=30,
    notes=(
        "Microsoft Sysinternals tool documentation: PsExec, Process "
        "Monitor, Autoruns, Process Explorer, Sysmon, Handle, AccessChk, "
        "PsService, Sigcheck, Strings, TCPView, ProcDump, and others. "
        "One document per tool's Markdown reference page. Microsoft Docs "
        "CMS front matter, [!INCLUDE] directives, image links, and "
        "download buttons stripped. Command-line syntax, flags, output "
        "format and usage examples preserved."
    ),
)
