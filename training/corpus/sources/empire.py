"""Empire — post-exploitation modules for Windows, Linux, and macOS.
SHELL register, RED side.

Empire (BC-SECURITY fork) is a post-exploitation framework with hundreds
of modules: PowerShell and Python agents, privilege escalation, lateral
movement, credential harvesting, persistence, collection, and C2. Each
module is a self-contained script with metadata (name, description,
author, technique ID, options) and an implementation. The modules are
the scripts an operator selects and configures during post-exploitation,
and their command payloads are what defenders detect.

**What goes into the corpus: the module scripts, stager templates, and
listener configs from ``empire/server/modules/`` and related directories.**
Empire's repo is large (~157 MB) and mostly Python framework code. The
training-relevant content is:
- ``empire/server/modules/powershell/`` — PowerShell post-exploitation modules
- ``empire/server/modules/python/`` — Python post-exploitation modules
- ``empire/server/modules/csharp/`` — C# modules
- ``empire/server/stagers/`` — payload generation templates

**Granularity: one document per module file.** Each module targets a specific
technique (Mimikatz, Kerberoast, token manipulation, service abuse, etc.)
and is self-contained.

**Processing: framework boilerplate is STRIPPED.** Each module inherits from
a base class and has a constructor that sets metadata fields. The class
inheritance and ``__init__`` boilerplate is framework machinery. The valuable
content is:
1. The ``info`` dict with name, description, author, and ATT&CK technique
2. The ``options`` dict with parameter definitions
3. The ``generate()`` method that produces the actual payload script

**Processing: the ``generate()`` output is what matters.** This is the
PowerShell/Python code the agent actually executes on the target. It
contains the Windows API calls, registry operations, service manipulation,
and credential extraction that the model must learn to both produce and
detect.

**Licence.** BSD-3-Clause (BC-SECURITY/Empire; ``LICENSE`` copied into cache).

Upstream: https://github.com/BC-SECURITY/Empire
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

_REPO = "https://github.com/BC-SECURITY/Empire"
_TARBALL = (
    "https://codeload.github.com/BC-SECURITY/Empire"
    "/tar.gz/refs/heads/main"
)

_MARKER = ".fetched.json"
_MAX_MEMBER_BYTES = 16 * 1024 * 1024
_MIN_FILES = 100
_MIN_CHARS = 300

_MODULE_MEMBER = re.compile(
    r"^[^/]+/empire/server/modules/"
    r"((?:powershell|python|csharp)/.*\.(?:py|yaml))$"
)
_STAGER_MEMBER = re.compile(
    r"^[^/]+/empire/server/stagers/"
    r"(.*\.py)$"
)
_LISTENER_MEMBER = re.compile(
    r"^[^/]+/empire/server/listeners/"
    r"(.*\.py)$"
)
_LICENSE_MEMBER = re.compile(r"^[^/]+/LICENSE$")

_BASE64_LINE = re.compile(r"^[A-Za-z0-9+/=]{200,}$")
_BASE64_STRING = re.compile(r"""(['"])[A-Za-z0-9+/=]{500,}\1""")


def _strip_binary_blobs(text: str) -> str:
    lines = text.split("\n")
    result: list[str] = []
    in_blob = False
    blob_count = 0

    for line in lines:
        stripped = line.strip()

        if _BASE64_LINE.match(stripped):
            if not in_blob:
                in_blob = True
                blob_count = 0
            blob_count += 1
            continue

        if in_blob:
            if blob_count > 3:
                result.append(
                    f"# <{blob_count} lines of encoded payload removed>"
                )
            in_blob = False
            blob_count = 0

        m = _BASE64_STRING.search(line)
        if m and len(m.group(0)) > 500:
            before = line[:m.start()]
            after = line[m.end():]
            result.append(f"{before}'<encoded payload removed>'{after}")
            continue

        result.append(line)

    if in_blob and blob_count > 3:
        result.append(f"# <{blob_count} lines of encoded payload removed>")

    return "\n".join(result)


def _clean_blank_runs(text: str) -> str:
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
    return "\n".join(result)


def _module_label(rel_path: str) -> str:
    parts = rel_path.rsplit(".", 1)[0].split("/")
    return "/".join(parts)


def _fetch(cache_dir: Path) -> Path:
    cache_dir.mkdir(parents=True, exist_ok=True)
    marker = cache_dir / _MARKER
    modules_dir = cache_dir / "modules"

    if marker.is_file() and modules_dir.is_dir():
        return cache_dir

    archive = cache_dir / ".download.tar.gz"
    written = 0
    try:
        try:
            net.download(_TARBALL, archive, timeout=300)
        except net.NetworkError as exc:
            raise SourceError(f"empire: {exc}") from exc

        modules_dir.mkdir(parents=True, exist_ok=True)
        stagers_dir = cache_dir / "stagers"
        stagers_dir.mkdir(parents=True, exist_ok=True)
        listeners_dir = cache_dir / "listeners"
        listeners_dir.mkdir(parents=True, exist_ok=True)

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

                    match = _MODULE_MEMBER.match(member.name)
                    if match is not None:
                        rel = match.group(1)
                        dest = modules_dir / rel
                        dest.parent.mkdir(parents=True, exist_ok=True)
                        stream = tar.extractfile(member)
                        if stream is None:
                            continue
                        with stream, dest.open("wb") as out:
                            shutil.copyfileobj(stream, out, 1 << 20)
                        written += 1
                        continue

                    match = _STAGER_MEMBER.match(member.name)
                    if match is not None:
                        rel = match.group(1)
                        dest = stagers_dir / rel
                        dest.parent.mkdir(parents=True, exist_ok=True)
                        stream = tar.extractfile(member)
                        if stream is None:
                            continue
                        with stream, dest.open("wb") as out:
                            shutil.copyfileobj(stream, out, 1 << 20)
                        written += 1
                        continue

                    match = _LISTENER_MEMBER.match(member.name)
                    if match is not None:
                        rel = match.group(1)
                        dest = listeners_dir / rel
                        dest.parent.mkdir(parents=True, exist_ok=True)
                        stream = tar.extractfile(member)
                        if stream is None:
                            continue
                        with stream, dest.open("wb") as out:
                            shutil.copyfileobj(stream, out, 1 << 20)
                        written += 1

        except tarfile.TarError as exc:
            raise SourceError(f"empire: malformed tarball: {exc}") from exc
    finally:
        archive.unlink(missing_ok=True)

    if written < _MIN_FILES:
        raise SourceError(
            f"empire: only {written} module/stager/listener files found "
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
                "files_extracted": written,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    return cache_dir


def _documents(path: Path) -> Iterator[Document]:
    for subdir_name in ("modules", "stagers", "listeners"):
        subdir = path / subdir_name
        if not subdir.is_dir():
            continue

        files = sorted(subdir.glob("**/*.py")) + sorted(subdir.glob("**/*.yaml"))

        for f in files:
            if f.name == "__init__.py":
                continue

            try:
                raw = f.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue

            text = _strip_binary_blobs(raw)
            text = _clean_blank_runs(text)

            rel = f.relative_to(path)
            label = _module_label(str(rel))

            header = f"# Empire: {label}\n\n"
            text = normalise(header + text)

            if len(text) < _MIN_CHARS:
                continue

            yield Document(
                text=text,
                source="empire",
                register=Register.SHELL,
                side=Side.RED,
                ident=str(rel),
            )


SPEC = SourceSpec(
    name="empire",
    license="BSD-3-Clause (BC-SECURITY/Empire; LICENSE copied into cache)",
    url=_REPO,
    register=Register.SHELL,
    side=Side.RED,
    fetch=_fetch,
    documents=_documents,
    expect_min_docs=100,
    notes=(
        "Post-exploitation modules from BC-SECURITY Empire: PowerShell, "
        "Python, and C# modules for privilege escalation, lateral movement, "
        "credential harvesting (Mimikatz, Kerberoast, token manipulation), "
        "persistence, collection, and C2. Stager templates and listener "
        "configs included. Encoded payloads stripped. Module metadata "
        "(ATT&CK technique IDs, options, descriptions) and generate() "
        "implementations preserved."
    ),
)
