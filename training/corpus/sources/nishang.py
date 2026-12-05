"""Nishang — offensive PowerShell across 16 attack categories.
SHELL register, RED side.

Nishang covers the PowerShell attack surface that PowerSploit does not: active
directory attacks, web shells (Antak), backdoors with DNS/ICMP/TCP exfiltration
channels, client-side attacks (HTA, CHM, macro generation), MITM, pivoting,
scanning, and a full set of utility scripts for encoding, compression, and
payload generation. Where PowerSploit focuses on post-exploitation modules with
deep implementations, Nishang provides breadth — 16 categories of scripts that
each demonstrate a different attack vector.

**What goes into the corpus: every .ps1 and .psm1 file from every category.**
Each script is a standalone PowerShell tool with comment-based help
documenting its purpose, parameters, and usage examples.

**Granularity: one document per script.** Each script is a self-contained
attack tool.

**Processing: same as PowerSploit — base64 PE payloads stripped, blank runs
collapsed, comment-based help preserved.** Some Nishang scripts embed
shellcode or encoded payloads; these are stripped while preserving the
PowerShell invocation wrapper that demonstrates the technique.

**Category mapping (from directory names):**
- ActiveDirectory — AD enumeration and exploitation
- Antak-WebShell — IIS web shell with PowerShell command execution
- Backdoors — TCP/UDP/DNS/ICMP reverse shells and persistent access
- Bypass — AMSI, execution policy, and UAC bypasses
- Client — HTA, CHM, macro, and shortcut-based payloads
- Escalation — privilege escalation techniques
- Execution — download-and-execute, cradles, PSv2 downgrade
- Gather — credential harvesting, keylogging, screenshot
- MITM — man-in-the-middle attacks
- Misc — miscellaneous utilities
- Pivot — network pivoting and port forwarding
- Prasadhak — web application testing
- Scan — network and port scanning
- Shells — PowerShell reverse and bind shells
- Utility — encoding, compression, payload helpers
- powerpreter — all-in-one post-exploitation module

**Licence.** GPL-3.0 (Nishang project; ``LICENSE`` copied into cache).

Upstream: https://github.com/samratashok/nishang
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

_REPO = "https://github.com/samratashok/nishang"
_TARBALL = (
    "https://codeload.github.com/samratashok/nishang"
    "/tar.gz/refs/heads/master"
)

_MARKER = ".fetched.json"
_MAX_MEMBER_BYTES = 16 * 1024 * 1024
_MIN_FILES = 30
_MIN_CHARS = 300

_SKIP_DIRS: frozenset[str] = frozenset({
    ".github",
})

_SCRIPT_MEMBER = re.compile(
    r"^[^/]+/"
    r"([^/]+)/"       # category directory
    r"(.+\.ps(?:1|m1))$"
)
_LICENSE_MEMBER = re.compile(r"^[^/]+/LICENSE$")
_README_MEMBER = re.compile(r"^[^/]+/README\.md$")

_BASE64_LINE = re.compile(r"^[A-Za-z0-9+/=]{200,}$")
_BASE64_STRING = re.compile(r"""(['"])[A-Za-z0-9+/=]{500,}\1""")
_SHELLCODE_BYTES = re.compile(r"0x[0-9a-fA-F]{2}(?:,\s*0x[0-9a-fA-F]{2}){50,}")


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

        m = _SHELLCODE_BYTES.search(line)
        if m and len(m.group(0)) > 300:
            before = line[:m.start()]
            after = line[m.end():]
            result.append(f"{before}<shellcode bytes removed>{after}")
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


def _fetch(cache_dir: Path) -> Path:
    cache_dir.mkdir(parents=True, exist_ok=True)
    marker = cache_dir / _MARKER
    scripts_dir = cache_dir / "scripts"

    if marker.is_file() and scripts_dir.is_dir():
        return cache_dir

    archive = cache_dir / ".download.tar.gz"
    written = 0
    try:
        try:
            net.download(_TARBALL, archive, timeout=180)
        except net.NetworkError as exc:
            raise SourceError(f"nishang: {exc}") from exc

        scripts_dir.mkdir(parents=True, exist_ok=True)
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

                    if _README_MEMBER.match(member.name):
                        stream = tar.extractfile(member)
                        if stream is not None:
                            with stream, (cache_dir / "README.md").open("wb") as out:
                                shutil.copyfileobj(stream, out, 1 << 20)
                        continue

                    match = _SCRIPT_MEMBER.match(member.name)
                    if match is None:
                        continue

                    category = match.group(1)
                    if category in _SKIP_DIRS:
                        continue

                    rel_path = match.group(2)
                    dest = scripts_dir / category
                    file_dest = dest / rel_path
                    file_dest.parent.mkdir(parents=True, exist_ok=True)

                    stream = tar.extractfile(member)
                    if stream is None:
                        continue
                    with stream, file_dest.open("wb") as out:
                        shutil.copyfileobj(stream, out, 1 << 20)
                    written += 1

        except tarfile.TarError as exc:
            raise SourceError(f"nishang: malformed tarball: {exc}") from exc
    finally:
        archive.unlink(missing_ok=True)

    if written < _MIN_FILES:
        raise SourceError(
            f"nishang: only {written} script files found "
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
                "scripts_extracted": written,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    return cache_dir


def _documents(path: Path) -> Iterator[Document]:
    root = path / "scripts" if (path / "scripts").is_dir() else path

    readme = path / "README.md"
    if readme.is_file():
        try:
            raw = readme.read_text(encoding="utf-8")
            text = normalise(raw)
            if len(text) >= 300:
                yield Document(
                    text=text,
                    source="nishang",
                    register=Register.SHELL,
                    side=Side.RED,
                    ident="readme",
                )
        except (OSError, UnicodeDecodeError):
            pass

    files = sorted(root.glob("**/*.ps1")) + sorted(root.glob("**/*.psm1"))
    if not files:
        raise SourceError(f"nishang: no .ps1/.psm1 files under {path}")

    for f in files:
        try:
            raw = f.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        text = _strip_binary_blobs(raw)
        text = _clean_blank_runs(text)

        rel = f.relative_to(root)
        category = rel.parts[0] if len(rel.parts) > 1 else "root"
        stem = f.name.rsplit(".", 1)[0]
        label = f"{category}/{stem}"

        header = f"# Nishang: {label}\n\n"
        text = normalise(header + text)

        if len(text) < _MIN_CHARS:
            continue

        yield Document(
            text=text,
            source="nishang",
            register=Register.SHELL,
            side=Side.RED,
            ident=str(rel),
        )


SPEC = SourceSpec(
    name="nishang",
    license="GPL-3.0 (Nishang project; LICENSE copied into cache)",
    url=_REPO,
    register=Register.SHELL,
    side=Side.RED,
    fetch=_fetch,
    documents=_documents,
    expect_min_docs=30,
    notes=(
        "Offensive PowerShell scripts from Nishang across 16 categories: "
        "ActiveDirectory, Antak-WebShell, Backdoors, Bypass (AMSI/UAC), "
        "Client (HTA/CHM/macro), Escalation, Execution, Gather "
        "(keylog/screenshot/creds), MITM, Pivot, Scan, Shells, Utility, "
        "and powerpreter. Encoded payloads and shellcode bytes stripped. "
        "Comment-based help preserved."
    ),
)
