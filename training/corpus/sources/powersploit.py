"""PowerSploit — offensive PowerShell for privilege escalation, persistence,
recon, and code execution. SHELL register, RED side.

PowerSploit is the canonical PowerShell post-exploitation framework.
``PowerUp.ps1`` in ``Privesc/`` is the Windows privilege escalation script
that every pentester uses — it checks for unquoted service paths, modifiable
service binaries, DLL hijacking opportunities, AlwaysInstallElevated, and
writable service configs. ``Get-System.ps1`` demonstrates three named-pipe
token impersonation techniques. ``Invoke-Mimikatz.ps1`` loads Mimikatz
reflectively. ``Get-GPPPassword.ps1`` extracts Group Policy Preference
passwords. These are not descriptions of techniques — they are the actual
PowerShell implementations.

**What goes into the corpus: the .ps1 and .psm1 module files.**
Each PowerSploit module is a self-contained PowerShell script with:
- Detailed comment-based help (``.SYNOPSIS``, ``.DESCRIPTION``, ``.EXAMPLE``)
- PowerShell cmdlet implementations with proper parameter blocks
- Inline comments explaining the Windows internals being exploited

The comment-based help is exceptionally valuable: it explains not just *how*
to invoke the function but *what Windows mechanism it exploits* and *what
prerequisites the attacker needs*. This is the exact mapping from technique
to command that the model must learn.

**Granularity: one document per .ps1/.psm1 file.** Each file is a module
or a standalone script. Combining them would merge unrelated capabilities.

**Processing: reflectively-loaded binary payloads are STRIPPED.**
``Invoke-Mimikatz.ps1`` and ``Invoke-ReflectivePEInjection.ps1`` embed
large base64-encoded PE files. These are stripped. The PowerShell
invocation code around them — the reflective loading mechanism itself —
is kept, as it demonstrates a real technique (T1620).

**Processing: test files and build artifacts are excluded.**
The ``Tests/`` directory contains Pester test scaffolding that is
CI machinery, not offensive content.

**Licence.** BSD-3-Clause. ``LICENSE`` copied into the cache.

Upstream: https://github.com/PowerShellMafia/PowerSploit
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

_REPO = "https://github.com/PowerShellMafia/PowerSploit"
_TARBALL = (
    "https://codeload.github.com/PowerShellMafia/PowerSploit"
    "/tar.gz/refs/heads/master"
)

_MARKER = ".fetched.json"
_MAX_MEMBER_BYTES = 16 * 1024 * 1024
_MIN_FILES = 15
_MIN_CHARS = 500

_SKIP_DIRS: frozenset[str] = frozenset({
    "Tests",
    "docs",
    ".github",
})

_MODULE_MEMBER = re.compile(
    r"^[^/]+/"           # tarball root
    r"([^/]+)/"          # module directory
    r"(.+\.(?:ps1|psm1))$"  # PowerShell files
)
_LICENSE_MEMBER = re.compile(r"^[^/]+/LICENSE$")
_README_MEMBER = re.compile(r"^[^/]+/README\.md$")

_BASE64_LINE = re.compile(r"^[A-Za-z0-9+/=]{200,}$")
_BASE64_STRING = re.compile(r"""(['"])[A-Za-z0-9+/=]{500,}\1""")
_BASE64_HEREDOC = re.compile(r"@['\"][\s\S]*?['\"]@")


def _strip_embedded_binaries(text: str) -> str:
    """Strip large base64-encoded PE payloads."""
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
            if blob_count > 5:
                result.append(
                    f"# <{blob_count} lines of base64-encoded binary removed — "
                    "reflectively-loaded PE payload>"
                )
            else:
                pass
            in_blob = False
            blob_count = 0

        m = _BASE64_STRING.search(line)
        if m and len(m.group(0)) > 500:
            before = line[:m.start()]
            after = line[m.end():]
            result.append(
                f"{before}'<base64 PE payload removed>'{after}"
            )
            continue

        result.append(line)

    if in_blob and blob_count > 5:
        result.append(
            f"# <{blob_count} lines of base64-encoded binary removed>"
        )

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


def _module_label(module_dir: str, filename: str) -> str:
    stem = filename.rsplit(".", 1)[0]
    return f"{module_dir}/{stem}"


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
            net.download(_TARBALL, archive, timeout=180)
        except net.NetworkError as exc:
            raise SourceError(f"powersploit: {exc}") from exc

        modules_dir.mkdir(parents=True, exist_ok=True)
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

                    match = _MODULE_MEMBER.match(member.name)
                    if match is None:
                        continue

                    module_dir = match.group(1)
                    if module_dir in _SKIP_DIRS:
                        continue

                    rel_path = match.group(2)
                    dest = modules_dir / module_dir
                    file_dest = dest / rel_path
                    file_dest.parent.mkdir(parents=True, exist_ok=True)

                    stream = tar.extractfile(member)
                    if stream is None:
                        continue
                    with stream, file_dest.open("wb") as out:
                        shutil.copyfileobj(stream, out, 1 << 20)
                    written += 1

        except tarfile.TarError as exc:
            raise SourceError(f"powersploit: malformed tarball: {exc}") from exc
    finally:
        archive.unlink(missing_ok=True)

    if written < _MIN_FILES:
        raise SourceError(
            f"powersploit: only {written} module files found "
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
                "module_files": written,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    return cache_dir


def _documents(path: Path) -> Iterator[Document]:
    root = path / "modules" if (path / "modules").is_dir() else path

    readme = path / "README.md"
    if readme.is_file():
        try:
            raw = readme.read_text(encoding="utf-8")
            text = normalise(raw)
            if len(text) >= 300:
                yield Document(
                    text=text,
                    source="powersploit",
                    register=Register.SHELL,
                    side=Side.RED,
                    ident="readme",
                )
        except (OSError, UnicodeDecodeError):
            pass

    files = sorted(root.glob("**/*.ps1")) + sorted(root.glob("**/*.psm1"))
    if not files:
        raise SourceError(f"powersploit: no .ps1/.psm1 files under {path}")

    for f in files:
        try:
            raw = f.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        text = _strip_embedded_binaries(raw)
        text = _clean_blank_runs(text)

        rel = f.relative_to(root)
        module_dir = rel.parts[0] if len(rel.parts) > 1 else "root"
        label = _module_label(module_dir, f.name)

        header = f"# PowerSploit: {label}\n\n"
        text = normalise(header + text)

        if len(text) < _MIN_CHARS:
            continue

        yield Document(
            text=text,
            source="powersploit",
            register=Register.SHELL,
            side=Side.RED,
            ident=str(rel),
        )


SPEC = SourceSpec(
    name="powersploit",
    license="BSD-3-Clause (PowerSploit project; LICENSE copied into cache)",
    url=_REPO,
    register=Register.SHELL,
    side=Side.RED,
    fetch=_fetch,
    documents=_documents,
    expect_min_docs=15,
    notes=(
        "PowerShell post-exploitation modules from PowerSploit: "
        "Privesc (PowerUp, Get-System), CodeExecution (Invoke-Shellcode, "
        "Invoke-ReflectivePEInjection), Exfiltration (Invoke-Mimikatz, "
        "Get-GPPPassword, Get-Keystrokes), Recon (PowerView, "
        "Get-HttpStatus), Persistence (Add-Persistence), "
        "AntivirusBypass, Mayhem, ScriptModification. Base64-encoded "
        "PE payloads stripped and replaced with placeholders. Comment-"
        "based help (.SYNOPSIS, .EXAMPLE) preserved — it maps technique "
        "names to PowerShell invocations."
    ),
)
