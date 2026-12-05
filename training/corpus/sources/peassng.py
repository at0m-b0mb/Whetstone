"""PEASS-ng — the privilege escalation scripts the model must learn to write.
SHELL register, RED side.

winPEAS is what a Windows privilege escalation check *actually looks like*.
Not a description of what to look for — the actual batch commands, PowerShell
invocations, registry queries, service permission checks, and WMI queries that
an operator types to discover misconfigurations on a live Windows host. The
corpus has advisories *about* privilege escalation and detection rules *for*
privilege escalation but almost no text *of* privilege escalation — the
command lines, the registry paths, the ``sc sdshow`` output format. That gap
matters because the model's job is to emit these commands, not to summarise
them.

**Three scripts, three registers of Windows shell.**

``winPEAS.bat`` is 43 KB of cmd.exe — ``reg query``, ``sc qc``, ``icacls``,
``wmic``, ``net user``, ``schtasks``, ``whoami /priv`` — the minimum-dependency
enumeration an operator runs when PowerShell is blocked or monitored. Every
line is a valid Windows command.

``winPEAS.ps1`` is 115 KB of PowerShell — ``Get-Acl``, ``Get-WmiObject``,
``Test-Path``, ``Get-ItemProperty`` on HKLM keys, service descriptor parsing,
``ConvertFrom-SddlString`` — the full-weight enumeration that uses the
PowerShell object pipeline. The model that writes ``privesc.service_config_change``
draws on this register of Windows commands.

``linPEAS.sh`` is the Linux counterpart — ``find / -perm``, ``getcap``,
``/etc/passwd``, cron, suid, capability checks — covering the other half
of the target OS matrix.

**Granularity: one document per script, plus one per README.** Each script is
a coherent unit: the batch file is an ordered enumeration of Windows checks
that an operator reads top-to-bottom. Splitting it at section markers would
sever the context lines (``echo`` banners saying what a block checks) from
the commands that follow, and the section-command binding is training signal.
READMEs carry usage patterns and option descriptions that complement the
scripts.

**Processing: comments and banner lines are KEPT.** The ``echo`` and ``REM``
lines are not dead weight — they label what each command block checks in
human words, and that label-command pairing is exactly the mapping the model
needs to learn. ``echo [+] SERVICE BINARY PERMISSIONS`` immediately above
``icacls "%p"`` teaches the model that this icacls invocation is about service
binary permissions. Stripping them would leave bare commands with no
semantic anchor.

**Processing: ANSI escape codes and colour sequences are STRIPPED.** The
scripts contain ``[1;32m`` and similar VT100 escapes for terminal colouring.
These are rendering instructions, not shell semantics. The tokenizer would
memorise them as part of the command and reproduce them in generated output.

**Processing: long repetitive blocks are COLLAPSED.** winPEAS.bat checks
~100 KBs/CVEs with near-identical ``systeminfo | find`` patterns. When ten
consecutive lines share the same command template differing only in the KB
number, keeping the first three and noting the count teaches the pattern
without the memorisation cost of the full list.

**Licence.** GPL (PEASS-ng project; ``LICENSE`` copied into the cache).

Upstream: https://github.com/peass-ng/PEASS-ng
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

_REPO = "https://github.com/peass-ng/PEASS-ng"
_TARBALL = (
    "https://codeload.github.com/peass-ng/PEASS-ng"
    "/tar.gz/refs/heads/master"
)

_MARKER = ".fetched.json"
_MAX_MEMBER_BYTES = 16 * 1024 * 1024

_TARGETS: dict[str, str] = {
    "winPEAS/winPEASbat/winPEAS.bat": "winpeas-bat",
    "winPEAS/winPEASps1/winPEAS.ps1": "winpeas-ps1",
    "winPEAS/README.md": "winpeas-readme",
    "winPEAS/winPEASbat/README.md": "winpeas-bat-readme",
    "winPEAS/winPEASps1/README.md": "winpeas-ps1-readme",
    "winPEAS/winPEASexe/README.md": "winpeas-exe-readme",
    "linPEAS/linPEAS.sh": "linpeas-sh",  # not discarded — Linux is half the target
    "linPEAS/README.md": "linpeas-readme",
    "README.md": "peassng-readme",
}

_LICENSE_MEMBER = re.compile(r"^[^/]+/LICENSE$")
_ANSI_ESCAPE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_ANSI_ESCAPE_ECHO = re.compile(
    r"\\e\[[0-9;]*[A-Za-z]"
    r"|\\033\[[0-9;]*[A-Za-z]"
    r"|\$\{[A-Z_]+\}"  # colour variables like ${NC}, ${RED}
)
_WIN_COLOUR_ECHO = re.compile(
    r'echo\s*\x1b\[[0-9;]*m'  # literal escape in bat echo
)
_REPETITIVE_KB = re.compile(
    r'^(.*(?:KB\d{6,}|MS\d{2}-\d{3}|CVE-\d{4}-\d+).*)$',
    re.MULTILINE,
)


def _strip_ansi(text: str) -> str:
    text = _ANSI_ESCAPE.sub("", text)
    text = _ANSI_ESCAPE_ECHO.sub("", text)
    return text


def _collapse_repetitive_checks(text: str) -> str:
    """Collapse long runs of near-identical KB/CVE check lines.

    When 5+ consecutive lines share the same command template differing only in
    a KB/CVE number, keep the first 3, insert a count note, and drop the rest.
    This preserves the pattern for training without the full enumeration cost.
    """
    lines = text.split("\n")
    result: list[str] = []
    run: list[str] = []
    run_template: str | None = None

    def _template(line: str) -> str:
        return re.sub(r'KB\d{6,}|MS\d{2}-\d{3}|CVE-\d{4}-\d+', '<ID>', line.strip())

    def _flush_run() -> None:
        if len(run) <= 5:
            result.extend(run)
        else:
            result.extend(run[:3])
            result.append(f"  ... ({len(run) - 3} similar checks omitted)")
        run.clear()

    for line in lines:
        tmpl = _template(line)
        if tmpl == run_template and ('<ID>' in tmpl):
            run.append(line)
        else:
            _flush_run()
            run_template = tmpl
            run.append(line)

    _flush_run()
    return "\n".join(result)


def _clean_script(text: str, script_type: str) -> str:
    text = _strip_ansi(text)
    text = _collapse_repetitive_checks(text)

    cleaned: list[str] = []
    for line in text.split("\n"):
        stripped = line.strip()
        if not stripped:
            if cleaned and cleaned[-1] != "":
                cleaned.append("")
            continue
        cleaned.append(line)

    while cleaned and cleaned[-1] == "":
        cleaned.pop()

    return "\n".join(cleaned)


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
            net.download(_TARBALL, archive, timeout=300)
        except net.NetworkError as exc:
            raise SourceError(f"peassng: {exc}") from exc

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

                    # Strip the tarball root prefix
                    parts = member.name.split("/", 1)
                    if len(parts) < 2:
                        continue
                    rel = parts[1]

                    if rel not in _TARGETS:
                        continue

                    ident = _TARGETS[rel]
                    stream = tar.extractfile(member)
                    if stream is None:
                        continue
                    with stream, (docs_dir / ident).open("wb") as out:
                        shutil.copyfileobj(stream, out, 1 << 20)
                    written += 1
        except tarfile.TarError as exc:
            raise SourceError(f"peassng: malformed tarball: {exc}") from exc
    finally:
        archive.unlink(missing_ok=True)

    if written < 3:
        raise SourceError(
            f"peassng: only {written} target files found "
            f"(expected >= 3). Upstream layout may have changed."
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
    root = path / "docs" if (path / "docs").is_dir() else path

    _SCRIPT_IDENTS = {
        "winpeas-bat": ("Windows batch privilege escalation enumeration (winPEAS.bat)", "bat"),
        "winpeas-ps1": ("Windows PowerShell privilege escalation enumeration (winPEAS.ps1)", "ps1"),
        "linpeas-sh": ("Linux privilege escalation enumeration (linPEAS.sh)", "sh"),
    }
    _README_IDENTS = {
        "peassng-readme": "PEASS-ng project overview",
        "winpeas-readme": "winPEAS overview and usage",
        "winpeas-bat-readme": "winPEAS batch script usage",
        "winpeas-ps1-readme": "winPEAS PowerShell script usage",
        "winpeas-exe-readme": "winPEAS executable usage and checks",
        "linpeas-readme": "linPEAS usage and checks",
    }

    for ident, (label, stype) in _SCRIPT_IDENTS.items():
        fpath = root / ident
        if not fpath.is_file():
            continue
        try:
            raw = fpath.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        text = _clean_script(raw, stype)
        text = normalise(text)
        if len(text) < 500:
            continue

        yield Document(
            text=f"# {label}\n\n{text}",
            source="peassng",
            register=Register.SHELL,
            side=Side.RED,
            ident=ident,
        )

    for ident, label in _README_IDENTS.items():
        fpath = root / ident
        if not fpath.is_file():
            continue
        try:
            raw = fpath.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        text = normalise(raw)
        if len(text) < 200:
            continue

        yield Document(
            text=text,
            source="peassng",
            register=Register.SHELL,
            side=Side.RED,
            ident=ident,
        )


SPEC = SourceSpec(
    name="peassng",
    license="GPL (PEASS-ng project; LICENSE copied into cache)",
    url=_REPO,
    register=Register.SHELL,
    side=Side.RED,
    fetch=_fetch,
    documents=_documents,
    expect_min_docs=3,
    notes=(
        "Windows and Linux privilege escalation enumeration scripts from "
        "PEASS-ng (winPEAS + linPEAS). winPEAS.bat (43 KB of cmd.exe "
        "commands: reg query, sc qc, icacls, wmic, net user, schtasks), "
        "winPEAS.ps1 (115 KB of PowerShell: Get-Acl, Get-WmiObject, "
        "Test-Path, ConvertFrom-SddlString), and linPEAS.sh (Linux "
        "enumeration). ANSI colour codes stripped, repetitive KB/CVE "
        "check blocks collapsed to preserve pattern without memorisation "
        "cost. READMEs with usage patterns included."
    ),
)
