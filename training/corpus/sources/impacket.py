"""Impacket — the Python attack scripts Windows defenders must detect.
SHELL register, RED side.

Impacket is the protocol-level exploitation toolkit that every AD red team
uses: psexec.py, smbexec.py, wmiexec.py, secretsdump.py, GetUserSPNs.py,
ntlmrelayx.py. These are not wrappers or descriptions — they are the actual
tools, the command lines that show up in Sysmon logs, the Python
implementations of Pass-the-Hash, Kerberoasting, DCSync, NTLM relay,
service installation, and lateral movement over SMB/WMI/DCOM.

**What goes into the corpus: the example scripts, not the library.**
``examples/`` holds 70 standalone attack tools, each a self-contained CLI
that an operator invokes by name (``secretsdump.py -hashes ... DOMAIN/user@target``).
The ``impacket/`` library directory holds protocol implementations — ASN.1
parsers, SMB packet builders, Kerberos ticket constructors — which are
implementation detail, not the surface form the model emits or a defender
reads in a log. The scripts import the library; the scripts are what the
training data is.

Each script has:
- A module docstring describing the attack scenario
- An argparse block with every flag the tool accepts
- Error handling and output formatting that shows what the tool prints

**Granularity: one document per script.** ``psexec.py`` is one document,
``secretsdump.py`` is another. Each is a self-contained tool with its own
attack surface. Combining them would merge unrelated protocols.

**Processing: the full Python source is kept, not just docstrings.**
The model needs to understand what these tools do at the implementation
level — not to write Python, but to predict what commands an attacker
will use and what artifacts they leave. A detection rule for psexec.py
fires on ``RemComSvc`` service creation; that name appears only in the
implementation, not in the help text. The ``PIPE\\svcctl`` strings in
services.py, the ``PIPE\\atsvc`` in atexec.py, the ``MS-SCMR`` and
``MS-WMI`` protocol identifiers — all training signal for a model that
writes detection rules.

**Processing: binary blobs and embedded executables are STRIPPED.**
Some scripts embed base64-encoded service executables (``remcomsvc.py``
contains the RemCom service binary). These are raw binary data that
the tokenizer would memorise as meaningless byte sequences. Lines
consisting entirely of base64 or hex strings longer than 200 chars
are replaced with a placeholder noting what was removed.

**Licence.** Modified Apache (Fortra/SecureAuth; ``LICENSE`` copied
into cache). The licence explicitly permits use of the library.

Upstream: https://github.com/fortra/impacket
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

_REPO = "https://github.com/fortra/impacket"
_TARBALL = (
    "https://codeload.github.com/fortra/impacket"
    "/tar.gz/refs/heads/master"
)

_MARKER = ".fetched.json"
_MAX_MEMBER_BYTES = 16 * 1024 * 1024
_MIN_FILES = 40
_MIN_CHARS = 500

_EXAMPLES_MEMBER = re.compile(r"^[^/]+/examples/([A-Za-z0-9_.-]+\.py)$")
_LICENSE_MEMBER = re.compile(r"^[^/]+/LICENSE$")
_README_MEMBER = re.compile(r"^[^/]+/README\.md$")

_BASE64_LINE = re.compile(r"^[A-Za-z0-9+/=]{200,}$")
_HEX_LINE = re.compile(r"^(?:0x)?[0-9a-fA-F]{200,}$")
_BYTE_LITERAL = re.compile(r'^["\']?\\x[0-9a-fA-F]{2}(?:\\x[0-9a-fA-F]{2}){50,}')
_LONG_STRING_ASSIGN = re.compile(
    r"^(\s*\w+\s*[+=]\s*)['\"]([A-Za-z0-9+/=]{200,})['\"]"
)


def _strip_binary_blobs(text: str) -> str:
    """Replace embedded binary data with placeholders."""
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

        if _HEX_LINE.match(stripped) or _BYTE_LITERAL.match(stripped):
            if not in_blob:
                in_blob = True
                blob_count = 0
            blob_count += 1
            continue

        m = _LONG_STRING_ASSIGN.match(line)
        if m:
            result.append(f"{m.group(1)}'<embedded binary data removed>'")
            continue

        if in_blob:
            if blob_count > 2:
                result.append(f"# <{blob_count} lines of embedded binary data removed>")
            in_blob = False
            blob_count = 0

        result.append(line)

    if in_blob and blob_count > 2:
        result.append(f"# <{blob_count} lines of embedded binary data removed>")

    return "\n".join(result)


def _clean_script(text: str) -> str:
    text = _strip_binary_blobs(text)

    cleaned: list[str] = []
    blank_run = 0
    for line in text.split("\n"):
        if not line.strip():
            blank_run += 1
            if blank_run <= 2:
                cleaned.append("")
        else:
            blank_run = 0
            cleaned.append(line)

    while cleaned and not cleaned[-1].strip():
        cleaned.pop()
    while cleaned and not cleaned[0].strip():
        cleaned.pop(0)

    return "\n".join(cleaned)


def _tool_description(filename: str) -> str:
    """Human-readable label for a script."""
    name = filename.removesuffix(".py")
    _KNOWN: dict[str, str] = {
        "psexec": "Remote command execution via SMB service installation",
        "smbexec": "Remote command execution via SMB (no binary upload)",
        "wmiexec": "Remote command execution via WMI",
        "dcomexec": "Remote command execution via DCOM",
        "atexec": "Remote command execution via Task Scheduler",
        "secretsdump": "Credential dumping (SAM/NTDS/LSA secrets/DCC2)",
        "GetUserSPNs": "Kerberoasting — request service tickets for offline cracking",
        "GetNPUsers": "AS-REP roasting — users without pre-auth",
        "ntlmrelayx": "NTLM relay attack framework",
        "smbclient": "Interactive SMB client",
        "mssqlclient": "Interactive MSSQL client",
        "lookupsid": "SID enumeration via LSA",
        "samrdump": "SAM remote interface enumeration",
        "rpcdump": "RPC endpoint mapper dump",
        "getTGT": "Request a TGT with password/hash/aesKey",
        "getST": "Request a service ticket",
        "ticketer": "Create golden/silver tickets",
        "goldenPac": "MS14-068 exploitation",
        "mimikatz": "Mimikatz-compatible remote operations",
        "reg": "Remote Windows registry operations",
        "services": "Remote Windows service operations",
        "dpapi": "DPAPI secret extraction",
        "addcomputer": "Add a computer account to the domain",
        "rbcd": "Resource-based constrained delegation attack",
        "dacledit": "Active Directory DACL editing",
        "findDelegation": "Enumerate delegation configurations",
        "exchanger": "Exchange Web Services exploitation",
        "GetADUsers": "Active Directory user enumeration",
        "GetADComputers": "Active Directory computer enumeration",
        "GetLAPSPassword": "LAPS password retrieval",
        "changepasswd": "Remote password change",
    }
    return _KNOWN.get(name, f"Impacket {name}")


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
            raise SourceError(f"impacket: {exc}") from exc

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

                    match = _EXAMPLES_MEMBER.match(member.name)
                    if match is None:
                        continue

                    filename = match.group(1)
                    if filename.startswith(".") or filename == "__init__.py":
                        continue

                    stream = tar.extractfile(member)
                    if stream is None:
                        continue
                    with stream, (scripts_dir / filename).open("wb") as out:
                        shutil.copyfileobj(stream, out, 1 << 20)
                    written += 1

        except tarfile.TarError as exc:
            raise SourceError(f"impacket: malformed tarball: {exc}") from exc
    finally:
        archive.unlink(missing_ok=True)

    if written < _MIN_FILES:
        raise SourceError(
            f"impacket: only {written} example scripts found "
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
    scripts = path / "scripts" if (path / "scripts").is_dir() else path

    files = sorted(f for f in scripts.glob("*.py") if not f.name.startswith("."))
    if not files:
        raise SourceError(f"impacket: no .py files under {path}")

    readme = path / "README.md"
    if readme.is_file():
        try:
            raw = readme.read_text(encoding="utf-8")
            text = normalise(raw)
            if len(text) >= 300:
                yield Document(
                    text=text,
                    source="impacket",
                    register=Register.SHELL,
                    side=Side.RED,
                    ident="readme",
                )
        except (OSError, UnicodeDecodeError):
            pass

    for f in files:
        try:
            raw = f.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        text = _clean_script(raw)
        label = _tool_description(f.name)
        header = f"# Impacket: {label} ({f.name})\n\n"
        text = normalise(header + text)

        if len(text) < _MIN_CHARS:
            continue

        yield Document(
            text=text,
            source="impacket",
            register=Register.SHELL,
            side=Side.RED,
            ident=f.name,
        )


SPEC = SourceSpec(
    name="impacket",
    license=(
        "Modified Apache (Fortra/SecureAuth Corporation; "
        "LICENSE copied into cache)"
    ),
    url=_REPO,
    register=Register.SHELL,
    side=Side.RED,
    fetch=_fetch,
    documents=_documents,
    expect_min_docs=50,
    notes=(
        "70 Impacket example scripts — the Python attack tools every AD "
        "red team uses: psexec.py, smbexec.py, wmiexec.py, secretsdump.py, "
        "GetUserSPNs.py, ntlmrelayx.py, etc. Each script is one document. "
        "Embedded binary blobs (base64 service executables) stripped and "
        "replaced with placeholders. Full Python source kept because "
        "implementation details (service names, pipe names, protocol "
        "identifiers) are detection-relevant training signal."
    ),
)
