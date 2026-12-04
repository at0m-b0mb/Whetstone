"""WADComs -- Windows/AD offensive command reference. SHELL register, RED side.

The corpus v9 register breakdown measured SHELL/RED at 2,586 documents -- the
thinnest intersection of the register the model must write (commands) and the
side the project weights toward (offence, 60/40 target). GTFOBins fills that
cell for Unix; LOLBAS fills it for signed-Microsoft binaries. Neither one
covers the tool an operator actually reaches for during a Windows Active
Directory engagement: Rubeus for Kerberoasting, Mimikatz for credential
dumping, BloodHound for path enumeration, CrackMapExec for lateral movement,
Impacket for protocol abuse, Certify for ADCS, and the two dozen other
utilities that make up the working vocabulary of an AD red team.

WADComs is that vocabulary, structured exactly as GTFOBins structured the
Unix one. Each entry names a tool, describes the attack scenario, and gives
the exact command line with placeholder credentials and IPs that an operator
would type. Where GTFOBins organises by binary and SUID/sudo/capability
context, WADComs organises by tool and by what the attacker already holds --
a password, a hash, a TGT, a shell on a domain-joined machine -- which is
the same decision tree the model's own adapter factory has to traverse.

The register gap these fill is not abstract. SHELL text is what the model
emits (pick a verb, write the flag, complete the path) and reads back (parse
the tool's output, decide the next step). An adversary register entry *about*
Kerberoasting is knowledge; a SHELL entry *of* a Kerberoasting command is
the surface form the tokenizer meets at inference time. This corpus has 42,368
detection-register documents and 2,586 red-team shell documents. That ratio
means the model learns what a detection looks like far better than it learns
what the thing it is detecting looks like.

**Granularity: one document per entry.** Each ``.md`` file in
``_wadcoms/`` is a single tool-plus-scenario combination (e.g.
``targetedKerberoast.md``, ``BloodHound.py-Remote-Ingestion-Creds.md``).
They are short -- typically 300-800 characters of rendered text -- and
self-contained: the description, the command, the prerequisites and the
attack type are all in one file. Combining them would erase the boundary
between unrelated tools; splitting them has nothing to split.

**Format: YAML front matter, empty body.** Like GTFOBins, these are Jekyll
collection documents where the content lives entirely in the front matter.
Each file opens and closes with ``---``, and the body after the closing
marker is empty. The front matter has ``description`` (a literal block
scalar with the tool explanation and placeholder credentials), ``command``
(the actual command line), ``items`` (what the attacker needs: Username,
Password, Hash, Shell, etc.), ``services`` (LDAP, Kerberos, NTLM, SMB,
etc.), ``OS`` (Windows, Linux), ``attack_types`` (Enumeration,
Exploitation, PrivEsc) and ``references``. All of these are rendered into
the document because all of them carry signal: the service tells the model
which protocol layer the command operates on, the items tell it what
credentials or access the command presupposes, and the attack type is the
coarse verb the wire protocol's PLAN token will carry.

**Whitespace is preserved.** Commands are emitted flush-left, and
:func:`~training.corpus.source.normalise` preserves horizontal whitespace
by contract. Multi-line commands (registry hive dumps, chained operations)
keep their newlines and indentation exactly as the author wrote them.

**Licence.** GPL-3.0. The repository's ``LICENSE`` file is the verbatim
GNU GPL v3 text. The licence file is copied into the cache alongside the
data so the declaration is checkable against what was actually downloaded.

Upstream: https://github.com/WADComs/WADComs.github.io
"""

from __future__ import annotations

import json
import re
import shutil
import tarfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

import yaml

try:
    from yaml import CSafeLoader as _Loader  # type: ignore[attr-defined]
except ImportError:
    from yaml import SafeLoader as _Loader  # type: ignore[assignment]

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

_REPO = "https://github.com/WADComs/WADComs.github.io"
_TARBALL = (
    "https://codeload.github.com/WADComs/WADComs.github.io"
    "/tar.gz/refs/heads/master"
)

_WADCOMS_DIR = "_wadcoms"
_MEMBER = re.compile(
    r"^[^/]+/" + re.escape(_WADCOMS_DIR) + r"/([A-Za-z0-9._-]+\.md)$"
)
_LICENSE_MEMBER = re.compile(r"^[^/]+/LICENSE$")

_MAX_MEMBER_BYTES = 16 * 1024 * 1024
_MARKER = ".fetched.json"
_MIN_FILES = 60
_MIN_CHARS = 100
_MAX_REFERENCES = 4


def _fetch(cache_dir: Path) -> Path:
    """Download and extract ``_wadcoms/*.md`` into *cache_dir*."""
    cache_dir.mkdir(parents=True, exist_ok=True)
    entries_dir = cache_dir / _WADCOMS_DIR
    marker = cache_dir / _MARKER
    if marker.is_file() and entries_dir.is_dir():
        return cache_dir

    archive = cache_dir / ".download.tar.gz"
    written = 0
    try:
        try:
            net.download(_TARBALL, archive, timeout=120)
        except net.NetworkError as exc:
            raise SourceError(f"wadcoms: {exc}") from exc

        entries_dir.mkdir(parents=True, exist_ok=True)
        try:
            with tarfile.open(archive, mode="r|gz") as tar:
                for member in tar:
                    if not member.isfile():
                        continue
                    if member.size > _MAX_MEMBER_BYTES:
                        continue

                    lic = _LICENSE_MEMBER.match(member.name)
                    if lic is not None:
                        stream = tar.extractfile(member)
                        if stream is not None:
                            with stream, (cache_dir / "LICENSE").open("wb") as out:
                                shutil.copyfileobj(stream, out, 1 << 20)
                        continue

                    match = _MEMBER.match(member.name)
                    if match is None:
                        continue
                    filename = match.group(1)
                    if filename.startswith("."):
                        continue
                    stream = tar.extractfile(member)
                    if stream is None:
                        continue
                    with stream, (entries_dir / filename).open("wb") as out:
                        shutil.copyfileobj(stream, out, 1 << 20)
                    written += 1
        except tarfile.TarError as exc:
            raise SourceError(
                f"wadcoms: malformed tarball from {_TARBALL}: {exc}"
            ) from exc
    finally:
        archive.unlink(missing_ok=True)

    if written < _MIN_FILES:
        raise SourceError(
            f"wadcoms: only {written} entry files found in {_TARBALL} "
            f"(expected >= {_MIN_FILES}). The upstream layout has probably "
            "changed; fix the adapter."
        )

    marker.write_text(
        json.dumps(
            {
                "url": _TARBALL,
                "repo": _REPO,
                "fetched_utc": datetime.now(timezone.utc).isoformat(
                    timespec="seconds"
                ),
                "entry_files": written,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    return cache_dir


def _parse_front_matter(text: str) -> dict[str, Any] | None:
    """Extract YAML front matter from a Jekyll collection document.

    WADComs entries are entirely front matter: they open with ``---`` and
    close with ``---``, with an empty body. The YAML is parsed whole rather
    than split on ``---`` because command blocks can contain lines that
    resemble document markers.
    """
    text = text.strip()
    if not text.startswith("---"):
        return None
    # Find the closing --- (skip the opening one)
    end = text.find("\n---", 3)
    if end == -1:
        # Entire file is front matter (some files end with --- on last line)
        yaml_text = text[3:].strip()
        if yaml_text.endswith("---"):
            yaml_text = yaml_text[:-3].strip()
    else:
        yaml_text = text[4:end]
    try:
        data = yaml.load(yaml_text, Loader=_Loader)
    except yaml.YAMLError:
        return None
    if not isinstance(data, dict):
        return None
    return data


def _as_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value).strip()


def _list_field(value: Any) -> list[str]:
    if isinstance(value, list):
        return [_as_text(v) for v in value if _as_text(v)]
    text = _as_text(value)
    return [text] if text else []


def _render(filename: str, entry: dict[str, Any]) -> str:
    """Render one WADComs entry as the text the model will see."""
    # Derive a tool name from the filename (strip .md, replace hyphens)
    tool_name = filename[:-3] if filename.endswith(".md") else filename

    description = _as_text(entry.get("description"))
    command = _as_text(entry.get("command"))
    if not command:
        return ""

    items = _list_field(entry.get("items"))
    services = _list_field(entry.get("services"))
    os_list = _list_field(entry.get("OS"))
    attack_types = _list_field(entry.get("attack_types"))
    references = _list_field(entry.get("references"))

    lines: list[str] = []

    # Header: tool name and what attack type this is
    type_label = ", ".join(attack_types) if attack_types else "offensive technique"
    lines.append(f"WADComs: {tool_name} ({type_label})")
    lines.append("")

    if description:
        lines.append(description)
        lines.append("")

    # Prerequisites: what the attacker needs
    if items:
        lines.append(f"requires: {', '.join(items)}")
    if services:
        lines.append(f"target services: {', '.join(services)}")
    if os_list:
        lines.append(f"OS: {', '.join(os_list)}")
    if items or services or os_list:
        lines.append("")

    # The command itself, flush-left
    lines.append("command:")
    lines.append(command)
    lines.append("")

    if references:
        lines.append("references:")
        for ref in references[:_MAX_REFERENCES]:
            lines.append(ref)
        if len(references) > _MAX_REFERENCES:
            lines.append(
                f"({len(references) - _MAX_REFERENCES} further references omitted)"
            )
        lines.append("")

    return "\n".join(lines)


def _documents(path: Path) -> Iterator[Document]:
    """Yield one :class:`Document` per WADComs entry."""
    root = path / _WADCOMS_DIR if (path / _WADCOMS_DIR).is_dir() else path
    files = sorted(f for f in root.glob("*.md") if not f.name.startswith("."))
    if not files:
        raise SourceError(f"wadcoms: no .md files under {path}")

    for file in files:
        try:
            raw = file.read_text(encoding="utf-8")
        except UnicodeDecodeError as exc:
            raise SourceError(f"wadcoms: {file.name}: {exc}") from exc

        entry = _parse_front_matter(raw)
        if entry is None:
            continue

        text = normalise(_render(file.name, entry))
        if len(text) < _MIN_CHARS:
            continue

        yield Document(
            text=text,
            source="wadcoms",
            register=Register.SHELL,
            side=Side.RED,
            ident=file.name,
        )


SPEC = SourceSpec(
    name="wadcoms",
    license="GPL-3.0 (WADComs project; LICENSE copied into the cache)",
    url=_REPO,
    register=Register.SHELL,
    side=Side.RED,
    fetch=_fetch,
    documents=_documents,
    expect_min_docs=80,
    notes=(
        "One document per WADComs entry: Windows and Active Directory "
        "offensive commands using tools like Rubeus, Mimikatz, BloodHound, "
        "CrackMapExec, Impacket and Certify. Each document carries the tool "
        "description, the command line with placeholder credentials, the "
        "prerequisites (what the attacker already holds), the target services "
        "(LDAP, Kerberos, SMB, NTLM), the OS and the attack type. Commands "
        "are flush-left and byte-exact. This is the AD counterpart to "
        "GTFOBins and LOLBAS, filling the SHELL/RED gap where the corpus "
        "has zero Windows AD command content."
    ),
)
