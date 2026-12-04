"""LOLDrivers -- vulnerable and malicious kernel drivers. ADVERSARY register, RED side.

The corpus has 14,126 ADVERSARY/RED documents and 2,586 SHELL/RED. That sounds
like the red side of the adversary register is healthy, but it is healthy only
in breadth: ATT&CK technique prose, CAPEC patterns, Atomic tests. What is thin
is the *depth* beneath any single technique, and T1068 (Exploitation for
Privilege Escalation) is the starkest gap. Kernel-driver abuse is the only
user-to-kernel crossing that works without an unpatched vulnerability, and it is
the crossing that ransomware operators use on nearly every engagement. The
corpus has not met a driver hash, a PE section table, an Authenticode signer
chain, a known-vulnerable import or a ``sc.exe create ... type=kernel`` load
command -- all of which a defender's pipeline emits and an analyst must read.

LOLDrivers fills that hole with 713 catalogued drivers, each one a YAML entry
that binds six things in one document:

1. The driver filename and category (malicious, vulnerable, known vulnerable).
2. The ``sc.exe`` command that loads it, complete with the ``type=kernel`` that
   makes it a kernel load rather than a service.
3. The ATT&CK technique (T1068 for the vast majority) beside a human-readable
   usecase sentence.
4. Every known sample: SHA-256 hash, PE metadata (Company, Product,
   OriginalFilename, MachineType), Authenticode signer chain, Rich PE header
   hash, section-by-section entropy, imported functions and the kernel modules
   they come from.
5. Detection references: Sigma rules, YARA signatures, Sysmon configurations.
6. Resources linking to the analysis that catalogued the driver.

That join is the value. The hash alone is an IOC that expires when the binary is
recompiled; the signer chain, the import table and the section entropies are
the features that survive recompilation. A document that contains both teaches
the model the relationship between the ephemeral indicator (what to block today)
and the durable behavioural signal (what to detect tomorrow).

**Granularity: one document per driver.** The alternative -- one document per
known sample -- would split entries like ``WinRing0x64.sys`` that have dozens
of samples across different signers into dozens of near-identical documents
whose non-hash lines are verbatim copies. Near-duplicate text in a small corpus
is worse than absent text, and the per-driver grouping preserves the operational
question that matters: "this driver name appeared in a load command; what do I
know about it?"

**What is kept and what is dropped.** The full Authenticode certificate chain
(the ``Certificates`` list with its X.509 TBS hashes and signer serial numbers)
is omitted. It is valuable forensic data, but each chain is 2--4 KB of hex
strings that the tokenizer cannot usefully compress, and 713 entries times
3 KB is 2 MB of hex that would crowd out every other signal in the document.
The signer *name* and serial number are kept -- those are the searchable
fields -- and the full chain lives upstream for anyone who needs it. PE section
entropies, imported functions and Rich PE header hashes are kept: they are the
features a classifier actually uses, and they are short.

**Licence.** Apache-2.0. The repository's ``LICENSE`` file is the verbatim
Apache License Version 2.0 text. The ATT&CK technique identifiers (MitreID
fields) are MITRE ATT&CK, reproduced under MITRE's terms of use.

Upstream: https://github.com/magicsword-io/LOLDrivers
"""

from __future__ import annotations

import json
import re
import shutil
import tarfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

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

_REPO = "https://github.com/magicsword-io/LOLDrivers"
_TARBALL = "https://codeload.github.com/magicsword-io/LOLDrivers/tar.gz/refs/heads/main"

_MEMBER = re.compile(
    r"^[^/]+/yaml/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.yaml)$"
)
_ROOTED_LICENSE = re.compile(r"^[^/]+/LICENSE$")

_MAX_MEMBER_BYTES = 16 * 1024 * 1024
_MARKER = ".fetched.json"
_MIN_FILES = 500
_MIN_CHARS = 200

_MAX_SAMPLES = 8
_MAX_IMPORTS = 30
_MAX_RESOURCES = 6


def _fetch(cache_dir: Path) -> Path:
    """Download and unpack ``yaml/`` into *cache_dir*. Idempotent."""
    cache_dir.mkdir(parents=True, exist_ok=True)
    yml_dir = cache_dir / "yaml"
    marker = cache_dir / _MARKER
    if marker.is_file() and yml_dir.is_dir():
        return cache_dir

    archive = cache_dir / ".download.tar.gz"
    written = 0
    try:
        try:
            net.download(_TARBALL, archive, timeout=180)
        except net.NetworkError as exc:
            raise SourceError(f"loldrivers: {exc}") from exc

        try:
            with tarfile.open(archive, mode="r|gz") as tar:
                for member in tar:
                    if not member.isfile():
                        continue
                    if member.size > _MAX_MEMBER_BYTES:
                        continue
                    if _ROOTED_LICENSE.match(member.name):
                        stream = tar.extractfile(member)
                        if stream is not None:
                            with stream, (cache_dir / "LICENSE").open("wb") as out:
                                shutil.copyfileobj(stream, out, 1 << 20)
                        continue
                    match = _MEMBER.match(member.name)
                    if match is None:
                        continue
                    stream = tar.extractfile(member)
                    if stream is None:
                        continue
                    filename = match.group(1)
                    yml_dir.mkdir(parents=True, exist_ok=True)
                    with stream, (yml_dir / filename).open("wb") as out:
                        shutil.copyfileobj(stream, out, 1 << 20)
                    written += 1
        except tarfile.TarError as exc:
            raise SourceError(
                f"loldrivers: malformed tarball from {_TARBALL}: {exc}"
            ) from exc
    finally:
        archive.unlink(missing_ok=True)

    if written < _MIN_FILES:
        raise SourceError(
            f"loldrivers: only {written} YAML files extracted from {_TARBALL} "
            f"(expected >= {_MIN_FILES}). The upstream layout has probably "
            "changed; fix the adapter."
        )

    marker.write_text(
        json.dumps(
            {
                "url": _TARBALL,
                "repo": _REPO,
                "fetched_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "entry_files": written,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    return cache_dir


def _as_text(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if value is None:
        return ""
    return str(value).strip()


def _render_sample(index: int, total: int, sample: dict[str, Any]) -> list[str]:
    """Render one KnownVulnerableSample block."""
    lines: list[str] = []
    label = f"sample {index} of {total}" if total > 1 else "sample"

    filename = _as_text(sample.get("Filename"))
    sha256 = _as_text(sample.get("SHA256"))
    if not sha256:
        return []

    heading_parts = [label]
    if filename:
        heading_parts.append(filename)
    lines.append(": ".join(heading_parts))

    lines.append(f"  SHA-256: {sha256}")
    md5 = _as_text(sample.get("MD5"))
    if md5:
        lines.append(f"  MD5: {md5}")
    sha1 = _as_text(sample.get("SHA1"))
    if sha1:
        lines.append(f"  SHA-1: {sha1}")

    for field, label_text in [
        ("Company", "company"),
        ("Description", "description"),
        ("Product", "product"),
        ("ProductVersion", "product version"),
        ("OriginalFilename", "original filename"),
        ("MachineType", "machine type"),
        ("InternalName", "internal name"),
        ("Copyright", "copyright"),
    ]:
        val = _as_text(sample.get(field))
        if val:
            lines.append(f"  {label_text}: {val}")

    created = _as_text(sample.get("CreationTimestamp"))
    if created:
        lines.append(f"  PE creation timestamp: {created}")

    imphash = _as_text(sample.get("Imphash"))
    if imphash:
        lines.append(f"  import hash: {imphash}")

    rich = sample.get("RichPEHeaderHash")
    if isinstance(rich, dict):
        rich_md5 = _as_text(rich.get("MD5"))
        if rich_md5:
            lines.append(f"  Rich PE header hash (MD5): {rich_md5}")

    auth = sample.get("Authentihash")
    if isinstance(auth, dict):
        auth_sha256 = _as_text(auth.get("SHA256"))
        if auth_sha256:
            lines.append(f"  Authentihash (SHA-256): {auth_sha256}")

    sections = sample.get("Sections")
    if isinstance(sections, dict) and sections:
        lines.append("  PE sections:")
        for sect_name, sect_data in sections.items():
            if isinstance(sect_data, dict):
                entropy = _as_text(sect_data.get("Entropy"))
                vsize = _as_text(sect_data.get("Virtual Size"))
                parts = [f"    {sect_name}"]
                if entropy:
                    parts.append(f"entropy {entropy}")
                if vsize:
                    parts.append(f"virtual size {vsize}")
                lines.append("  ".join(parts))

    imports = sample.get("Imports")
    if isinstance(imports, list) and imports:
        lines.append(f"  imports from: {', '.join(str(i) for i in imports[:10])}")

    imported_funcs = sample.get("ImportedFunctions")
    if isinstance(imported_funcs, list) and imported_funcs:
        shown = imported_funcs[:_MAX_IMPORTS]
        lines.append(f"  imported functions: {', '.join(str(f) for f in shown)}")
        if len(imported_funcs) > _MAX_IMPORTS:
            lines.append(
                f"  ({len(imported_funcs) - _MAX_IMPORTS} further imports omitted)"
            )

    signer = sample.get("Signer")
    if isinstance(signer, list):
        for s in signer[:3]:
            if isinstance(s, dict):
                serial = _as_text(s.get("SerialNumber"))
                issuer = _as_text(s.get("Issuer"))
                if serial and issuer:
                    lines.append(f"  signer: {issuer} (serial {serial})")
                elif issuer:
                    lines.append(f"  signer: {issuer}")

    lines.append("")
    return lines


def _render(entry: dict[str, Any]) -> str:
    """Assemble one LOLDrivers entry into a document."""
    entry_id = _as_text(entry.get("Id"))
    category = _as_text(entry.get("Category")) or "unknown"
    verified = _as_text(entry.get("Verified"))
    mitre_id = _as_text(entry.get("MitreID"))
    created = _as_text(entry.get("Created"))
    tags = entry.get("Tags")

    driver_names: list[str] = []
    if isinstance(tags, list):
        driver_names = [_as_text(t) for t in tags if _as_text(t)]

    primary_name = driver_names[0] if driver_names else entry_id or "unknown driver"

    commands = entry.get("Commands")
    cmd_text = ""
    cmd_desc = ""
    cmd_usecase = ""
    cmd_privs = ""
    cmd_os = ""
    if isinstance(commands, dict):
        cmd_text = _as_text(commands.get("Command"))
        cmd_desc = _as_text(commands.get("Description"))
        cmd_usecase = _as_text(commands.get("Usecase"))
        cmd_privs = _as_text(commands.get("Privileges"))
        cmd_os = _as_text(commands.get("OperatingSystem"))
    elif isinstance(commands, list):
        for c in commands:
            if isinstance(c, dict):
                cmd_text = _as_text(c.get("Command"))
                cmd_desc = _as_text(c.get("Description"))
                cmd_usecase = _as_text(c.get("Usecase"))
                cmd_privs = _as_text(c.get("Privileges"))
                cmd_os = _as_text(c.get("OperatingSystem"))
                break

    lines: list[str] = []

    if mitre_id:
        lines.append(
            f"{primary_name} is a {category} catalogued by LOLDrivers, "
            f"ATT&CK {mitre_id}."
        )
    else:
        lines.append(
            f"{primary_name} is a {category} catalogued by LOLDrivers."
        )

    if cmd_desc:
        lines.append(cmd_desc)
    lines.append("")

    if len(driver_names) > 1:
        lines.append(f"driver names: {', '.join(driver_names)}")
    if verified:
        lines.append(f"verified: {verified}")
    if cmd_usecase:
        lines.append(f"use case: {cmd_usecase}")
    if cmd_privs:
        lines.append(f"privileges: {cmd_privs}")
    if cmd_os:
        lines.append(f"operating system: {cmd_os}")
    if entry_id:
        lines.append(f"LOLDrivers ID: {entry_id}")
    if created:
        lines.append(f"catalogued: {created}")
    lines.append("")

    if cmd_text:
        lines.append("load command:")
        lines.append(cmd_text)
        lines.append("")

    samples = entry.get("KnownVulnerableSamples")
    if isinstance(samples, list) and samples:
        usable = [s for s in samples if isinstance(s, dict) and _as_text(s.get("SHA256"))]
        shown = usable[:_MAX_SAMPLES]
        for i, sample in enumerate(shown, start=1):
            lines += _render_sample(i, len(shown), sample)
        if len(usable) > _MAX_SAMPLES:
            lines.append(
                f"({len(usable) - _MAX_SAMPLES} further samples omitted)"
            )
            lines.append("")

    detection = entry.get("Detection")
    if isinstance(detection, list) and detection:
        det_lines: list[str] = []
        for d in detection:
            if isinstance(d, dict):
                for k, v in d.items():
                    val = _as_text(v)
                    if val:
                        det_lines.append(f"  {k}: {val}")
            elif isinstance(d, str) and d.strip():
                det_lines.append(f"  {d}")
        if det_lines:
            lines.append("detection:")
            lines += det_lines
            lines.append("")

    resources = entry.get("Resources")
    if isinstance(resources, list) and resources:
        shown_res = [_as_text(r) for r in resources if _as_text(r)][:_MAX_RESOURCES]
        if shown_res:
            lines.append("references:")
            lines += shown_res
            lines.append("")

    ack = entry.get("Acknowledgement")
    if isinstance(ack, dict):
        person = _as_text(ack.get("Person"))
        handle = _as_text(ack.get("Handle"))
        if person and handle:
            lines.append(f"acknowledged: {person} ({handle})")
        elif person:
            lines.append(f"acknowledged: {person}")

    return "\n".join(lines)


def _documents(path: Path) -> Iterator[Document]:
    """Yield one :class:`Document` per catalogued driver, in stable order."""
    import yaml

    try:
        from yaml import CSafeLoader as _Loader
    except ImportError:
        from yaml import SafeLoader as _Loader

    root = path / "yaml" if (path / "yaml").is_dir() else path
    files = sorted(root.glob("*.yaml"))
    if not files:
        raise SourceError(f"loldrivers: no *.yaml files under {path}")

    for file in files:
        try:
            entry = yaml.load(file.read_text(encoding="utf-8"), Loader=_Loader)
        except (yaml.YAMLError, UnicodeDecodeError) as exc:
            raise SourceError(
                f"loldrivers: {file.name} failed to parse: {exc}"
            ) from exc
        if not isinstance(entry, dict):
            continue

        text = normalise(_render(entry))
        if len(text) < _MIN_CHARS:
            continue
        yield Document(
            text=text,
            source="loldrivers",
            register=Register.ADVERSARY,
            side=Side.RED,
            ident=file.stem,
        )


SPEC = SourceSpec(
    name="loldrivers",
    license=(
        "Apache-2.0 (LOLDrivers project; LICENSE is copied into the cache). "
        "The MitreID fields are MITRE ATT&CK, reproduced under MITRE's terms "
        "of use."
    ),
    url=_REPO,
    register=Register.ADVERSARY,
    side=Side.RED,
    fetch=_fetch,
    documents=_documents,
    expect_min_docs=500,
    notes=(
        "One document per catalogued vulnerable or malicious Windows kernel "
        "driver: category, ATT&CK technique, sc.exe load command, then every "
        "known sample with its SHA-256, PE metadata, section entropies, import "
        "table, Rich PE header hash, Authentihash and Authenticode signer. "
        "Detection references (Sigma, Sysmon, YARA) are included when present. "
        "Full X.509 certificate chains are omitted to control document size; "
        "signer names and serial numbers are kept. Samples are capped at "
        f"{_MAX_SAMPLES} per driver to prevent near-duplicate bloat from "
        "entries with dozens of recompiled variants."
    ),
)
