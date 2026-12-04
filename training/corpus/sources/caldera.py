"""MITRE Caldera Stockpile — adversary emulation abilities. ADVERSARY register, RED side.

Caldera is MITRE's own adversary emulation framework, and Stockpile is its
default abilities plugin: 209 concrete procedures for executing ATT&CK
techniques from an automated agent. Each ability is a YAML file that binds
a technique id, a tactic, a human description of what the ability does, and
the actual shell commands an operator — or the Caldera agent itself — would
run on a compromised host. The commands span PowerShell, sh and cmd across
Windows, Linux and macOS.

This corpus already has MITRE ATT&CK technique prose (the ``attack`` adapter)
and Atomic Red Team test cases (the ``atomic`` adapter). Caldera Stockpile
fills the gap between them. ATT&CK says *what* a technique is; Atomic says
*how to test* for it in a harness; Caldera says *how to execute* it as an
agent in an operation. The difference is not academic: Atomic tests are
parameterised scripts designed for a runner, with prerequisite checks and
cleanup blocks that exist to make the test idempotent. Caldera abilities are
agent-ready commands designed to be chained: they have parsers that extract
facts (a hostname, a credential, a file path) from the output and feed them
into the next ability in the operation plan. That plan-execute-parse-chain
shape is exactly the shape this project's own TRAJECTORY register encodes in
its wire protocol, so the vocabulary and structure Caldera teaches are the
vocabulary and structure the model meets again at serving time.

The register is ADVERSARY rather than TRAJECTORY because the abilities are
not full trajectories — they are single steps, each with its own technique
binding and platform commands. But they are the richest single-step adversary
content in the corpus: every ability carries both the ATT&CK reference *and*
the executable command, in the same document, without the test-harness
scaffolding that pads Atomic's documents.

**Two YAML schemas coexist.** The majority of abilities (190 of 209 at fetch
time) use the "new" schema: ``technique`` is a nested mapping with
``attack_id`` and ``name``; commands live under ``platforms.<os>.<executor>.command``.
Nineteen use the "old" schema: ``technique_id`` and ``technique_name`` are
top-level keys; commands live under ``executors[].command`` with a ``platform``
field on each executor. Both schemas carry the same information and both are
handled.

**Each YAML file is a YAML list.** The document opens with ``---`` and the
top-level value is a list (usually of one entry, occasionally two). The
adapter iterates the list rather than assuming a single entry.

**Caldera variable syntax is preserved.** Commands contain ``#{variable.name}``
placeholders that Caldera's planner fills at runtime — ``#{host.user.name}``,
``#{server}``, ``#{remote.ssh.cmd}``. These are analogous to LOLBAS's
``{PATH_ABSOLUTE:.dll}`` and Atomic's ``$AtomicFolder`` and are left verbatim:
they are the surface form the tokenizer should learn, and replacing them would
destroy the distinction between a parameterised command and a literal one.

**Licence.** Apache-2.0. Read from the repository's own ``LICENSE`` file, which
is the verbatim Apache License 2.0 text. The ``LICENSE`` file is copied into
the cache.

Upstream: https://github.com/mitre/stockpile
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

from training.corpus import net
from training.corpus.source import (
    Document,
    Register,
    Side,
    SourceError,
    SourceSpec,
    normalise,
)

try:
    from yaml import CSafeLoader as _Loader  # type: ignore[attr-defined]
except ImportError:
    from yaml import SafeLoader as _Loader  # type: ignore[assignment]

__all__ = ["SPEC"]

_REPO = "https://github.com/mitre/stockpile"
_TARBALL = "https://codeload.github.com/mitre/stockpile/tar.gz/refs/heads/master"

_ABILITIES_PREFIX = re.compile(r"^[^/]+/data/abilities/([A-Za-z0-9_-]+)/([A-Za-z0-9._-]+\.yml)$")
_ROOTED_LICENSE = re.compile(r"^[^/]+/LICENSE$")

_MAX_MEMBER_BYTES = 16 * 1024 * 1024
_MARKER = ".fetched.json"
_MIN_FILES = 150
_MIN_CHARS = 120

_EXECUTOR_LABELS = {
    "sh": "shell (sh)",
    "psh": "PowerShell",
    "cmd": "cmd.exe",
    "proc": "proc",
}


def _fetch(cache_dir: Path) -> Path:
    """Download the Stockpile tarball and extract ability YAML files."""
    cache_dir.mkdir(parents=True, exist_ok=True)
    abilities_dir = cache_dir / "abilities"
    marker = cache_dir / _MARKER
    if marker.is_file() and abilities_dir.is_dir():
        return cache_dir

    archive = cache_dir / ".download.tar.gz"
    written = 0
    try:
        try:
            net.download(_TARBALL, archive, timeout=180)
        except net.NetworkError as exc:
            raise SourceError(f"caldera: {exc}") from exc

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

                    match = _ABILITIES_PREFIX.match(member.name)
                    if match is None:
                        continue
                    stream = tar.extractfile(member)
                    if stream is None:
                        continue
                    tactic, filename = match.group(1), match.group(2)
                    dest = abilities_dir / tactic
                    dest.mkdir(parents=True, exist_ok=True)
                    with stream, (dest / filename).open("wb") as out:
                        shutil.copyfileobj(stream, out, 1 << 20)
                    written += 1
        except tarfile.TarError as exc:
            raise SourceError(
                f"caldera: malformed tarball from {_TARBALL}: {exc}"
            ) from exc
    finally:
        archive.unlink(missing_ok=True)

    if written < _MIN_FILES:
        raise SourceError(
            f"caldera: only {written} ability files found (expected >= {_MIN_FILES}). "
            "The upstream layout has probably changed."
        )

    marker.write_text(
        json.dumps(
            {
                "url": _TARBALL,
                "repo": _REPO,
                "fetched_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "ability_files": written,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    return cache_dir


def _as_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value).strip()


def _render_new_schema(entry: dict[str, Any], tactic_dir: str) -> str:
    """Render an ability that uses the new schema (platforms/technique nested)."""
    name = _as_text(entry.get("name"))
    description = _as_text(entry.get("description"))
    tactic = _as_text(entry.get("tactic")) or tactic_dir

    technique = entry.get("technique") or {}
    attack_id = _as_text(technique.get("attack_id"))
    technique_name = _as_text(technique.get("name"))

    privilege = _as_text(entry.get("privilege"))

    lines: list[str] = []

    heading = name
    if attack_id:
        heading = f"{name}, ATT&CK {attack_id}"
    lines.append(f"Caldera ability: {heading}")

    if technique_name and attack_id:
        lines.append(f"technique: {technique_name} ({attack_id})")
    elif technique_name:
        lines.append(f"technique: {technique_name}")
    lines.append(f"tactic: {tactic}")
    if privilege:
        lines.append(f"privilege: {privilege}")
    lines.append("")

    if description:
        lines.append(description)
        lines.append("")

    platforms = entry.get("platforms") or {}
    for os_name in sorted(platforms):
        executors = platforms[os_name]
        if not isinstance(executors, dict):
            continue
        for executor_name, executor in executors.items():
            if not isinstance(executor, dict):
                continue
            command = _as_text(executor.get("command"))
            if not command:
                continue
            label = _EXECUTOR_LABELS.get(executor_name, executor_name)
            lines.append(f"[{os_name} / {label}]")
            lines.append(command)
            cleanup = _as_text(executor.get("cleanup"))
            if cleanup:
                lines.append(f"cleanup: {cleanup}")
            lines.append("")

    return "\n".join(lines)


def _render_old_schema(entry: dict[str, Any], tactic_dir: str) -> str:
    """Render an ability that uses the old schema (executors list / technique_id)."""
    name = _as_text(entry.get("name"))
    description = _as_text(entry.get("description"))
    tactic = _as_text(entry.get("tactic")) or tactic_dir

    attack_id = _as_text(entry.get("technique_id"))
    technique_name = _as_text(entry.get("technique_name"))
    privilege = _as_text(entry.get("privilege"))

    lines: list[str] = []

    heading = name
    if attack_id:
        heading = f"{name}, ATT&CK {attack_id}"
    lines.append(f"Caldera ability: {heading}")

    if technique_name and attack_id:
        lines.append(f"technique: {technique_name} ({attack_id})")
    elif technique_name:
        lines.append(f"technique: {technique_name}")
    lines.append(f"tactic: {tactic}")
    if privilege:
        lines.append(f"privilege: {privilege}")
    lines.append("")

    if description:
        lines.append(description)
        lines.append("")

    executors = entry.get("executors") or []
    for executor in executors:
        if not isinstance(executor, dict):
            continue
        command = _as_text(executor.get("command"))
        if not command:
            continue
        platform = _as_text(executor.get("platform")) or "unknown"
        executor_name = _as_text(executor.get("name"))
        label = _EXECUTOR_LABELS.get(executor_name, executor_name)
        lines.append(f"[{platform} / {label}]")
        lines.append(command)
        cleanup_items = executor.get("cleanup") or []
        if isinstance(cleanup_items, list):
            for cl in cleanup_items:
                cl_text = _as_text(cl)
                if cl_text:
                    lines.append(f"cleanup: {cl_text}")
        elif isinstance(cleanup_items, str) and cleanup_items.strip():
            lines.append(f"cleanup: {cleanup_items.strip()}")
        lines.append("")

    return "\n".join(lines)


def _render_entry(entry: dict[str, Any], tactic_dir: str) -> str:
    """Dispatch to the right renderer based on schema shape."""
    if "platforms" in entry:
        return _render_new_schema(entry, tactic_dir)
    if "executors" in entry:
        return _render_old_schema(entry, tactic_dir)
    return ""


def _documents(path: Path) -> Iterator[Document]:
    """Yield one Document per Caldera ability."""
    root = path / "abilities" if (path / "abilities").is_dir() else path
    files = sorted(root.glob("*/*.yml"))
    if not files:
        raise SourceError(f"caldera: no abilities/*/*.yml under {path}")

    for file in files:
        tactic_dir = file.parent.name
        try:
            raw = file.read_text(encoding="utf-8")
            docs = list(yaml.load_all(raw, Loader=_Loader))
        except (yaml.YAMLError, UnicodeDecodeError) as exc:
            raise SourceError(f"caldera: {file.name} failed to parse: {exc}") from exc

        for doc in docs:
            entries = doc if isinstance(doc, list) else [doc] if isinstance(doc, dict) else []
            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                ability_id = _as_text(entry.get("id"))
                name = _as_text(entry.get("name"))
                if not name:
                    continue

                text = normalise(_render_entry(entry, tactic_dir))
                if len(text) < _MIN_CHARS:
                    continue
                yield Document(
                    text=text,
                    source="caldera",
                    register=Register.ADVERSARY,
                    side=Side.RED,
                    ident=f"{tactic_dir}/{ability_id or file.stem}",
                )


SPEC = SourceSpec(
    name="caldera",
    license="Apache-2.0 (MITRE Caldera Stockpile; LICENSE copied into the cache)",
    url=_REPO,
    register=Register.ADVERSARY,
    side=Side.RED,
    fetch=_fetch,
    documents=_documents,
    expect_min_docs=150,
    notes=(
        "One document per Caldera ability: technique name, ATT&CK id, tactic, "
        "description, then the executable commands per platform and executor. "
        "Both the new schema (platforms/technique nested) and old schema "
        "(executors list/technique_id) are handled. Caldera #{variable} "
        "placeholders are preserved. Only data/abilities/ from the Stockpile "
        "plugin is extracted."
    ),
)
