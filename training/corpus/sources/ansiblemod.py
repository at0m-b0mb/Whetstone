"""Ansible module documentation — infrastructure-as-code CLI. SHELL register, BLUE side.

Ansible modules are the building blocks of infrastructure automation: each
module is invoked from the command line (``ansible -m <module> -a '...'``) or
from a playbook, and its documentation includes usage examples, parameter
tables, and return values. This is SHELL text because the model must learn to
invoke modules with correct parameters — the same skill as filling command
flags, applied to a different surface syntax (YAML key-value pairs).

The source is the ansible/ansible repository's ``lib/ansible/modules/``
directory, where each ``.py`` file contains a ``DOCUMENTATION``, ``EXAMPLES``,
and ``RETURN`` YAML block in its docstring constants. These blocks are the
canonical module reference.

**Side: BLUE.** Ansible is a defensive/operational tool — configuration
management, patching, compliance enforcement. The model seeing module
invocations teaches it how to harden and audit systems, which is the blue
side of a purple-team corpus.

**Licence.** GPL-3.0-or-later. Declared in the repository's ``COPYING`` file.

Upstream: https://github.com/ansible/ansible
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

import yaml

try:
    from yaml import CSafeLoader as _Loader  # type: ignore[attr-defined]
except ImportError:
    from yaml import SafeLoader as _Loader  # type: ignore[assignment]

from ..net import download
from ..source import Document, Register, Side, SourceError, SourceSpec, normalise

__all__ = ["SPEC"]

_REPO = "https://github.com/ansible/ansible"
_TARBALL = (
    "https://codeload.github.com/ansible/ansible"
    "/tar.gz/refs/heads/devel"
)

_MARKER = ".fetched.json"
_MIN_FILES = 50
_MIN_CHARS = 300
_MAX_MEMBER_BYTES = 1 * 1024 * 1024

_MODULES_PREFIX = "lib/ansible/modules/"

_DOC_RE = re.compile(
    r"""(?:^|\n)DOCUMENTATION\s*=\s*(?:r?'''|r?\"\"\")\s*\n(.*?)\n\s*(?:'''|\"\"\")""",
    re.DOTALL,
)
_EXAMPLES_RE = re.compile(
    r"""(?:^|\n)EXAMPLES\s*=\s*(?:r?'''|r?\"\"\")\s*\n(.*?)\n\s*(?:'''|\"\"\")""",
    re.DOTALL,
)


def _fetch(cache_dir: Path) -> Path:
    cache_dir.mkdir(parents=True, exist_ok=True)
    mods_dir = cache_dir / "modules"
    marker = cache_dir / _MARKER
    if marker.is_file() and mods_dir.is_dir() and any(mods_dir.iterdir()):
        return cache_dir

    archive = cache_dir / ".download.tar.gz"
    written = 0
    try:
        try:
            download(_TARBALL, archive, timeout=600)
        except Exception as exc:
            raise SourceError(f"ansiblemod: fetch failed: {exc}") from exc

        mods_dir.mkdir(parents=True, exist_ok=True)
        with tarfile.open(archive, "r:gz") as tar:
            for member in tar:
                if not member.isfile():
                    continue
                if member.size > _MAX_MEMBER_BYTES:
                    continue
                if not member.name.endswith(".py"):
                    continue
                parts = Path(member.name).parts
                if len(parts) < 2:
                    continue
                if any(p in ("..", "") or os.path.isabs(p) for p in parts):
                    continue

                # Copy licence
                if parts[-1].upper() in ("COPYING", "LICENSE"):
                    stream = tar.extractfile(member)
                    if stream is not None:
                        with stream, (cache_dir / "LICENSE").open("wb") as out:
                            shutil.copyfileobj(stream, out, 1 << 20)
                    continue

                relative = "/".join(parts[1:])
                if not relative.startswith(_MODULES_PREFIX):
                    continue

                filename = parts[-1]
                if filename.startswith("_") or filename.startswith("."):
                    continue
                if filename == "__init__.py":
                    continue

                stream = tar.extractfile(member)
                if stream is None:
                    continue
                with stream, (mods_dir / filename).open("wb") as out:
                    shutil.copyfileobj(stream, out, 1 << 20)
                written += 1
    finally:
        archive.unlink(missing_ok=True)

    if written < _MIN_FILES:
        raise SourceError(
            f"ansiblemod: only {written} module files found "
            f"(expected >= {_MIN_FILES}). "
            "The upstream layout may have changed."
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


def _extract_yaml_block(pattern: re.Pattern[str], source: str) -> str:
    match = pattern.search(source)
    if match is None:
        return ""
    raw = match.group(1)
    try:
        data = yaml.load(raw, Loader=_Loader)
    except yaml.YAMLError:
        return raw
    if isinstance(data, str):
        return data
    return raw


def _render(stem: str, source: str) -> str:
    doc_text = _extract_yaml_block(_DOC_RE, source)
    examples_text = _extract_yaml_block(_EXAMPLES_RE, source)

    if not doc_text and not examples_text:
        return ""

    lines = [f"ansible module: {stem}", ""]
    if doc_text:
        lines.append(doc_text.strip())
        lines.append("")
    if examples_text:
        lines.append("Examples:")
        lines.append(examples_text.strip())
        lines.append("")
    return normalise("\n".join(lines))


def _documents(path: Path) -> Iterator[Document]:
    mods_dir = path / "modules"
    root = mods_dir if mods_dir.is_dir() else path
    files = sorted(
        f for f in root.glob("*.py")
        if not f.name.startswith("_")
        and not f.name.startswith(".")
        and f.name != "__init__.py"
    )
    if not files:
        raise SourceError(f"ansiblemod: no .py module files under {root}")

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
            source="ansiblemod",
            register=Register.SHELL,
            side=Side.BLUE,
            ident=file.stem,
        )


SPEC = SourceSpec(
    name="ansiblemod",
    license=(
        "GPL-3.0-or-later (ansible/ansible; COPYING file in the repository)"
    ),
    url=_REPO,
    register=Register.SHELL,
    side=Side.BLUE,
    fetch=_fetch,
    documents=_documents,
    expect_min_docs=50,
    notes=(
        "Ansible module documentation extracted from Python source: "
        "DOCUMENTATION + EXAMPLES YAML blocks from each module file. "
        "Infrastructure-as-code invocations for the BLUE side. "
        "GPL-3.0 licence."
    ),
)
