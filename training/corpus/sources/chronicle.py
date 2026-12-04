"""Google Chronicle detection rules in YARA-L 2.0. DETECTION register, BLUE side.

YARA-L is not YARA. The name and the ``rule`` keyword are where the resemblance
ends. YARA matches byte patterns in files; YARA-L matches event patterns in
telemetry. A YARA-L rule has ``events`` (UDM field predicates), ``match``
(grouping and windowing), ``outcome`` (risk scores, arrays of context), and
``condition`` (thresholds over matched groups) -- none of which exist in YARA,
and none of which the existing :mod:`~training.corpus.sources.yara` adapter
teaches the tokenizer.

The corpus already contains YARA rules (byte signatures), Sigma rules (YAML
detection logic), Splunk SPL, Elastic EQL, Falco conditions, Zeek scripts,
Suricata rules, Panther Python, and Wazuh XML. Each is a surface form the
model must read when it encounters it. YARA-L is another such form, used by
Google's security operations platform (formerly Chronicle SIEM), and it is
absent from the corpus. Adding it means the DETECTION register covers the
major cloud SIEM query languages: Splunk SPL, Elastic KQL/EQL, and now
Chronicle YARA-L.

**What the rules look like.** Each ``.yaral`` file is one self-contained
detection rule. The ``meta`` section carries the rule name, author,
description, severity, MITRE ATT&CK references, data source, and platform.
The ``events`` section is the detection logic: UDM field comparisons using
dot-path references like ``$e.metadata.product_event_type``. The ``match``
section groups by a variable over a time window. The ``outcome`` section
computes risk scores and collects context arrays. The ``condition`` section
is a threshold expression. This is real, deployable detection logic -- not
prose about detection.

**Scope.** The ``rules/community/`` tree only. The repository also carries
``rules/_deprecated/`` (538 rules at the time of writing) which are
superseded or withdrawn. Deprecated rules would add volume but would also
teach the model patterns that the maintainers themselves have abandoned --
the detection equivalent of training on code that was reverted. The community
tree (410 rules) is the curated, maintained corpus.

**The licence block is stripped.** Every rule opens with a 15-line Apache-2.0
copyright boilerplate comment that is identical across all 410 files. That is
605 tokens of furniture per document, or ~248,000 tokens of pure duplicate
across the source -- roughly a full epoch's worth of memorised boilerplate
the model gains nothing from. The licence *declaration* is in :data:`SPEC`
where the build enforces it; the block-comment repetition is not the
declaration, it is the same decorative preamble that
:mod:`training.corpus.boilerplate` exists to strip from prose registers.
Removing it here, at the source, is cheaper than stripping it after.

**One document per rule file.** Each ``.yaral`` file is a complete, coherent
detection: a single ``rule`` block with its ``meta``, ``events``, ``match``,
``outcome`` and ``condition`` sections. Splitting would sever the binding
between the detection logic and its metadata; merging would destroy the
one-rule-per-document granularity that makes the dedup pass and the build
report meaningful.

**Whitespace is the document.** YARA-L encodes its structure in indentation:
a ``$e.metadata.vendor_name`` inside an ``events`` block at two spaces, an
``outcome`` variable at two spaces. :func:`~training.corpus.source.normalise`
preserves horizontal whitespace by contract, the same guarantee Sigma's
indentation and the SHELL register's column alignment depend on. Nothing
here reformats the rule text.

Upstream: https://github.com/chronicle/detection-rules (Apache-2.0)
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

_REPO = "https://github.com/chronicle/detection-rules"
_TARBALL = (
    "https://codeload.github.com/chronicle/detection-rules"
    "/tar.gz/refs/heads/main"
)

#: Only the community rules tree. Deprecated rules are excluded because
#: they teach patterns the maintainers themselves withdrew.
_RULES_PREFIX = "rules/community/"

#: Match .yaral files under the community rules tree. The archive root is
#: an arbitrary directory name (the repo-ref slug), so the first segment
#: is skipped and the rest must start with _RULES_PREFIX.
_MEMBER = re.compile(
    r"^[^/]+/rules/community/(.+\.yaral)$"
)

#: Rooted licence file to copy into the cache for provenance.
_LICENSE_MEMBER = re.compile(r"^[^/]+/LICENSE$")

#: The Apache-2.0 boilerplate block that opens every rule. Stripped because
#: it is identical across all files and would be pure duplicate tokens.
_LICENSE_BLOCK = re.compile(
    r"/\*\s*\n"
    r"(?:\s*\*.*\n)*?"
    r"\s*\*/\s*\n*",
)

#: Written last so its presence means extraction completed.
_MARKER = ".fetched.json"

_MAX_MEMBER_BYTES = 4 * 1024 * 1024

#: 410 community rules at the time of writing. Floor catches a layout change.
_MIN_FILES = 100

#: A real rule is at least a few hundred characters after boilerplate removal.
_MIN_CHARS = 100


def _fetch(cache_dir: Path) -> Path:
    """Download and unpack community YARA-L rules. Idempotent."""
    cache_dir.mkdir(parents=True, exist_ok=True)
    rules_dir = cache_dir / "rules"
    marker = cache_dir / _MARKER
    if marker.is_file() and rules_dir.is_dir():
        return cache_dir

    archive = cache_dir / ".download.tar.gz"
    written = 0
    try:
        try:
            net.download(_TARBALL, archive, timeout=180)
        except net.NetworkError as exc:
            raise SourceError(f"chronicle: {exc}") from exc

        try:
            with tarfile.open(archive, mode="r|gz") as tar:
                for member in tar:
                    if not member.isfile():
                        continue
                    if member.size > _MAX_MEMBER_BYTES:
                        continue

                    # Copy LICENSE into the cache for provenance.
                    if _LICENSE_MEMBER.match(member.name):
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

                    # Rebuild the path from the validated capture group, never
                    # from the archive's own name. This prevents path traversal.
                    rel = match.group(1)
                    dest = rules_dir / rel
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    with stream, dest.open("wb") as out:
                        shutil.copyfileobj(stream, out, 1 << 20)
                    written += 1
        except tarfile.TarError as exc:
            raise SourceError(
                f"chronicle: malformed tarball from {_TARBALL}: {exc}"
            ) from exc
    finally:
        archive.unlink(missing_ok=True)

    if written < _MIN_FILES:
        raise SourceError(
            f"chronicle: only {written} .yaral files matched "
            f"rules/community/**/*.yaral in the tarball (expected >= "
            f"{_MIN_FILES}). The upstream layout has probably changed."
        )

    marker.write_text(
        json.dumps(
            {
                "url": _TARBALL,
                "repo": _REPO,
                "fetched_utc": datetime.now(timezone.utc).isoformat(
                    timespec="seconds"
                ),
                "rule_files": written,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    return cache_dir


def _strip_license_block(text: str) -> str:
    """Remove the Apache-2.0 boilerplate comment from the top of a rule."""
    return _LICENSE_BLOCK.sub("", text, count=1).lstrip("\n")


def _extract_meta(text: str, key: str) -> str:
    """Pull a value from the meta section of a YARA-L rule.

    Looks for ``key = "value"`` inside the ``meta:`` block. Returns the
    unquoted value, or empty string if not found.
    """
    pattern = re.compile(
        rf'^\s*{re.escape(key)}\s*=\s*"([^"]*)"',
        re.MULTILINE,
    )
    m = pattern.search(text)
    return m.group(1).strip() if m else ""


def _documents(path: Path) -> Iterator[Document]:
    """Yield one Document per YARA-L community rule, in stable order."""
    rules_dir = path / "rules" if (path / "rules").is_dir() else path
    files = sorted(rules_dir.rglob("*.yaral"))
    if not files:
        raise SourceError(f"chronicle: no .yaral files under {path}")

    for file in files:
        try:
            raw = file.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue

        body = _strip_license_block(raw)
        if not body.strip():
            continue

        # Build a header from meta fields for context.
        description = _extract_meta(body, "description")
        severity = _extract_meta(body, "severity")
        mitre_tactic = _extract_meta(body, "mitre_attack_tactic")
        mitre_technique = _extract_meta(body, "mitre_attack_technique")
        mitre_id = _extract_meta(body, "mitre_attack_technique_id")
        data_source = _extract_meta(body, "data_source")
        platform = _extract_meta(body, "platform")
        rule_name = _extract_meta(body, "rule_name")

        # Compose a brief preamble that binds the YARA-L syntax to its
        # purpose, without duplicating what the meta section already states.
        preamble_parts: list[str] = []
        if rule_name:
            preamble_parts.append(
                f"Chronicle YARA-L detection rule: {rule_name}."
            )
        if description:
            preamble_parts.append(description)
        tags: list[str] = []
        if mitre_tactic:
            tags.append(f"tactic: {mitre_tactic}")
        if mitre_technique:
            tag = f"technique: {mitre_technique}"
            if mitre_id:
                tag += f" ({mitre_id})"
            tags.append(tag)
        if severity:
            tags.append(f"severity: {severity}")
        if data_source:
            tags.append(f"data source: {data_source}")
        if platform:
            tags.append(f"platform: {platform}")
        if tags:
            preamble_parts.append(", ".join(tags) + ".")

        preamble = "\n".join(preamble_parts)
        text = f"{preamble}\n\n{body}" if preamble else body

        text = normalise(text)
        if len(text) < _MIN_CHARS:
            continue

        # Use relative path under rules/ as ident for stable, readable
        # build report entries.
        try:
            ident = str(file.relative_to(rules_dir))
        except ValueError:
            ident = file.name

        yield Document(
            text=text,
            source="chronicle",
            register=Register.DETECTION,
            side=Side.BLUE,
            ident=ident,
        )


SPEC = SourceSpec(
    name="chronicle",
    license=(
        "Apache-2.0 (Google LLC; LICENSE is copied into the cache). "
        "The per-file copyright headers state: "
        '"Copyright 2023 Google LLC, Licensed under the Apache License, '
        'Version 2.0".'
    ),
    url=_REPO,
    register=Register.DETECTION,
    side=Side.BLUE,
    fetch=_fetch,
    documents=_documents,
    expect_min_docs=200,
    notes=(
        "One document per YARA-L 2.0 rule from the community/ tree. "
        "Each rule is a complete detection: meta (name, description, "
        "MITRE ATT&CK references, severity, data source), events (UDM "
        "field predicates), match (grouping and windowing), outcome "
        "(risk scores and context arrays), and condition (thresholds). "
        "The 15-line Apache-2.0 boilerplate comment is stripped from "
        "every file; the licence declaration is in this SPEC. "
        "Deprecated rules are excluded: they teach withdrawn patterns. "
        "Rule text is preserved exactly as written, whitespace included."
    ),
)
