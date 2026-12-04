"""MITRE CAR (Cyber Analytics Repository) — detection analytics with
multi-platform implementations mapped to ATT&CK. DETECTION register, BLUE side.

CAR occupies a unique position in the corpus: it bridges MITRE's ATT&CK
taxonomy — which the ``attack`` adapter already supplies as technique prose and
procedure descriptions — with concrete, executable detection logic in multiple
query languages. Where Sigma gives the corpus three thousand rules in one
notation and Splunk gives it another thousand in SPL, CAR gives one analytic
in pseudocode, Splunk SPL, Elastic EQL, LogPoint and sometimes Sigma *at once*,
all written to detect the same behaviour, all mapping back to the same
``T####`` identifier. That is the join no other source makes: the ability to
see that ``EventCode=1 Image="*\\procdump*.exe" CommandLine="*lsass*"`` in SPL
and ``exe = "procdump*.exe" and command_line = "*lsass*"`` in pseudocode are
the same detection, labelled ``CAR-2019-07-002``, covering ``T1003.001``.

The register balance shows why the DETECTION side benefits from this. The v9
corpus has 42,368 detection documents (24.8% of total), dominated by Sigma's
YAML format. Adding KQL from Azure Sentinel and osquery SQL from other
adapters broadens the *surface forms* a detection can take. CAR bridges those
forms explicitly: its pseudocode is a Rosetta Stone between the platform-specific
implementations, and by keeping all translations in a single document the model
learns to reason *across* query languages rather than within one.

**Granularity: one document per analytic.** A CAR analytic is a single
detection idea — "Lsass Process Dump via Procdump" — with one or more
implementations in different query languages. Splitting by implementation
would destroy the cross-language binding that is the entire point of including
this source. The analytic ID (``CAR-2019-07-002``) and the ATT&CK technique
IDs appear once at the top and again beside each implementation, the same
density strategy used by :mod:`~training.corpus.sources.lolbas`.

**What is kept and what is dropped.** The ``coverage`` block (ATT&CK technique
and subtechnique IDs with tactic references), the ``description``, every
``implementation`` with its ``code`` block, and the ``d3fend_mappings`` are all
included. ``unit_tests`` are trimmed to their descriptions only — the full
replay commands are Splunk Attack Range invocations, not detection logic, and
they repeat the same ``python attack_range.py`` boilerplate across dozens of
analytics. ``contributors`` are omitted: a roster of named individuals with
email addresses is not detection logic, and assembling it into training data
serves no purpose this corpus was built for. The ``data_model_references`` are
kept as short labels because they name the CAR data model objects
(``process/create/exe``) the analytic operates on, which is the kind of
vocabulary a detection model needs.

**Licence.** Apache-2.0, stated in ``LICENSE.txt`` at the repository root. The
ATT&CK technique and tactic identifiers are MITRE's, reproduced under the same
terms of use carried by the ``attack`` adapter.

Upstream: https://github.com/mitre-attack/car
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

_REPO = "https://github.com/mitre-attack/car"
_TARBALL = "https://codeload.github.com/mitre-attack/car/tar.gz/refs/heads/master"

_MEMBER = re.compile(r"^[^/]+/analytics/(CAR-\d{4}-\d{2}-\d{3}\.yaml)$")
_LICENSE_MEMBER = re.compile(r"^[^/]+/(LICENSE\.txt)$")

_MARKER = ".fetched.json"
_MIN_FILES = 50
_MIN_CHARS = 200
_MAX_MEMBER_BYTES = 4 * 1024 * 1024
_TIMEOUT = 120


def _fetch(cache_dir: Path) -> Path:
    """Download and unpack CAR analytics into *cache_dir*. Idempotent."""
    cache_dir.mkdir(parents=True, exist_ok=True)
    analytics_dir = cache_dir / "analytics"
    marker = cache_dir / _MARKER
    if marker.is_file() and analytics_dir.is_dir():
        return cache_dir

    archive = cache_dir / ".download.tar.gz"
    written = 0
    try:
        try:
            net.download(_TARBALL, archive, timeout=_TIMEOUT)
        except net.NetworkError as exc:
            raise SourceError(f"car: {exc}") from exc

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
                            with stream, (cache_dir / lic.group(1)).open("wb") as out:
                                shutil.copyfileobj(stream, out, 1 << 20)
                        continue

                    match = _MEMBER.match(member.name)
                    if match is None:
                        continue
                    stream = tar.extractfile(member)
                    if stream is None:
                        continue
                    analytics_dir.mkdir(parents=True, exist_ok=True)
                    filename = match.group(1)
                    with stream, (analytics_dir / filename).open("wb") as out:
                        shutil.copyfileobj(stream, out, 1 << 20)
                    written += 1
        except tarfile.TarError as exc:
            raise SourceError(
                f"car: malformed tarball from {_TARBALL}: {exc}"
            ) from exc
    finally:
        archive.unlink(missing_ok=True)

    if written < _MIN_FILES:
        raise SourceError(
            f"car: only {written} analytics YAML files extracted "
            f"(expected >= {_MIN_FILES}). The upstream repo layout may have "
            "changed; check the archive structure."
        )

    marker.write_text(
        json.dumps(
            {
                "url": _TARBALL,
                "repo": _REPO,
                "fetched_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "analytics_files": written,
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


def _render_coverage(coverage: list[dict[str, Any]]) -> list[str]:
    """Render ATT&CK coverage entries as text lines."""
    lines: list[str] = []
    for entry in coverage:
        technique = _as_text(entry.get("technique"))
        if not technique:
            continue
        tactics = entry.get("tactics") or []
        subtechniques = entry.get("subtechniques") or []
        cov_level = _as_text(entry.get("coverage"))

        parts = [f"ATT&CK {technique}"]
        if subtechniques:
            subs = ", ".join(_as_text(s) for s in subtechniques if _as_text(s))
            if subs:
                parts.append(f"(subtechniques: {subs})")
        if tactics:
            tac_str = ", ".join(_as_text(t) for t in tactics if _as_text(t))
            if tac_str:
                parts.append(f"tactics: {tac_str}")
        if cov_level:
            parts.append(f"coverage: {cov_level}")
        lines.append("  " + " — ".join(parts))
    return lines


def _render_implementation(impl: dict[str, Any]) -> list[str]:
    """Render one implementation block: name, type, description, then the code."""
    lines: list[str] = []
    name = _as_text(impl.get("name"))
    impl_type = _as_text(impl.get("type"))
    description = _as_text(impl.get("description"))
    code = _as_text(impl.get("code"))
    data_model = _as_text(impl.get("data_model"))

    header_parts: list[str] = []
    if name:
        header_parts.append(name)
    if impl_type:
        header_parts.append(f"[{impl_type}]")
    if data_model:
        header_parts.append(f"({data_model})")

    if header_parts:
        lines.append(" ".join(header_parts))
    if description:
        lines.append(description)
    if code:
        lines.append("")
        lines.append(code.rstrip())
        lines.append("")
    return lines


def _render(analytic: dict[str, Any]) -> str:
    """Assemble one CAR analytic into a training document."""
    car_id = _as_text(analytic.get("id"))
    title = _as_text(analytic.get("title"))
    description = _as_text(analytic.get("description"))
    platforms = analytic.get("platforms") or []
    analytic_types = analytic.get("analytic_types") or []
    coverage = analytic.get("coverage") or []
    implementations = analytic.get("implementations") or []
    data_model_refs = analytic.get("data_model_references") or []
    d3fend = analytic.get("d3fend_mappings") or []

    if not car_id or not title:
        return ""

    lines: list[str] = []

    # Opening line: CAR ID and title together
    lines.append(f"{car_id}: {title}")
    lines.append("")

    # Platforms and analytic type
    meta_parts: list[str] = []
    if platforms:
        meta_parts.append(f"platforms: {', '.join(_as_text(p) for p in platforms)}")
    if analytic_types:
        meta_parts.append(
            f"analytic type: {', '.join(_as_text(t) for t in analytic_types)}"
        )
    if meta_parts:
        lines.append("; ".join(meta_parts))

    # ATT&CK coverage
    if coverage:
        lines.append("")
        lines.append("ATT&CK coverage:")
        lines.extend(_render_coverage(coverage))

    # Description
    if description:
        lines.append("")
        lines.append(description.rstrip())

    # Data model references
    if data_model_refs:
        refs = [_as_text(r) for r in data_model_refs if _as_text(r)]
        if refs:
            lines.append("")
            lines.append(f"data model: {', '.join(refs)}")

    # Implementations — this is the core payload
    if implementations:
        lines.append("")
        lines.append("implementations:")
        lines.append("")
        for i, impl in enumerate(implementations):
            if not isinstance(impl, dict):
                continue
            block = _render_implementation(impl)
            if block:
                lines.extend(block)
                if i < len(implementations) - 1:
                    lines.append("---")
                    lines.append("")

    # D3FEND mappings
    if d3fend:
        d3_labels = []
        for mapping in d3fend:
            if isinstance(mapping, dict):
                label = _as_text(mapping.get("label"))
                d3_id = _as_text(mapping.get("id"))
                if label and d3_id:
                    d3_labels.append(f"{label} ({d3_id})")
                elif label:
                    d3_labels.append(label)
        if d3_labels:
            lines.append("")
            lines.append(f"D3FEND: {', '.join(d3_labels)}")

    return "\n".join(lines)


def _documents(path: Path) -> Iterator[Document]:
    """Yield one :class:`Document` per CAR analytic, in a stable order."""
    root = path / "analytics" if (path / "analytics").is_dir() else path
    files = sorted(root.glob("CAR-*.yaml"))
    if not files:
        raise SourceError(f"car: no CAR-*.yaml files under {path}")

    for file in files:
        try:
            raw = file.read_text(encoding="utf-8")
            analytic = yaml.load(raw, Loader=_Loader)
        except (yaml.YAMLError, UnicodeDecodeError) as exc:
            raise SourceError(f"car: {file.name} failed to parse: {exc}") from exc
        if not isinstance(analytic, dict):
            continue

        text = normalise(_render(analytic))
        if len(text) < _MIN_CHARS:
            continue

        car_id = _as_text(analytic.get("id"))
        yield Document(
            text=text,
            source="car",
            register=Register.DETECTION,
            side=Side.BLUE,
            ident=car_id or file.stem,
        )


SPEC = SourceSpec(
    name="car",
    license=(
        "Apache-2.0 (MITRE Cyber Analytics Repository; LICENSE.txt copied into "
        "the cache). ATT&CK technique and tactic identifiers are MITRE's, "
        "reproduced under MITRE's terms of use."
    ),
    url=_REPO,
    register=Register.DETECTION,
    side=Side.BLUE,
    fetch=_fetch,
    documents=_documents,
    expect_min_docs=50,
    notes=(
        "One document per CAR analytic. Each document opens with the CAR ID "
        "and title, lists ATT&CK coverage (technique and subtechnique IDs with "
        "tactic references and coverage level), the analytic description, data "
        "model references, then every implementation: pseudocode, Splunk SPL, "
        "Elastic EQL, LogPoint, and Sigma, each with its own code block "
        "preserved exactly. The multi-platform implementations in a single "
        "document are the reason this source exists: the model learns to "
        "translate detection logic across query languages, not just within one."
    ),
)
