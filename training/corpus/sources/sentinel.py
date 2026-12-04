"""Microsoft Azure Sentinel analytics and hunting queries — KQL for the DETECTION register.

This source adds an entire query language the corpus has never seen. The existing
detection register contains Sigma YAML, Elastic EQL/KQL/ES|QL, Splunk SPL,
Falco's sysdig filter expressions, Suricata IDS signatures, Yara rules, Zeek
scripts, Panther Python and Wazuh XML — but no Kusto Query Language. KQL is the
primary detection surface for every organization running Microsoft Sentinel, and
the gap is not academic: an operator who asks the model to write or explain a
Sentinel rule today gets a Sigma translation or a vague paraphrase, because the
tokenizer has never met the form ``SecurityEvent | where EventID == 4688 |
where ParentProcessName has "cmd.exe"`` and cannot emit it.

The Azure-Sentinel repository ships roughly 900 analytics rules (``Detections/``)
and 500 hunting queries (``Hunting Queries/``), together more than 1,400
documents. Each is a YAML file whose ``query`` field holds the KQL that runs in
the customer's Log Analytics workspace — not an abstract schema, but the actual
detection as deployed. The YAML metadata around it carries:

- ``name`` and ``description``: what the detection looks for and why.
- ``severity``: Informational, Low, Medium, High.
- ``requiredDataConnectors``: which log sources must be enabled.
- ``tactics``: ATT&CK tactics (Initial Access, Execution, ...).
- ``relevantTechniques``: ATT&CK technique ids (T1078, T1059, ...).
- ``queryFrequency`` and ``queryPeriod``: how often and how far back.
- ``triggerOperator`` / ``triggerThreshold``: the alert condition.

The KQL itself uses Log Analytics table names (``SecurityEvent``,
``SigninLogs``, ``AzureActivity``, ``CommonSecurityLog``, ``Syslog``,
``OfficeActivity``), column names that are unique to each connector, pipe
operators (``| where``, ``| summarize``, ``| extend``, ``| project``), and
``let`` bindings that build multi-stage pipelines. Those surface forms are
exactly the kind of token the BPE measurement was designed around: gpt2 handled
them by chance, while a domain tokenizer trained without them would fragment
every pipe stage into sub-word noise.

**Granularity: one document per YAML file.** Each rule or hunting query is a
self-contained detection with its own KQL, its own description and its own
ATT&CK mapping. They are small enough (median ~2 KB rendered) that splitting
would produce fragments, and large enough that combining would dilute the
per-document ATT&CK binding — a technique id sitting beside the query that
implements it, in the same window, which is the pairing the tokenizer
measurement showed matters.

**The query is the payload.** It is emitted flush-left and unindented in the
rendered document, with ``normalise()`` preserving horizontal whitespace by
contract. KQL's pipe alignment, ``let`` bindings, inline comments and multi-line
``dynamic([...])`` literals all survive. Nothing is reformatted.

**Licence: MIT.** The repository's ``LICENSE`` file is the MIT license text,
and the README states it. It is copied into the cache for offline
verification. MIT places no restriction on research use.

**The download is large.** The Azure-Sentinel repository is a monorepo of
analytic rules, hunting queries, workbooks, notebooks, playbooks, parsers and
data connectors — the tarball is roughly 150 MB. Only the ``Detections/`` and
``Hunting Queries/`` trees are extracted; everything else is discarded during
the streaming pass. The archive is deleted once unpacked.

Upstream: https://github.com/Azure/Azure-Sentinel (MIT)
"""

from __future__ import annotations

import json
import re
import shutil
import tarfile
from collections import Counter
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
except ImportError:  # pragma: no cover
    from yaml import SafeLoader as _Loader  # type: ignore[assignment]

__all__ = ["SPEC"]

_REPO = "https://github.com/Azure/Azure-Sentinel"
_REF = "master"
_TARBALL = f"https://codeload.github.com/Azure/Azure-Sentinel/tar.gz/refs/heads/{_REF}"

_MARKER = ".sentinel.fetched.json"
_CONTENT = "sentinel-rules"

_RULE_TREES: tuple[str, ...] = ("Detections/", "Hunting Queries/")

_LICENSE_FILES: tuple[str, ...] = ("LICENSE",)

_MIN_RULE_FILES = 300

_MAX_MEMBER_BYTES = 16 * 1024 * 1024

_MIN_CHARS = 150

_TIMEOUT = 600


# ---------------------------------------------------------------------------
# fetch
# ---------------------------------------------------------------------------

def _relative(member_name: str) -> str | None:
    parts = Path(member_name).parts
    if len(parts) < 2:
        return None
    relative = Path(*parts[1:])
    if relative.is_absolute() or ".." in relative.parts:
        return None
    return relative.as_posix()


def _wanted(rel: str) -> bool:
    if not (rel.endswith(".yaml") or rel.endswith(".yml")):
        return False
    return any(rel.startswith(tree) for tree in _RULE_TREES)


def _rmtree(path: Path) -> None:
    if not path.exists():
        return
    shutil.rmtree(path, ignore_errors=True)


def _fetch(cache_dir: Path) -> Path:
    """Populate ``cache_dir`` with Sentinel detection and hunting query files.

    Idempotent: the marker is written only after the staged tree is swapped in,
    so an interrupted fetch retries rather than producing a partial corpus.
    """
    cache_dir.mkdir(parents=True, exist_ok=True)
    marker = cache_dir / _MARKER
    content = cache_dir / _CONTENT
    if marker.is_file() and content.is_dir():
        return content

    archive = cache_dir / ".sentinel.tar.gz"
    staging = cache_dir / ".staging"
    _rmtree(staging)

    kept: Counter[str] = Counter()
    try:
        try:
            net.download(
                _TARBALL, archive, timeout=_TIMEOUT,
                max_bytes=512 * 1024 * 1024,
            )
        except net.NetworkError as exc:
            raise SourceError(f"sentinel: {exc}") from exc

        staging.mkdir(parents=True, exist_ok=True)
        resolved = staging.resolve()
        try:
            with tarfile.open(archive, mode="r|gz") as tar:
                for member in tar:
                    if not member.isfile():
                        continue
                    rel = _relative(member.name)
                    if rel is None:
                        continue
                    if member.size > _MAX_MEMBER_BYTES:
                        continue

                    basename = Path(rel).name
                    if basename in ("LICENSE", "LICENSE.txt"):
                        stream = tar.extractfile(member)
                        if stream is not None:
                            with stream, (cache_dir / "LICENSE").open("wb") as h:
                                shutil.copyfileobj(stream, h, 1 << 20)
                        continue

                    if not _wanted(rel):
                        continue
                    target = staging / rel
                    if not target.resolve().is_relative_to(resolved):
                        continue
                    stream = tar.extractfile(member)
                    if stream is None:
                        continue
                    target.parent.mkdir(parents=True, exist_ok=True)
                    with stream, target.open("wb") as handle:
                        shutil.copyfileobj(stream, handle, 1 << 20)
                    tree_name = rel.split("/", 1)[0]
                    kept[tree_name] += 1
        except tarfile.TarError as exc:
            raise SourceError(
                f"sentinel: malformed tarball from {_TARBALL}: {exc}"
            ) from exc

        total = sum(kept.values())
        if total < _MIN_RULE_FILES:
            raise SourceError(
                f"sentinel: only {total} YAML files found under "
                f"{'/, '.join(_RULE_TREES)} in {_TARBALL} (expected >= "
                f"{_MIN_RULE_FILES}). The upstream layout has probably changed."
            )

        _rmtree(content)
        staging.replace(content)
        marker.write_text(
            json.dumps(
                {
                    "url": _TARBALL,
                    "repo": _REPO,
                    "ref": _REF,
                    "fetched_utc": datetime.now(timezone.utc).isoformat(
                        timespec="seconds"
                    ),
                    "files_by_tree": dict(sorted(kept.items())),
                },
                indent=2,
            ),
            encoding="utf-8",
        )
    finally:
        archive.unlink(missing_ok=True)
        (cache_dir / ".sentinel.tar.gz.part").unlink(missing_ok=True)
        _rmtree(staging)
    return content


# ---------------------------------------------------------------------------
# rendering
# ---------------------------------------------------------------------------

_SEVERITY_ORDER = ("High", "Medium", "Low", "Informational")


def _as_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value.strip()] if value.strip() else []
    if isinstance(value, (list, tuple)):
        return [str(item).strip() for item in value if str(item).strip()]
    return [str(value)]


def _render(rule: dict[str, Any], source_tree: str, rel_path: str) -> str:
    """Render a Sentinel analytics or hunting rule as corpus text.

    The KQL query is the primary content. Metadata frames it: what the rule
    detects, which ATT&CK techniques it maps to, and the operational parameters
    (frequency, severity, data connectors).
    """
    name = str(rule.get("name", "")).strip()
    if not name:
        return ""

    query = str(rule.get("query", "")).strip()
    if not query:
        return ""

    description = str(rule.get("description", "")).strip()
    severity = str(rule.get("severity", "")).strip()
    tactics = _as_list(rule.get("tactics"))
    techniques = _as_list(rule.get("relevantTechniques"))
    frequency = str(rule.get("queryFrequency", "")).strip()
    period = str(rule.get("queryPeriod", "")).strip()
    trigger_op = str(rule.get("triggerOperator", "")).strip()
    trigger_val = str(rule.get("triggerThreshold", "")).strip()
    kind = str(rule.get("kind", "")).strip()

    connectors = rule.get("requiredDataConnectors")
    connector_names: list[str] = []
    if isinstance(connectors, list):
        for c in connectors:
            if isinstance(c, dict):
                cname = str(c.get("connectorId", "")).strip()
                if cname:
                    connector_names.append(cname)

    is_hunting = "Hunting" in source_tree
    rule_type = "hunting query" if is_hunting else "analytics rule"

    lines: list[str] = []

    lines.append(f"{name}")
    lines.append(f"Microsoft Sentinel {rule_type}.")
    if description:
        lines.append(f"{description}")
    lines.append("")

    if severity:
        lines.append(f"severity: {severity}")
    if tactics:
        lines.append(f"tactics: {', '.join(tactics)}")
    if techniques:
        technique_str = ", ".join(
            f"ATT&CK {t}" if re.match(r"T\d{4}", t) else t
            for t in techniques
        )
        lines.append(f"techniques: {technique_str}")
    if connector_names:
        lines.append(f"data connectors: {', '.join(connector_names)}")
    if kind:
        lines.append(f"rule kind: {kind}")
    if frequency:
        lines.append(f"query frequency: {frequency}")
    if period:
        lines.append(f"query period: {period}")
    if trigger_op and trigger_val:
        lines.append(f"trigger: {trigger_op} {trigger_val}")
    lines.append("")

    lines.append("KQL query:")
    lines.append(query)
    lines.append("")

    return "\n".join(lines)


# ---------------------------------------------------------------------------
# documents
# ---------------------------------------------------------------------------

def _documents(path: Path) -> Iterator[Document]:
    """Yield one Document per Sentinel analytics rule or hunting query."""
    root = path / _CONTENT if (path / _CONTENT).is_dir() else path

    files: list[tuple[str, Path]] = []
    for tree in _RULE_TREES:
        tree_dir = root / tree.rstrip("/")
        if not tree_dir.is_dir():
            continue
        for f in sorted(tree_dir.rglob("*.y*ml")):
            if f.is_file():
                files.append((tree, f))

    if not files:
        raise SourceError(f"sentinel: no YAML files found under {root}")

    for tree, filepath in files:
        try:
            raw = filepath.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue

        try:
            rule = yaml.load(raw, Loader=_Loader)
        except yaml.YAMLError:
            continue

        if not isinstance(rule, dict):
            continue
        if not rule.get("query"):
            continue

        rel = filepath.relative_to(root).as_posix()
        text = normalise(_render(rule, tree, rel))
        if len(text) < _MIN_CHARS:
            continue

        yield Document(
            text=text,
            source="sentinel",
            register=Register.DETECTION,
            side=Side.BLUE,
            ident=rel,
        )


SPEC = SourceSpec(
    name="sentinel",
    license="MIT (Azure/Azure-Sentinel; LICENSE is copied into the cache)",
    url=_REPO,
    register=Register.DETECTION,
    side=Side.BLUE,
    fetch=_fetch,
    documents=_documents,
    expect_min_docs=300,
    timeout=3600,
    notes=(
        "One document per Sentinel analytics rule or hunting query. Each document "
        "opens with the rule name, description and ATT&CK mapping, then the KQL "
        "query flush-left as the primary content. KQL is the one major detection "
        "query language the corpus lacked entirely: pipe operators, Log Analytics "
        "table names (SecurityEvent, SigninLogs, AzureActivity), let bindings and "
        "summarize/extend/project stages all appear for the first time here. "
        "Only Detections/ and Hunting Queries/ are extracted; workbooks, "
        "playbooks, notebooks and parsers are skipped. The tarball is large "
        "(~150 MB) and the timeout is set accordingly."
    ),
)
