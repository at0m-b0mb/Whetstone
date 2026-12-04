"""OSQuery Defense Kit — endpoint visibility as SQL, one query per threat. DETECTION/BLUE.

The DETECTION register is the richest in this corpus by document count — 42,368
documents at the last measurement, 24.8% of the total against a 13% target. So
the case for adding more detection content needs to be specific about *what
shape of text* this source adds that the existing twelve detection adapters do
not already contain.

The answer is the query language. Every detection source the corpus holds today
speaks one of three grammars:

1. **YAML rule schemas** — Sigma, Elastic, Falco, Wazuh, Panther.
2. **Search-language queries** — Splunk SPL, Elastic EQL (via the elastic
   adapter), Suricata rules (via netrules), YARA.
3. **Log patterns** — Zeek scripts, log samples, regex patterns.

None of them write **SQL**, and none of them query a system's live state. That
is what osquery does, and it is a large enough blind spot to matter.

An osquery query reads directly from virtual tables that expose process trees,
open file handles, listening sockets, kernel modules, crontab entries, browser
extensions, TLS certificates, Yum and APT package lists, Docker containers,
and several hundred other facets of a running system. The vocabulary it needs
is relational — ``SELECT``, ``JOIN``, ``WHERE``, ``GROUP BY``, ``HAVING``,
``UNION`` — but the *names* it joins on are not database columns: they are
``processes.pid``, ``process_open_sockets.remote_address``,
``file.path LIKE '/tmp/%%'``, ``hash.sha256``, ``users.uid``.  That is a
fourth grammar, and the tokenizer has never seen it.

**Why this repository and not osquery/osquery's own packs.** The osquery
project ships example packs under ``/packs/`` that are JSON — a configuration
format with a SQL string buried inside a key — and there are roughly twenty of
them. The Chainguard defense kit ships 250+ standalone ``.sql`` files, each one
a production-ready detection query with comments that explain what it looks for
and why, organized by MITRE ATT&CK tactic. The queries are the document, not a
value inside a JSON blob, so the SQL reaches the tokenizer as SQL rather than as
a string inside a string. And the ATT&CK organisation gives the render a tactic
label for free.

**One document per .sql file.** Each file is a self-contained detection query,
usually 10-80 lines. The SQL comments at the top explain the threat it detects,
what tables it queries, and what an analyst should look for. Those comments are
kept verbatim: they are the natural-language bridge between the ADVERSARY
register (what the threat is) and the DETECTION register (how to find it), and
stripping them would leave SQL the model could parse but not explain.

**The tactic directory is the only framing the adapter adds.** The file's parent
directory is an ATT&CK tactic slug (``execution``, ``persistence``,
``collection``, etc.). One header line names the tactic and the query file. That
is the join between what the query detects and where it sits in the kill chain,
and it costs two tokens per document.

**Whitespace is preserved.** SQL queries are indented for readability and
:func:`~training.corpus.source.normalise` preserves horizontal whitespace by
contract. A ``SELECT`` indented under a ``WITH`` clause, or a multi-line
``WHERE`` with aligned predicates, reaches the tokenizer exactly as the author
wrote it. That matters: osquery queries are hand-written by humans who indent
for the same reasons Sigma rules are, and the same measurement that showed
indentation is signal in YAML applies here.

**Licence: Apache-2.0.** Read from the repository's own ``LICENSE`` inside the
fetched archive and copied into the cache. The queries are authored by
Chainguard and community contributors under that licence. No personal contact
details appear in the query files themselves — the attribution is in git, not
in the SQL comments.

Upstream: https://github.com/chainguard-dev/osquery-defense-kit
"""

from __future__ import annotations

from pathlib import Path
from typing import Iterator

from ..source import Document, Register, Side, SourceError, SourceSpec, normalise
from . import _detectionlib as lib

__all__ = ["SPEC"]

_NAME = "osquerykit"
_REPO = "chainguard-dev/osquery-defense-kit"
_REF = "main"
_URL = lib.codeload_url(_REPO, _REF)

#: Measured: the tarball is roughly 500 KB. The ceiling sits two orders of
#: magnitude above that so a redirect to the wrong file fails on content, not
#: on a byte count that happens to be tight.
_MAX_ARCHIVE_BYTES = 64 * 1024 * 1024

#: 250+ .sql files at the time this adapter was written. A floor well below
#: that keeps ordinary churn quiet while a restructured tree — the realistic
#: regression — fails at fetch time with a message.
_MIN_FILES = 100

#: A real detection query with its comments runs at least this many characters.
#: A file shorter than this is a stub or empty placeholder; skip it rather than
#: letting the Document constructor raise mid-build.
_MIN_CHARS = 80

#: The directories inside the repository that hold detection queries. Each is
#: an ATT&CK tactic slug. ``incident_response/`` and ``policy_compliance/``
#: may also appear; they are kept under the same logic since the SQL is the
#: same register and the directory name still serves as a label.
_QUERY_ROOT = "detection"

#: Tactic slugs to human-readable labels. Unlisted directories fall back to
#: a capitalised form of the slug, so a new directory upstream is never dropped.
_TACTIC_LABELS: dict[str, str] = {
    "c2": "Command and Control",
    "collection": "Collection",
    "credential-access": "Credential Access",
    "defense-evasion": "Defense Evasion",
    "discovery": "Discovery",
    "execution": "Execution",
    "exfiltration": "Exfiltration",
    "impact": "Impact",
    "initial-access": "Initial Access",
    "lateral-movement": "Lateral Movement",
    "persistence": "Persistence",
    "privilege-escalation": "Privilege Escalation",
}


def _tactic_label(slug: str) -> str:
    """Human label for a tactic directory, with a neutral fallback."""
    return _TACTIC_LABELS.get(slug, slug.replace("-", " ").replace("_", " ").title())


def _keep(relative: Path) -> bool:
    """Accept .sql files anywhere under the detection/ tree, plus the licence."""
    parts = relative.parts
    if len(parts) < 2:
        return False
    if parts[0] == _QUERY_ROOT and relative.suffix == ".sql":
        return True
    # Also keep .sql files from incident_response/ and policy_compliance/ if
    # they exist — same register, same grammar.
    if relative.suffix == ".sql" and parts[0] in (
        "incident_response", "policy_compliance",
    ):
        return True
    return False


def _render(tactic: str, filename: str, sql: str) -> str:
    """Render one detection query as a document.

    The header names the ATT&CK tactic and the query file. The SQL follows
    verbatim — comments included, indentation preserved.
    """
    label = _tactic_label(tactic)
    stem = Path(filename).stem.replace("-", " ").replace("_", " ")

    lines = [
        f"osquery detection: {stem}",
        f"ATT&CK tactic: {label}",
        f"source: chainguard-dev/osquery-defense-kit/{tactic}/{filename}",
        "",
        sql,
    ]
    return "\n".join(lines)


def _fetch(cache_dir: Path) -> Path:
    cache_dir.mkdir(parents=True, exist_ok=True)
    home = cache_dir / _NAME
    if lib.marker_path(home).is_file():
        return home
    home_dir, meta = lib.extract(
        name=_NAME,
        url=_URL,
        cache_dir=cache_dir,
        keep=_keep,
        licence_files=("LICENSE",),
        max_bytes=_MAX_ARCHIVE_BYTES,
        min_kept=_MIN_FILES,
    )
    lib.write_marker(home_dir, meta)
    return home_dir


def _documents(path: Path) -> Iterator[Document]:
    """Yield one Document per .sql detection query, in stable order."""
    for sql_file in lib.walk_files(path, (".sql",)):
        # The tactic is the first directory component under the cache root.
        # ``walk_files`` returns absolute paths, so we relativize to ``path``.
        try:
            relative = sql_file.relative_to(path)
        except ValueError:
            continue
        parts = relative.parts
        if len(parts) < 2:
            continue
        tactic = parts[0]

        try:
            raw = sql_file.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue

        clean = lib.scrub(raw)
        text = normalise(_render(tactic, sql_file.name, clean))
        if len(text) < _MIN_CHARS:
            continue

        ident = relative.as_posix()
        lib.assert_scrubbed(_NAME, ident, text)

        yield Document(
            text=text,
            source=_NAME,
            register=Register.DETECTION,
            side=Side.BLUE,
            ident=ident,
        )


SPEC = SourceSpec(
    name=_NAME,
    license="Apache-2.0",
    url=f"https://github.com/{_REPO}",
    register=Register.DETECTION,
    side=Side.BLUE,
    fetch=_fetch,
    documents=_documents,
    expect_min_docs=100,
    notes=(
        "One document per .sql detection query from the Chainguard OSQuery "
        "Defense Kit. Each query is production-ready osquery SQL that detects "
        "a specific threat by querying virtual tables (processes, files, "
        "sockets, kernel modules, etc.). SQL comments explaining what the "
        "query detects are preserved verbatim. Organised by ATT&CK tactic. "
        "This is the only source in the corpus that uses SQL as a detection "
        "language, filling a grammar gap in the DETECTION register."
    ),
)
