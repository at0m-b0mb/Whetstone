"""PayloadsAllTheThings — web-application attack payloads and bypass techniques.
ADVERSARY register, RED side.

The corpus has 14,126 ADVERSARY/RED documents (v9) but almost none of them are
web-offense payloads. The ``hackerrecipes`` adapter covers high-level
methodology, ``nuclei`` covers template-driven checks, and ``payloads`` covers
one-liners — but the actual substance of web exploitation, the SQLi union chain,
the SSTI payload that escapes a Jinja sandbox, the SSRF bypass that walks
through a DNS rebinding, was not represented at all. A model asked to reason
about web vulnerabilities was drawing on register text that described them from
a defender's perspective (advisories, CVEs, detection rules) and had never seen
the attacker's side of the conversation.

PayloadsAllTheThings is the correction. It is the most widely used open-source
collection of web-application attack payloads in the industry — 135 Markdown
files covering injection families (SQL, command, template, LDAP, XPath, CRLF,
header), authentication and session attacks (CSRF, OAuth misconfig, JWT, SAML),
server-side abuse (SSRF, deserialization, file inclusion, file upload, XXE),
client-side attacks (XSS, DOM clobbering, CSS injection, prototype pollution),
and operational tradecraft (reverse shells, privilege escalation, persistence,
pivoting, credential use, C2). Every file is a mix of explanation, real
payloads, and working code — the exact surface form a red-team operator reads
and types.

**Granularity: one document per Markdown file.** Each file is self-contained:
"Command Injection" is one document, "MSSQL Injection" is another. The
alternative — one document per code block — would sever the payload from the
explanation that says when it works and what breaks it, and that binding is
half the value. Multi-file topics (SQL Injection has ten files, one per DBMS;
XSS Injection has six; Insecure Deserialization has one per language) stay
separate: each sub-file is specific enough to be a coherent document and long
enough to justify one.

**Non-technique directories are excluded.** ``_LEARNING_AND_SOCIALS/`` is a
reading list (book titles and YouTube links teach a tokenizer nothing about
attack syntax), ``_template_vuln/`` is a skeleton, and ``.github/`` is CI
configuration. The root ``README.md`` is a table of contents. Only Markdown
files inside a technique directory become documents.

**The Markdown is preserved, not stripped.** Code fences, inline backticks,
headers and bullet structure are the layout a reader — human or model — uses
to tell payloads from prose. Stripping them would merge a SQL keyword and the
English sentence around it into one flat line, which is the opposite of what a
tokenizer should learn. :func:`~training.corpus.source.normalise` preserves
horizontal whitespace by contract, so indented code blocks, aligned payloads,
and nested lists survive.

**The table of contents (``## Summary`` + ``* [](#)`` blocks) is stripped.**
These are pure navigation — anchor links that resolve in a browser and are dead
weight in a training document. The TOC in the Command Injection file alone is
40 lines of ``* [Bypass With ...](#bypass-with-...)`` that teach nothing about
command injection. Removing them is safe because the headers they point to are
still present in the body, and the content between those headers is what the
model needs.

**Licence.** MIT. The repository's ``LICENSE`` is the MIT text, copyright
2019 Swissky. The licence file is copied into the cache for provenance.

Upstream: https://github.com/swisskyrepo/PayloadsAllTheThings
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

_REPO = "https://github.com/swisskyrepo/PayloadsAllTheThings"
_TARBALL = (
    "https://codeload.github.com/swisskyrepo/PayloadsAllTheThings"
    "/tar.gz/refs/heads/master"
)

#: Directories that are not attack-technique documentation.
_SKIP_DIRS: frozenset[str] = frozenset({
    "_LEARNING_AND_SOCIALS",
    "_template_vuln",
    ".github",
})

#: Written last so its presence means extraction finished.
_MARKER = ".fetched.json"

#: The repository had 135 technique Markdown files when this adapter was
#: written. A floor well below that catches a layout change loudly.
_MIN_FILES = 60

#: A real technique file renders to several hundred characters at minimum.
#: Anything under this is a stub.
_MIN_CHARS = 300

#: Safety ceiling on a single tar member before extraction.
_MAX_MEMBER_BYTES = 16 * 1024 * 1024

#: Match technique Markdown files: <root>/<TechniqueDir>/[subdir/]*.md
#: The first capture is the technique directory, the rest is the relative path.
_MEMBER = re.compile(
    r"^[^/]+/"              # tarball root (PayloadsAllTheThings-master/)
    r"([^/]+)/"             # technique directory
    r"(.+\.md)$"            # one or more path segments ending in .md
)

#: The licence file at the tarball root.
_LICENSE_MEMBER = re.compile(r"^[^/]+/LICENSE$")

#: TOC lines: ``* [Link text](#anchor)`` with optional indentation. These are
#: navigation-only lines generated from headers and have zero training value.
_TOC_LINE = re.compile(r"^\s*\*\s*\[.*?\]\(#.*?\)\s*$", re.MULTILINE)

#: The ``## Summary`` header that introduces TOC blocks.
_SUMMARY_HEADER = re.compile(r"^##\s+Summary\s*$", re.MULTILINE)


def _strip_toc(text: str) -> str:
    """Remove table-of-contents blocks from Markdown.

    A TOC block is a ``## Summary`` header followed by lines matching the
    ``* [text](#anchor)`` pattern. The headers the TOC points to remain in the
    document body.
    """
    text = _TOC_LINE.sub("", text)
    text = _SUMMARY_HEADER.sub("", text)
    return text


def _fetch(cache_dir: Path) -> Path:
    """Download and unpack technique Markdown files. Idempotent."""
    cache_dir.mkdir(parents=True, exist_ok=True)
    docs_dir = cache_dir / "docs"
    marker = cache_dir / _MARKER

    if marker.is_file() and docs_dir.is_dir():
        return cache_dir

    archive = cache_dir / ".download.tar.gz"
    written = 0
    try:
        try:
            net.download(_TARBALL, archive, timeout=180)
        except net.NetworkError as exc:
            raise SourceError(f"payloadsallthethings: {exc}") from exc

        try:
            with tarfile.open(archive, mode="r|gz") as tar:
                for member in tar:
                    if not member.isfile():
                        continue
                    if member.size > _MAX_MEMBER_BYTES:
                        continue

                    # Copy the licence file.
                    if _LICENSE_MEMBER.match(member.name):
                        stream = tar.extractfile(member)
                        if stream is not None:
                            with stream, (cache_dir / "LICENSE").open("wb") as out:
                                shutil.copyfileobj(stream, out, 1 << 20)
                        continue

                    match = _MEMBER.match(member.name)
                    if match is None:
                        continue

                    technique_dir = match.group(1)
                    relative_path = match.group(2)

                    if technique_dir in _SKIP_DIRS:
                        continue

                    dest = docs_dir / technique_dir
                    # relative_path may contain subdirectories.
                    file_dest = dest / relative_path
                    file_dest.parent.mkdir(parents=True, exist_ok=True)

                    stream = tar.extractfile(member)
                    if stream is None:
                        continue
                    with stream, file_dest.open("wb") as out:
                        shutil.copyfileobj(stream, out, 1 << 20)
                    written += 1

        except tarfile.TarError as exc:
            raise SourceError(
                f"payloadsallthethings: malformed tarball: {exc}"
            ) from exc
    finally:
        archive.unlink(missing_ok=True)

    if written < _MIN_FILES:
        raise SourceError(
            f"payloadsallthethings: only {written} technique files found "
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
                "technique_files": written,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    return cache_dir


def _technique_label(technique_dir: str, filename: str) -> str:
    """Build a human-readable identifier for a document.

    ``SQL Injection/MSSQL Injection.md`` -> ``SQL Injection / MSSQL Injection``
    ``Command Injection/README.md``      -> ``Command Injection``
    """
    stem = filename.removesuffix(".md")
    if stem.upper() == "README":
        return technique_dir
    return f"{technique_dir} / {stem}"


def _documents(path: Path) -> Iterator[Document]:
    """Yield one Document per technique Markdown file."""
    root = path / "docs" if (path / "docs").is_dir() else path

    files = sorted(root.glob("**/*.md"))
    if not files:
        raise SourceError(
            f"payloadsallthethings: no .md files under {path}"
        )

    for file in files:
        try:
            raw = file.read_text(encoding="utf-8")
        except UnicodeDecodeError as exc:
            raise SourceError(
                f"payloadsallthethings: {file.name}: {exc}"
            ) from exc

        text = _strip_toc(raw)
        text = normalise(text)

        if len(text) < _MIN_CHARS:
            continue

        technique_dir = file.parent.name
        # For files in nested subdirs, walk up to find the technique dir.
        rel = file.relative_to(root)
        technique_dir = rel.parts[0] if len(rel.parts) > 1 else file.parent.name
        filename = "/".join(rel.parts[1:]) if len(rel.parts) > 1 else file.name

        label = _technique_label(technique_dir, filename)

        yield Document(
            text=text,
            source="payloadsallthethings",
            register=Register.ADVERSARY,
            side=Side.RED,
            ident=label,
        )


SPEC = SourceSpec(
    name="payloadsallthethings",
    license="MIT (Copyright 2019 Swissky; LICENSE copied into cache)",
    url=_REPO,
    register=Register.ADVERSARY,
    side=Side.RED,
    fetch=_fetch,
    documents=_documents,
    expect_min_docs=100,
    notes=(
        "One document per technique Markdown file from "
        "swisskyrepo/PayloadsAllTheThings. Covers web-application attack "
        "families: injection (SQL, command, template, LDAP, XPath, CRLF), "
        "authentication (CSRF, OAuth, JWT, SAML), server-side (SSRF, "
        "deserialization, file inclusion, XXE), client-side (XSS, DOM "
        "clobbering, CSS injection, prototype pollution), and operational "
        "tradecraft (shells, privesc, persistence, pivoting, C2). Table-of-"
        "contents navigation blocks are stripped; all other Markdown structure "
        "and code blocks are preserved. Non-technique directories "
        "(_LEARNING_AND_SOCIALS, _template_vuln) are excluded."
    ),
)
