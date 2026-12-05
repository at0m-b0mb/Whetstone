"""Devhints (rstacruz/cheatsheets) — developer cheatsheets. SHELL register, NEUTRAL side.

Rico Sta. Cruz's devhints.io is a collection of 400+ developer cheatsheets
in Markdown covering command-line tools, scripting languages, and system
utilities. Unlike tldr's terse invocation pairs, these cheatsheets include
sections on flags, configuration, scripting idioms, and worked examples —
filling a different density band of the SHELL register.

The source is filtered to shell-relevant sheets: bash, zsh, coreutils,
networking tools, containers, package managers, editors, and system
administration utilities. Sheets about pure programming languages, CSS
frameworks, or GUI tools are skipped since they would dilute the register.

**Licence.** MIT. The repository's ``LICENSE`` file (and the ``license``
field in ``package.json``) both declare MIT.

Upstream: https://github.com/rstacruz/cheatsheets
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

from ..net import download
from ..source import Document, Register, Side, SourceError, SourceSpec, normalise

__all__ = ["SPEC"]

_REPO = "https://github.com/rstacruz/cheatsheets"
_TARBALL = (
    "https://codeload.github.com/rstacruz/cheatsheets"
    "/tar.gz/refs/heads/master"
)

_MARKER = ".fetched.json"
_MIN_FILES = 50
_MIN_CHARS = 200
_MAX_MEMBER_BYTES = 1 * 1024 * 1024

# Shell-relevant sheet names (stems, case-insensitive). These are the sheets
# whose content is primarily command-line invocations and configuration.
_SHELL_STEMS: set[str] = {
    "bash", "zsh", "fish", "sh",
    "curl", "wget", "httpie",
    "tar", "find", "grep", "sed", "awk", "jq",
    "ssh", "rsync", "scp",
    "git", "git-log", "git-branch", "git-revisions", "git-tricks",
    "git-stash", "git-extras",
    "docker", "docker-compose", "dockerfile",
    "screen", "tmux",
    "vim", "vimscript", "vimdiff",
    "make", "makefile",
    "cron", "systemd",
    "iptables", "nmap",
    "apt", "brew", "pacman", "yum", "dnf", "snap", "flatpak",
    "npm", "yarn", "pnpm",
    "pip", "pipenv", "conda",
    "gpg", "openssl",
    "nc", "netcat", "socat", "tcpdump",
    "mysql", "psql", "postgresql", "sqlite", "redis",
    "aws", "aws-cli", "gcloud", "azure-cli",
    "kubectl", "helm",
    "ansible", "terraform",
    "journalctl", "dmesg", "strace", "lsof", "ps",
    "chmod", "chown", "ln", "xargs", "tee", "sort", "uniq", "cut",
    "ffmpeg", "imagemagick", "convert",
    "nginx", "apache", "haproxy",
    "rsyslog", "logrotate",
    "expect",
    "ed", "nano",
    "pass",
    "restic", "borg",
    "ranger",
    "fzf", "ripgrep", "rg", "fd",
    "top", "htop",
    "dd", "mount", "fdisk", "lvm",
    "ip", "ss", "netstat", "ifconfig", "route", "traceroute",
    "ufw", "firewalld",
    "crontab",
    "supervisord",
    "lxc", "lxd", "podman",
    "vagrant",
    "packer",
}

# Broader patterns: include any sheet whose stem contains these substrings
_SHELL_PATTERNS: list[str] = [
    "linux", "unix", "command", "terminal", "shell", "cli",
    "networking", "sysadmin",
]


def _is_shell_relevant(stem: str) -> bool:
    lower = stem.lower().replace("-", "_")
    if lower in _SHELL_STEMS or lower.replace("_", "-") in _SHELL_STEMS:
        return True
    for pat in _SHELL_PATTERNS:
        if pat in lower:
            return True
    return False


def _fetch(cache_dir: Path) -> Path:
    cache_dir.mkdir(parents=True, exist_ok=True)
    sheets_dir = cache_dir / "sheets"
    marker = cache_dir / _MARKER
    if marker.is_file() and sheets_dir.is_dir() and any(sheets_dir.iterdir()):
        return cache_dir

    archive = cache_dir / ".download.tar.gz"
    written = 0
    try:
        try:
            download(_TARBALL, archive, timeout=120)
        except Exception as exc:
            raise SourceError(f"devhints: fetch failed: {exc}") from exc

        sheets_dir.mkdir(parents=True, exist_ok=True)
        with tarfile.open(archive, "r:gz") as tar:
            for member in tar:
                if not member.isfile():
                    continue
                if member.size > _MAX_MEMBER_BYTES:
                    continue
                if not member.name.endswith(".md"):
                    continue
                parts = Path(member.name).parts
                if len(parts) < 2:
                    continue
                filename = parts[-1]
                if filename.startswith("."):
                    continue
                if any(p in ("..", "") or os.path.isabs(p) for p in parts):
                    continue

                # Handle LICENSE
                if filename.upper().startswith("LICENSE"):
                    stream = tar.extractfile(member)
                    if stream is not None:
                        with stream, (cache_dir / "LICENSE").open("wb") as out:
                            shutil.copyfileobj(stream, out, 1 << 20)
                    continue

                # Only take .md files directly under the top-level dir
                # (the actual cheatsheets, not nested dirs)
                if len(parts) != 2:
                    continue

                stem = filename[:-3]
                if not _is_shell_relevant(stem):
                    continue

                stream = tar.extractfile(member)
                if stream is None:
                    continue
                with stream, (sheets_dir / filename).open("wb") as out:
                    shutil.copyfileobj(stream, out, 1 << 20)
                written += 1
    finally:
        archive.unlink(missing_ok=True)

    if written < _MIN_FILES:
        raise SourceError(
            f"devhints: only {written} shell-relevant sheets found "
            f"(expected >= {_MIN_FILES}). Filter list may need updating."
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


_FRONTMATTER = re.compile(r"\A---\s*\n.*?\n---\s*\n", re.DOTALL)


def _render(stem: str, text: str) -> str:
    # Strip YAML front matter if present
    text = _FRONTMATTER.sub("", text)
    lines = [f"devhints: {stem}", ""]
    for raw in text.splitlines():
        lines.append(raw.rstrip())
    return normalise("\n".join(lines))


def _documents(path: Path) -> Iterator[Document]:
    sheets_dir = path / "sheets"
    root = sheets_dir if sheets_dir.is_dir() else path
    files = sorted(
        f for f in root.glob("*.md")
        if not f.name.startswith(".")
    )
    if not files:
        raise SourceError(f"devhints: no .md files under {root}")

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
            source="devhints",
            register=Register.SHELL,
            side=Side.NEUTRAL,
            ident=file.stem,
        )


SPEC = SourceSpec(
    name="devhints",
    license="MIT (rstacruz/cheatsheets; LICENSE read from the repository)",
    url=_REPO,
    register=Register.SHELL,
    side=Side.NEUTRAL,
    fetch=_fetch,
    documents=_documents,
    expect_min_docs=50,
    notes=(
        "Developer cheatsheets filtered to shell-relevant topics: bash, "
        "git, docker, networking tools, package managers, etc. Richer than "
        "tldr — includes flag tables, configuration sections, and scripting "
        "idioms. MIT licence."
    ),
)
