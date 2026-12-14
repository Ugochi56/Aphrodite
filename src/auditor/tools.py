"""Sandboxed security-audit tools with OpenAI schemas and Sentry tracing."""

from __future__ import annotations

import json
import re
import subprocess
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from auditor.tracing import trace_tool_execution

# Offline fallback advisory table so dependency_audit works reliably even without
# external network access or pip-audit installed.
KNOWN_ADVISORIES: dict[str, list[dict[str, str]]] = {
    "flask": [
        {
            "affected_versions": {"2.0.1", "2.0.0", "1.1.4"},
            "id": "GHSA-m2qf-hxjv-5gpq",
            "severity": "high",
            "summary": "Possible disclosure of permanent session cookie due to missing Vary: Cookie header.",
            "fixed_in": "2.2.5",
        }
    ],
    "pyyaml": [
        {
            "affected_versions": {"5.3.1", "5.3", "5.2"},
            "id": "CVE-2020-14343",
            "severity": "critical",
            "summary": "Arbitrary code execution when processing untrusted YAML via full_load/load.",
            "fixed_in": "5.4",
        }
    ],
    "jinja2": [
        {
            "affected_versions": {"2.11.2", "2.11.1", "2.10.1"},
            "id": "CVE-2020-28493",
            "severity": "medium",
            "summary": "ReDoS vulnerability in urlize filter.",
            "fixed_in": "2.11.3",
        }
    ],
    "pyjwt": [
        {
            "affected_versions": {"1.7.1", "2.3.0"},
            "id": "CVE-2022-29217",
            "severity": "high",
            "summary": "Key confusion through non-blocklisted public key formats.",
            "fixed_in": "2.4.0",
        }
    ],
}

TOOL_SCHEMAS: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "list_files",
            "description": (
                "List files inside the target repository. Paths are already rooted inside the "
                "target repository, so pass '.' (or omit subdir) to list the repository root. "
                "Do NOT pass the repository folder name as subdir."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "subdir": {
                        "type": "string",
                        "description": "Relative subdirectory inside the repo root (default '.').",
                        "default": ".",
                    }
                },
                "required": [],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "read_files",
            "description": (
                "Read multiple files in a single tool call with line numbers. "
                "Prefer this over calling read_file repeatedly one file at a time."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "paths": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "List of relative file paths inside the target repo.",
                    },
                    "max_lines_per_file": {
                        "type": "integer",
                        "description": "Maximum lines to read per file (default 200).",
                        "default": 200,
                    },
                },
                "required": ["paths"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "read_file",
            "description": "Read lines from a file in the target repository with line numbers.",
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Relative path to the file inside the target repo.",
                    },
                    "start_line": {
                        "type": "integer",
                        "description": "1-based starting line number (default 1).",
                        "default": 1,
                    },
                    "end_line": {
                        "type": "integer",
                        "description": "1-based inclusive ending line number (default 200).",
                        "default": 200,
                    },
                },
                "required": ["path"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "search_code",
            "description": "Search for a regex pattern across files in the target repository.",
            "parameters": {
                "type": "object",
                "properties": {
                    "pattern": {
                        "type": "string",
                        "description": "Regular expression pattern to search for.",
                    },
                    "file_glob": {
                        "type": "string",
                        "description": "Glob pattern for files to include (default '*').",
                        "default": "*",
                    },
                },
                "required": ["pattern"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "dependency_audit",
            "description": "Audit a requirements.txt file for known vulnerable package versions.",
            "parameters": {
                "type": "object",
                "properties": {
                    "requirements_path": {
                        "type": "string",
                        "description": "Relative path to requirements file (default 'requirements.txt').",
                        "default": "requirements.txt",
                    }
                },
                "required": [],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "record_finding",
            "description": (
                "Persist a verified security finding immediately after inspecting a file batch "
                "so it is never forgotten when older file contents are compacted."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "category": {
                        "type": "string",
                        "description": "sql_injection | command_injection | path_traversal | broken_auth | hardcoded_secret | idor | vulnerable_dependency | other",
                    },
                    "file": {"type": "string", "description": "Relative path to the affected file."},
                    "line": {"type": "integer", "description": "1-based line number."},
                    "severity": {"type": "string", "description": "critical | high | medium | low"},
                    "title": {"type": "string", "description": "Short finding title."},
                    "evidence": {"type": "string", "description": "Brief description of the vulnerable code."},
                    "fix": {"type": "string", "description": "Concrete remediation recommendation."},
                },
                "required": ["category", "file", "line", "severity", "title", "evidence", "fix"],
            },
        },
    },
]


IGNORED_DIRS = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "env",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "dist",
    "build",
    ".next",
    ".nuxt",
    ".turbo",
    "coverage",
    ".idea",
    ".vscode",
    "target",
    "vendor",
}

IGNORED_EXTENSIONS = {
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".ico",
    ".svg",
    ".pdf",
    ".zip",
    ".tar",
    ".gz",
    ".woff",
    ".woff2",
    ".ttf",
    ".eot",
    ".mp4",
    ".mp3",
    ".pyc",
    ".pyo",
    ".so",
    ".dll",
    ".exe",
    ".sqlite",
    ".db",
    ".lock",
    ".csv",
    ".tsv",
    ".parquet",
    ".log",
    ".jsonl",
}

IGNORED_FILENAMES = {
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "poetry.lock",
    "uv.lock",
    "Cargo.lock",
}

SENSITIVE_EXTENSIONS = {".pem", ".key", ".p12", ".pfx", ".jks"}


def _parse_uv_lock(lock_path: Path) -> dict[str, str]:
    """Extract {normalized_pkg_name: version} from a uv.lock file."""
    if not lock_path.is_file():
        return {}
    versions: dict[str, str] = {}
    current_name: str | None = None
    for raw_line in lock_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if line == "[[package]]":
            current_name = None
            continue
        if line.startswith("name = "):
            current_name = line.split("=", 1)[1].strip().strip('"').lower().replace("_", "-")
        elif current_name and line.startswith("version = "):
            versions[current_name] = line.split("=", 1)[1].strip().strip('"')
            current_name = None
    return versions


def _parse_requirement_line(raw_line: str) -> tuple[str, str | None, bool] | None:
    """Parse a requirements.txt line into (package_name, exact_version_or_None, is_pinned)."""
    line = raw_line.split("#", 1)[0].strip()
    if not line or line.startswith(("-", "git+", "http://", "https://")):
        return None
    # Strip environment markers (e.g. ; python_version >= "3.11")
    line = line.split(";", 1)[0].strip()
    match = re.match(r"^([A-Za-z0-9_.\-]+)(?:\[[^\]]+\])?\s*(.*)$", line)
    if not match:
        return None
    pkg_name = match.group(1)
    spec = match.group(2).strip()
    eq_match = re.match(r"^==\s*([^\s,;]+)", spec)
    if eq_match:
        return pkg_name, eq_match.group(1), True
    return pkg_name, None, False


def _query_osv_batch(packages: list[tuple[str, str]]) -> list[list[dict[str, Any]]] | None:
    """Query OSV.dev batch API for PyPI vulnerabilities in a single HTTP request."""
    if not packages:
        return []
    payload = {
        "queries": [
            {"package": {"name": name, "ecosystem": "PyPI"}, "version": version}
            for name, version in packages
        ]
    }
    req = urllib.request.Request(
        "https://api.osv.dev/v1/querybatch",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "User-Agent": "Aphrodite-Auditor/0.1"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        return [item.get("vulns", []) for item in data.get("results", [])]
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError):
        return None


def _is_sensitive_file(path: Path) -> bool:
    name = path.name.lower()
    if name == ".env" or (name.startswith(".env.") and name != ".env.example"):
        return True
    if path.suffix.lower() in SENSITIVE_EXTENSIONS:
        return True
    if name.startswith("id_rsa") or name.startswith("id_ed25519"):
        return True
    if name.endswith(".json") and ("secret" in name or "credential" in name):
        return True
    return False


def _is_ignored_path(rel_path: Path) -> bool:
    if any(part in IGNORED_DIRS or part.startswith(".") for part in rel_path.parts[:-1]):
        return True
    name = rel_path.name
    if _is_sensitive_file(rel_path):
        return True
    if name.startswith(".") and name != ".env.example":
        return True
    if name in IGNORED_FILENAMES:
        return True
    if rel_path.suffix.lower() in IGNORED_EXTENSIONS:
        return True
    return False


def get_git_changed_files(target_root: str | Path) -> list[str]:
    """Return non-ignored relative paths changed in git (working tree, else HEAD~1..HEAD)."""
    root = Path(target_root).resolve()

    def _run_git(args: list[str]) -> list[str]:
        try:
            proc = subprocess.run(
                ["git", "-C", str(root), *args],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            if proc.returncode != 0:
                return []
            return [line.strip() for line in proc.stdout.splitlines() if line.strip()]
        except (FileNotFoundError, subprocess.TimeoutExpired):
            return []

    # 1. Prefer uncommitted/staged changes
    raw_status = _run_git(["status", "--porcelain"])
    candidates: list[str] = []
    for line in raw_status:
        # porcelain format: XY <path> (or XY old -> new)
        path_part = line[3:].strip() if len(line) > 3 else ""
        if " -> " in path_part:
            path_part = path_part.split(" -> ", 1)[1].strip()
        if path_part:
            candidates.append(path_part.strip('"'))

    # 2. If working tree is clean, fall back to latest commit diff
    if not candidates:
        candidates = _run_git(["diff", "--name-only", "HEAD~1", "HEAD"])

    filtered: list[str] = []
    for rel_str in sorted(set(candidates)):
        norm = rel_str.replace("\\", "/")
        full = (root / norm).resolve()
        try:
            rel_path = full.relative_to(root)
        except ValueError:
            continue
        if not full.is_file() or _is_ignored_path(rel_path):
            continue
        # In --diff mode, skip prose docs (Markdown / plain text) unless it's a requirements file
        suffix = rel_path.suffix.lower()
        if suffix == ".md" or (suffix == ".txt" and "requirements" not in rel_path.name.lower()):
            continue
        filtered.append(str(rel_path).replace("\\", "/"))
    return filtered


class RepoTools:
    """Executes read-only security audit tools sandboxed to target_root."""

    def __init__(self, target_root: str | Path) -> None:
        self.root = Path(target_root).resolve()
        if not self.root.exists() or not self.root.is_dir():
            raise ValueError(f"Target directory does not exist: {self.root}")
        self.recorded_findings: list[dict[str, Any]] = []
        self._read_cache: set[tuple[str, int, int]] = set()
        self._fully_read_files: set[str] = set()
        self.duplicate_read_hits: int = 0

    def _resolve_safe(self, rel_path: str) -> Path:
        candidate = (self.root / rel_path).resolve()
        try:
            candidate.relative_to(self.root)
        except ValueError as exc:
            raise ValueError(f"Path escapes target root: {rel_path}") from exc
        return candidate

    def list_files(self, subdir: str = ".") -> dict[str, Any]:
        base = self._resolve_safe(subdir)
        if not base.is_dir():
            return {"error": f"Not a directory: {subdir}"}
        files = sorted(
            str(p.relative_to(self.root)).replace("\\", "/")
            for p in base.rglob("*")
            if p.is_file() and not _is_ignored_path(p.relative_to(self.root))
        )
        max_files = 150
        return {
            "root": str(self.root.name),
            "files": files[:max_files],
            "count": len(files),
            "truncated": len(files) > max_files,
        }

    def read_file(
        self,
        path: str,
        start_line: int = 1,
        end_line: int = 200,
        *,
        allow_repeat: bool = False,
    ) -> dict[str, Any]:
        file_path = self._resolve_safe(path)
        if _is_sensitive_file(file_path):
            return {"error": f"Refused to read sensitive file: {path}"}
        if not file_path.is_file():
            return {"error": f"File not found: {path}"}
        rel = str(file_path.relative_to(self.root)).replace("\\", "/")
        start = max(1, int(start_line))
        end = max(start, int(end_line))
        cache_key = (rel, start, end)
        if not allow_repeat and (rel in self._fully_read_files or cache_key in self._read_cache):
            self.duplicate_read_hits += 1
            return {
                "path": rel,
                "already_read": True,
                "note": (
                    "You already read this file earlier in this audit. "
                    "Do NOT re-read it; move to unread files or return your final JSON report now."
                ),
            }
        lines = file_path.read_text(encoding="utf-8", errors="replace").splitlines()
        self._read_cache.add(cache_key)
        if start == 1 and end >= len(lines):
            self._fully_read_files.add(rel)
        selected = [
            f"{idx}: {line}"
            for idx, line in enumerate(lines[start - 1 : end], start=start)
        ]
        return {
            "path": rel,
            "start_line": start,
            "end_line": min(end, len(lines)),
            "total_lines": len(lines),
            "content": "\n".join(selected),
        }

    def read_files(
        self,
        paths: list[str],
        max_lines_per_file: int = 200,
        max_total_chars: int = 9_000,
    ) -> dict[str, Any]:
        results: list[dict[str, Any]] = []
        remaining_paths: list[str] = []
        used_chars = 0

        for idx, path in enumerate(paths):
            try:
                entry = self.read_file(path, start_line=1, end_line=max_lines_per_file)
            except Exception as exc:
                entry = {"path": path, "error": f"{type(exc).__name__}: {exc}"}

            entry_size = len(entry.get("content", ""))
            if results and used_chars + entry_size > max_total_chars:
                # Undo cache mark for skipped file so it can be read in the next batch.
                rel_path = entry.get("path", path)
                rel_key = (rel_path, 1, max(1, int(max_lines_per_file)))
                self._read_cache.discard(rel_key)
                self._fully_read_files.discard(rel_path)
                remaining_paths = paths[idx:]
                break

            if entry_size > max_total_chars and "content" in entry:
                entry["content"] = (
                    entry["content"][:max_total_chars]
                    + "\n... [truncated to stay within token budget; use read_file with start_line/end_line]"
                )
                entry["truncated"] = True
                entry_size = len(entry["content"])

            results.append(entry)
            used_chars += entry_size

        return {
            "files": results,
            "count": len(results),
            "total_chars": used_chars,
            "budget_reached": bool(remaining_paths),
            "remaining_paths": remaining_paths,
        }

    def record_finding(
        self,
        category: str,
        file: str,
        line: int,
        severity: str,
        title: str,
        evidence: str,
        fix: str,
    ) -> dict[str, Any]:
        finding_id = f"FINDING-{len(self.recorded_findings) + 1}"
        finding = {
            "id": finding_id,
            "category": category,
            "file": file,
            "line": int(line),
            "severity": severity,
            "title": title,
            "evidence": evidence,
            "fix": fix,
        }
        self.recorded_findings.append(finding)
        return {"recorded": finding_id, "total_recorded": len(self.recorded_findings)}

    def search_code(self, pattern: str, file_glob: str = "*") -> dict[str, Any]:
        try:
            regex = re.compile(pattern)
        except re.error as exc:
            return {"error": f"Invalid regex pattern: {exc}"}

        matches: list[dict[str, Any]] = []
        for file_path in sorted(self.root.rglob(file_glob)):
            if not file_path.is_file() or _is_ignored_path(file_path.relative_to(self.root)):
                continue
            rel = str(file_path.relative_to(self.root)).replace("\\", "/")
            for line_no, line in enumerate(
                file_path.read_text(encoding="utf-8", errors="replace").splitlines(),
                start=1,
            ):
                if regex.search(line):
                    matches.append({"file": rel, "line": line_no, "text": line.strip()})
                    if len(matches) >= 50:
                        return {"matches": matches, "truncated": True}
        return {"matches": matches, "truncated": False}

    def dependency_audit(self, requirements_path: str = "requirements.txt") -> dict[str, Any]:
        req_file = self._resolve_safe(requirements_path)
        if not req_file.is_file():
            return {"error": f"Requirements file not found: {requirements_path}"}

        rel_req = str(req_file.relative_to(self.root)).replace("\\", "/")
        lock_versions = _parse_uv_lock(self.root / "uv.lock")
        has_lockfile = bool(lock_versions) or (self.root / "poetry.lock").is_file()

        parsed_entries: list[dict[str, Any]] = []
        unpinned_without_lock: list[str] = []

        for line_no, raw_line in enumerate(
            req_file.read_text(encoding="utf-8", errors="replace").splitlines(),
            start=1,
        ):
            parsed = _parse_requirement_line(raw_line)
            if parsed is None:
                continue
            pkg, exact_ver, is_pinned = parsed
            norm_pkg = pkg.lower().replace("_", "-")
            resolved_ver = exact_ver or lock_versions.get(norm_pkg)
            if resolved_ver:
                parsed_entries.append(
                    {
                        "line": line_no,
                        "package": pkg,
                        "norm_pkg": norm_pkg,
                        "version": resolved_ver,
                        "version_source": "requirements.txt" if is_pinned else "uv.lock",
                    }
                )
            elif not has_lockfile:
                unpinned_without_lock.append(f"{pkg} (line {line_no})")

        vulnerabilities: list[dict[str, Any]] = []
        source = "osv.dev"

        osv_results = _query_osv_batch([(e["package"], e["version"]) for e in parsed_entries])
        if osv_results is not None and len(osv_results) == len(parsed_entries):
            for entry, vulns in zip(parsed_entries, osv_results):
                for v in vulns:
                    vuln_id = v.get("id", "OSV-UNKNOWN")
                    # Enrich with offline advisory summary/severity if present
                    offline = next(
                        (
                            adv
                            for adv in KNOWN_ADVISORIES.get(entry["norm_pkg"], [])
                            if entry["version"] in adv["affected_versions"]
                        ),
                        None,
                    )
                    vulnerabilities.append(
                        {
                            "file": rel_req,
                            "line": entry["line"],
                            "package": entry["package"],
                            "version": entry["version"],
                            "version_source": entry["version_source"],
                            "advisory_id": vuln_id,
                            "severity": offline["severity"] if offline else "high",
                            "summary": (
                                offline["summary"]
                                if offline
                                else f"Known PyPI advisory {vuln_id} affects {entry['package']}=={entry['version']}."
                            ),
                            "fixed_in": offline["fixed_in"] if offline else "Upgrade to latest patched release",
                        }
                    )
        else:
            source = "offline-advisory-db"
            for entry in parsed_entries:
                for advisory in KNOWN_ADVISORIES.get(entry["norm_pkg"], []):
                    if entry["version"] in advisory["affected_versions"]:
                        vulnerabilities.append(
                            {
                                "file": rel_req,
                                "line": entry["line"],
                                "package": entry["package"],
                                "version": entry["version"],
                                "version_source": entry["version_source"],
                                "advisory_id": advisory["id"],
                                "severity": advisory["severity"],
                                "summary": advisory["summary"],
                                "fixed_in": advisory["fixed_in"],
                            }
                        )

        return {
            "source": source,
            "packages_checked": len(parsed_entries),
            "lockfile_used": "uv.lock" if lock_versions else None,
            "vulnerabilities": vulnerabilities,
            "unpinned_without_lockfile": unpinned_without_lock,
        }

    def execute(self, tool_name: str, arguments: dict[str, Any], tool_call_id: str) -> str:
        """Dispatch a tool call wrapped in a Sentry gen_ai.execute_tool span."""
        dispatch = {
            "list_files": self.list_files,
            "read_file": self.read_file,
            "read_files": self.read_files,
            "search_code": self.search_code,
            "dependency_audit": self.dependency_audit,
            "record_finding": self.record_finding,
        }
        with trace_tool_execution(
            tool_name=tool_name,
            tool_call_id=tool_call_id,
            arguments=arguments,
        ) as span:
            fn = dispatch.get(tool_name)
            if fn is None:
                result: dict[str, Any] = {"error": f"Unknown tool: {tool_name}"}
                span.status = "error"
            else:
                try:
                    result = fn(**arguments)
                except Exception as exc:
                    result = {"error": f"{type(exc).__name__}: {exc}"}
                    span.status = "error"

            serialized = json.dumps(result, ensure_ascii=False)
            span.set_attribute("gen_ai.tool.call.result", serialized[:4000])
            return serialized
