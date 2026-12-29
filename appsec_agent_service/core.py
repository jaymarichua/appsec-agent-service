"""Agent-facing tools around two public primitives.

Wraps the offline baseline reviewer from jaymarichua/claude-appsec-eval and the
rule-based triage bot from jaymarichua/pysecbot. Standard library only, apart
from those two packages. No network calls and no model API calls.
"""

from __future__ import annotations

import os
import threading
import time
import uuid
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from claude_appsec_eval.backends.baseline import BaselineReviewer
from claude_appsec_eval.corpus import default_corpus_path, load_corpus
from claude_appsec_eval.mapping.controls import map_cwe
from claude_appsec_eval.models import BenchmarkCase
from pysecbot.memory.session import Session
from pysecbot.runtime import turn

SERVICE_NAME = "appsec-agent-service"
MAX_DIFF_CHARS = 200_000
MAX_TEXT_CHARS = 20_000
SESSION_TTL_SECONDS = 3600
MAX_SESSIONS = 1000

_DIFF_HEADER = ("diff --git ", "--- ", "+++ ", "@@", "index ", "new file mode", "deleted file mode")


BUNDLED_CORPUS = Path(__file__).resolve().parent / "corpus_cases"


def corpus_path() -> Path:
    """Find the 16-case corpus.

    An installed copy of claude-appsec-eval does not ship its benchmarks
    directory, so the service carries its own copy. CLAUDE_APPSEC_EVAL_CORPUS
    still overrides both.
    """
    if os.environ.get("CLAUDE_APPSEC_EVAL_CORPUS"):
        return default_corpus_path()
    if BUNDLED_CORPUS.is_dir():
        return BUNDLED_CORPUS
    return default_corpus_path()


def added_lines_by_file(diff: str) -> dict[str, str]:
    """Keep only added lines, grouped by post-change path.

    The baseline scanner reads whole file content. Passing a raw unified diff
    would also show it removed lines, so a fixed line such as a bound query
    could hide the vulnerable line that replaced it.
    """
    files: dict[str, list[str]] = {}
    current = "<diff>"
    for line in diff.splitlines():
        if line.startswith("+++ "):
            target = line[4:].strip().split("\t")[0]
            current = target[2:] if target.startswith("b/") else target
            continue
        if line.startswith(_DIFF_HEADER) or line.startswith("\\ "):
            continue
        if line.startswith("+"):
            files.setdefault(current, []).append(line[1:])
    return {path: "\n".join(lines) + "\n" for path, lines in files.items()}

_EXT_LANGUAGE = {
    ".py": "python", ".ts": "typescript", ".tsx": "typescript", ".js": "javascript",
    ".jsx": "javascript", ".tf": "terraform", ".tf.json": "terraform",
}


def infer_language(paths: Iterable[str]) -> str:
    """Guess the language from file extensions. Some baseline rules only run for certain languages."""
    counts: dict[str, int] = {}
    for path in paths:
        lower = path.lower()
        if lower.endswith((".yml", ".yaml")) and ".github/workflows/" in lower:
            lang = "yaml"
        else:
            lang = next((v for ext, v in _EXT_LANGUAGE.items() if lower.endswith(ext)), None)
        if lang:
            counts[lang] = counts.get(lang, 0) + 1
    if not counts:
        return "unknown"
    return max(counts, key=lambda k: counts[k])


_reviewer = BaselineReviewer()
_sessions: dict[str, tuple[float, Session]] = {}
_sessions_lock = threading.Lock()
_corpus_lock = threading.Lock()
_corpus_cache: tuple[str, float, list[Any]] | None = None


def _corpus_stamp(path: Path) -> float:
    try:
        stamp = path.stat().st_mtime
    except OSError:
        return 0.0
    if path.is_dir():
        for child in path.iterdir():
            try:
                stamp = max(stamp, child.stat().st_mtime)
            except OSError:
                continue
    return stamp


def load_cases() -> list[Any]:
    """Load the corpus once and reuse it until the files on disk change."""
    global _corpus_cache
    path = corpus_path()
    stamp = _corpus_stamp(path)
    key = str(path)
    with _corpus_lock:
        if _corpus_cache is not None and _corpus_cache[0] == key and _corpus_cache[1] == stamp:
            return _corpus_cache[2]
        cases = load_corpus(path)
        _corpus_cache = (key, stamp, cases)
        return cases


class ToolError(Exception):
    """A caller mistake. The message is safe to return."""

    def __init__(self, message: str, status: int = 400) -> None:
        super().__init__(message)
        self.status = status


def _require_str(args: dict[str, Any], key: str, limit: int) -> str:
    value = args.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ToolError(f"'{key}' must be a non-empty string")
    if len(value) > limit:
        raise ToolError(f"'{key}' is longer than {limit} characters", 413)
    return value


def review_diff(args: dict[str, Any]) -> dict[str, Any]:
    """Run the offline baseline reviewer on a caller-supplied diff or file set."""
    diff = args.get("diff", "")
    files = args.get("files") or {}
    if not isinstance(diff, str):
        raise ToolError("'diff' must be a string")
    if not isinstance(files, dict) or not all(
        isinstance(k, str) and isinstance(v, str) for k, v in files.items()
    ):
        raise ToolError("'files' must be an object mapping path to file content")
    if not diff.strip() and not files:
        raise ToolError("provide 'diff', 'files', or both")
    if len(diff) + sum(len(v) for v in files.values()) > MAX_DIFF_CHARS:
        raise ToolError(f"input is longer than {MAX_DIFF_CHARS} characters", 413)
    scanned = dict(files)
    source = "files" if files else "added lines of diff"
    if not scanned:
        scanned = added_lines_by_file(diff)
        if not scanned:
            raise ToolError("'diff' contains no added lines; pass post-change 'files' instead")
    case = BenchmarkCase(
        id=str(args.get("id") or "adhoc"),
        title="caller supplied change",
        language=str(args.get("language") or infer_language(scanned.keys())),
        kind="true_positive",
        summary="",
        diff=diff,
        files=scanned,
        expected=(),
    )
    result = _reviewer.review(case)
    return {
        "reviewer": "claude-appsec-eval baseline (offline pattern scanner)",
        "findings": [f.to_dict() for f in result.findings],
        "finding_count": len(result.findings),
        "scanned": source,
        "language": case.language,
        "latency_ms": round(result.telemetry.latency_ms, 3),
        "limits": (
            "The baseline scanner covers the weakness classes in the bundled "
            "16-case corpus. No finding does not mean the change is safe."
        ),
    }


def triage_text(args: dict[str, Any]) -> dict[str, Any]:
    """Ask PySecBot one question or paste a snippet. Optional session keeps context."""
    text = _require_str(args, "text", MAX_TEXT_CHARS)
    session_id = args.get("session_id")
    if session_id is not None and not isinstance(session_id, str):
        raise ToolError("'session_id' must be a string")
    now = time.time()
    with _sessions_lock:
        for key, (seen, _) in list(_sessions.items()):
            if now - seen > SESSION_TTL_SECONDS:
                del _sessions[key]
        if session_id and session_id in _sessions:
            session = _sessions[session_id][1]
        else:
            session = Session()
            session_id = uuid.uuid4().hex
            if len(_sessions) >= MAX_SESSIONS:
                oldest = min(_sessions, key=lambda k: _sessions[k][0])
                del _sessions[oldest]
        result = turn(text, session)
        _sessions[session_id] = (now, session)
    return {
        "reply": result.reply,
        "module": result.module,
        "session_id": session_id,
        "latency_ms": round(result.latency_ms, 3),
    }


def map_cwe_tool(args: dict[str, Any]) -> dict[str, Any]:
    cwe = _require_str(args, "cwe", 20)
    try:
        mapping = map_cwe(cwe)
    except ValueError as exc:
        raise ToolError(str(exc)) from exc
    return {
        "cwe": mapping.cwe,
        "owasp": (
            {"id": mapping.owasp_id, "name": mapping.owasp_name} if mapping.owasp_id else None
        ),
        "cps234": list(mapping.cps234),
        "essential_eight": list(mapping.essential_eight),
        "notes": mapping.notes,
    }


def list_corpus_cases(args: dict[str, Any]) -> dict[str, Any]:
    """List corpus case ids. Labels are not returned."""
    cases = load_cases()
    return {
        "cases": [
            {"id": c.id, "language": c.language, "title": c.title} for c in cases
        ],
        "count": len(cases),
    }


def corpus_case(args: dict[str, Any]) -> dict[str, Any]:
    """Return one corpus case's diff and files, without its label."""
    case_id = _require_str(args, "case_id", 100)
    for c in load_cases():
        if c.id == case_id:
            return {
                "id": c.id,
                "language": c.language,
                "title": c.title,
                "summary": c.summary,
                "diff": c.diff,
                "files": dict(c.files),
            }
    raise ToolError(f"unknown case_id {case_id!r}", 404)


TOOLS: dict[str, dict[str, Any]] = {
    "review_diff": {
        "fn": review_diff,
        "description": (
            "Review a unified diff or post-change files for application security "
            "findings (CWE, severity, file, line, remediation) with an offline scanner."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "diff": {"type": "string", "description": "Unified diff of the change."},
                "files": {
                    "type": "object",
                    "description": "Post-change files, path to content.",
                    "additionalProperties": {"type": "string"},
                },
                "language": {"type": "string"},
                "id": {"type": "string"},
            },
        },
    },
    "triage_text": {
        "fn": triage_text,
        "description": (
            "Ask a rule-based AppSec and cloud security triage bot a question, "
            "look up a CWE, or paste a code snippet. Pass back session_id to keep context."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string"},
                "session_id": {"type": "string"},
            },
            "required": ["text"],
        },
    },
    "map_cwe": {
        "fn": map_cwe_tool,
        "description": "Map a CWE identifier to OWASP Top 10:2021 and Australian control references.",
        "inputSchema": {
            "type": "object",
            "properties": {"cwe": {"type": "string"}},
            "required": ["cwe"],
        },
    },
    "list_corpus_cases": {
        "fn": list_corpus_cases,
        "description": "List the labelled AppSec review corpus cases, without labels.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    "corpus_case": {
        "fn": corpus_case,
        "description": "Fetch one corpus case diff and files, without its label, to test a reviewer.",
        "inputSchema": {
            "type": "object",
            "properties": {"case_id": {"type": "string"}},
            "required": ["case_id"],
        },
    },
}


def call_tool(name: str, args: dict[str, Any] | None) -> dict[str, Any]:
    if name not in TOOLS:
        raise ToolError(f"unknown tool {name!r}", 404)
    if args is None:
        args = {}
    if not isinstance(args, dict):
        raise ToolError("arguments must be an object")
    return TOOLS[name]["fn"](args)
