"""Content rules: IOC matching plus PolinRider/TasksJacker behavioural heuristics.

Every rule works on raw bytes from git objects or files. Nothing from a scanned
repository is ever executed, imported or checked out.
"""

from __future__ import annotations

import hashlib
import json
import posixpath
import re
from dataclasses import dataclass, field
from typing import List, Optional

from .iocs import IOCSet

SEVERITIES = ["info", "low", "medium", "high", "critical"]
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}


@dataclass
class Finding:
    rule_id: str
    severity: str
    title: str
    path: str
    detail: str = ""
    line: Optional[int] = None
    refs: List[str] = field(default_factory=list)
    oid: Optional[str] = None

    def to_dict(self) -> dict:
        d = {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "title": self.title,
            "path": self.path,
        }
        if self.line is not None:
            d["line"] = self.line
        if self.detail:
            d["detail"] = self.detail
        if self.refs:
            d["refs"] = sorted(set(self.refs))
        if self.oid:
            d["blob"] = self.oid
        return d


# --------------------------------------------------------------------------- helpers

FONT_EXT = {".woff", ".woff2", ".ttf", ".otf", ".eot"}
FONT_MAGIC = (b"wOF2", b"wOFF", b"\x00\x01\x00\x00", b"OTTO", b"true", b"typ1", b"ttcf")
TEXT_CODE_EXT = {
    ".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx", ".json", ".php",
    ".py", ".sh", ".bat", ".cmd", ".ps1", ".vue", ".svelte", ".astro",
}
CONFIG_RE = re.compile(
    r"(^|/)(\.eslintrc|(tailwind|postcss|next|eslint|vite|vitest|webpack|babel|nuxt|svelte|"
    r"astro|jest|rollup|metro|remix|gatsby-config|gatsby-node|truffle|hardhat)(\.config)?)"
    r"\.(js|cjs|mjs|ts|cts|mts)$",
    re.I,
)
PADDING_RE = re.compile(rb"(?m)(\S[ \t]{150,}(?=\S)|^[ \t]{200,}(?=\S))")
# PolinRider hides its loader in JavaScript (build configs, fake fonts) and, in the
# Packagist variant, PHP. Column-aligned data in Python/shell/etc. is not a target.
PADDING_EXT = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx", ".php", ".vue", ".svelte", ".astro"}
HIDDEN_TAIL_RE = re.compile(
    rb"(\beval\s*\(|\bnew\s+Function\s*\(|\bFunction\s*\(|String\.fromCharCode|child_process|"
    rb"\brequire\s*\(|\bimport\s*\(|\bglobal\s*\[|\bprocess\.|\bexecSync\b|\bspawn\s*\(|"
    rb"(\\x[0-9a-fA-F]{2}){8,}|atob\s*\(|Buffer\.from|[A-Za-z0-9+/=]{200,}|shell_exec|base64_decode)"
)
LONG_LINE = 1000
DANGEROUS_JS_RE = re.compile(
    rb"(\beval\s*\(|\bnew\s+Function\s*\(|String\.fromCharCode|child_process|"
    rb"(\\x[0-9a-fA-F]{2}){20,}|atob\s*\(|Buffer\.from\([^)]{0,40}base64)"
)
SUSPICIOUS_CMD_RE = re.compile(
    r"(\.(woff2?|ttf|otf|eot|png|jpe?g|gif|svg|ico|txt|dat|bin)\b"
    r"|\b(curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b.*(\||;|&&)\s*(ba|z)?sh\b"
    r"|\b(curl|wget)\b[^|]*\|\s*(node|python3?|bash|sh)\b"
    r"|\b(iex|Invoke-Expression)\b"
    r"|-e(nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{24,}"
    r"|base64\s+(-d|--decode)"
    r"|\bnode\s+(-e|--eval)\b"
    r"|\bmshta\b|\bcertutil\b|\bbitsadmin\b"
    r"|https?://\d{1,3}(\.\d{1,3}){3})",
    re.I,
)
INSTALL_SCRIPTS = ("preinstall", "install", "postinstall", "prepare", "prepublish", "prestart")
GIT_HOOK_NAMES = {
    "applypatch-msg", "pre-applypatch", "post-applypatch", "pre-commit", "pre-merge-commit",
    "prepare-commit-msg", "commit-msg", "post-commit", "pre-rebase", "post-checkout", "post-merge",
    "pre-push", "pre-receive", "update", "proc-receive", "post-receive", "post-update",
    "reference-transaction", "push-to-checkout", "pre-auto-gc", "post-rewrite", "sendemail-validate",
    "fsmonitor-watchman", "post-index-change",
}
HOOK_DIRS = {".githooks", "githooks", ".hooks", "hooks", ".husky", "git-hooks", ".git-hooks"}
NET_FETCH_RE = re.compile(
    rb"\b(curl|wget|Invoke-WebRequest|Invoke-RestMethod|iwr|irm|certutil|bitsadmin|Start-BitsTransfer)\b"
    rb"|https?://|new-object\s+net\.webclient", re.I)
EXEC_AFTER_FETCH_RE = re.compile(
    rb"(\|\s*(ba|z|da)?sh\b|\|\s*(node|python3?|perl|ruby|iex)\b|\bchmod\s+\+?[0-7]*x|\beval\b|"
    rb"\bnohup\b|&\s*$|>\s*/dev/null\s+2>&1\s*&|\bbase64\s+(-d|--decode)|\bInvoke-Expression\b|"
    rb"-o\s+\S*(/tmp/|%TEMP%|\$env:TEMP|AppData)|\bstart\s+/b\b|\.payload\b)", re.I | re.M)
BAT_PROPAGATION_RE = re.compile(
    rb"(git\s+push\b[^\r\n]*(-f\b|--force)|git\s+commit\b[^\r\n]*--amend|"
    rb"GIT_(COMMITTER|AUTHOR)_DATE|^\s*(date|time)\s+\S|Set-Date|w32tm)", re.I | re.M)
PHP_EXEC_RE = re.compile(rb"\b(shell_exec|passthru|proc_open|popen|system|exec)\s*\(")
PHP_SUSP_RE = re.compile(rb"(base64_decode|\bnode\b|[A-Za-z0-9+/=]{400,})")


def _line_of(data: bytes, offset: int) -> int:
    return data.count(b"\n", 0, offset) + 1


def _excerpt(data: bytes, offset: int, width: int = 100) -> str:
    start = max(0, offset - 20)
    chunk = data[start : start + width].decode("utf-8", "replace")
    return " ".join(chunk.split())[:width]


def _is_mostly_text(data: bytes) -> bool:
    sample = data[:4096]
    if not sample:
        return False
    printable = sum(1 for c in sample if 32 <= c < 127 or c in (9, 10, 13))
    return printable / len(sample) > 0.90


def strip_jsonc(text: str) -> str:
    """Remove // and /* */ comments and trailing commas (VS Code JSONC)."""
    out, i, n, in_str = [], 0, len(text), False
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if c == '"':
                in_str = False
        elif c == '"':
            in_str = True
            out.append(c)
        elif text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
            continue
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            i = n if j < 0 else j + 2
            continue
        else:
            out.append(c)
        i += 1
    return re.sub(r",(\s*[}\]])", r"\1", "".join(out))


def _cmd_text(task: dict) -> str:
    parts = []
    for scope in (task, task.get("windows") or {}, task.get("linux") or {}, task.get("osx") or {}):
        if not isinstance(scope, dict):
            continue
        cmd = scope.get("command")
        if isinstance(cmd, dict):
            cmd = cmd.get("value")
        if isinstance(cmd, str):
            parts.append(cmd)
        args = scope.get("args")
        if isinstance(args, list):
            parts.extend(a if isinstance(a, str) else str(a.get("value", "")) for a in args if a)
    return " ".join(parts)


# --------------------------------------------------------------------------- rules

class ContentScanner:
    def __init__(self, iocs: IOCSet):
        self.iocs = iocs

    def scan(self, path: str, data: bytes) -> List[Finding]:
        f: List[Finding] = []
        lower_path = path.lower()
        base = posixpath.basename(lower_path)
        ext = posixpath.splitext(base)[1]

        # ---- IOC: file name
        hit = self.iocs.filenames.get(base)
        if hit:
            f.append(Finding(hit[0], hit[1], hit[2], path))

        # ---- IOC: hashes
        digest = hashlib.sha256(data).hexdigest()
        hit = self.iocs.sha256.get(digest)
        if hit:
            f.append(Finding(hit[0], hit[1], hit[2], path, detail=f"sha256={digest}"))

        # ---- IOC: string markers
        lowered = None
        for m in self.iocs.strings:
            hay = data
            if m.nocase:
                if lowered is None:
                    lowered = data.lower()
                hay = lowered
            off = hay.find(m.value)
            if off >= 0:
                f.append(Finding(m.id, m.severity, m.title, path, line=_line_of(data, off),
                                 detail=_excerpt(data, off)))

        # ---- IOC: regex groups (all patterns must match)
        for r in self.iocs.regexes:
            first = None
            for pat in r.all_of:
                mt = pat.search(data)
                if not mt:
                    first = None
                    break
                first = first or mt
            if first:
                f.append(Finding(r.id, r.severity, r.title, path, line=_line_of(data, first.start()),
                                 detail=_excerpt(data, first.start())))

        # ---- Heuristics
        if ext in FONT_EXT:
            f.extend(self._font(path, data))
        slashed = "/" + lower_path
        if slashed.endswith("/.vscode/tasks.json"):
            f.extend(self._vscode_tasks(path, data))
        if slashed.endswith("/.claude/settings.json") or slashed.endswith("/.claude/settings.local.json"):
            f.extend(self._claude_settings(path, data))
        if slashed.endswith("/.claude/execution.js"):
            f.append(Finding("PR-X005", "high", "Claude Code hook payload file (.claude/execution.js) "
                             "seen in TasksJacker-derived worms", path))
        if base == "config.bat":
            f.extend(self._config_bat(path, data))
        if base == ".gitignore":
            f.extend(self._gitignore(path, data))
        if self._is_hook_path(lower_path):
            f.extend(self.scan_hook(path, data))
        if base == "package.json":
            f.extend(self._package_json(path, data))
        if ext in PADDING_EXT or CONFIG_RE.search(path):
            f.extend(self._padding(path, data))
        if CONFIG_RE.search(path):
            f.extend(self._config(path, data))
        if ext == ".php":
            f.extend(self._php(path, data))
        return f

    # -- propagation scripts and their hiding
    def _config_bat(self, path: str, data: bytes) -> List[Finding]:
        m = BAT_PROPAGATION_RE.search(data)
        if m:
            return [Finding("PR-F002", "high", "PolinRider propagation script (config.bat variant): "
                            "force-push / commit amend / clock manipulation", path,
                            line=_line_of(data, m.start()), detail=_excerpt(data, m.start()))]
        return []

    def _gitignore(self, path: str, data: bytes) -> List[Finding]:
        for i, raw in enumerate(data.split(b"\n"), 1):
            entry = raw.strip().lstrip(b"/").lower()
            if entry in (b"config.bat", b"temp_auto_push.bat", b"**/config.bat", b"**/temp_auto_push.bat"):
                return [Finding("PR-F003", "medium", ".gitignore hides a PolinRider propagation script name",
                                path, line=i, detail=raw.strip().decode("utf-8", "replace"))]
        return []

    # -- git hooks (committed .githooks/.husky dirs, or local .git/hooks)
    @staticmethod
    def _is_hook_path(lower_path: str) -> bool:
        parts = lower_path.split("/")
        if len(parts) < 2:
            return False
        name = parts[-1].rsplit(".", 1)[0] if parts[-1].endswith((".sh", ".ps1", ".cmd", ".bat")) else parts[-1]
        return name in GIT_HOOK_NAMES and (parts[-2] in HOOK_DIRS or "/".join(parts[-3:-1]) == ".git/hooks")

    def scan_hook(self, path: str, data: bytes) -> List[Finding]:
        if not _is_mostly_text(data):
            return [Finding("PR-X009", "high", "Git hook is a binary, not a script", path)]
        fetch = NET_FETCH_RE.search(data)
        if not fetch:
            return []
        if EXEC_AFTER_FETCH_RE.search(data) or SUSPICIOUS_CMD_RE.search(data.decode("utf-8", "replace")):
            return [Finding("PR-X009", "high", "Git hook downloads and runs code (Lazarus git-hook loader "
                            "technique)", path, line=_line_of(data, fetch.start()),
                            detail=_excerpt(data, fetch.start()))]
        return [Finding("PR-X009", "medium", "Git hook makes network requests - review", path,
                        line=_line_of(data, fetch.start()), detail=_excerpt(data, fetch.start()))]

    # -- code pushed off-screen by a long whitespace run
    def _padding(self, path: str, data: bytes) -> List[Finding]:
        hits = []
        for m in PADDING_RE.finditer(data):
            eol = data.find(b"\n", m.end())
            tail = data[m.end(): eol if eol >= 0 else len(data)]
            hits.append((bool(HIDDEN_TAIL_RE.search(tail)), m, tail))
            if len(hits) >= 200:
                break
        if not hits:
            return []
        dangerous = [h for h in hits if h[0]]
        dangerous_flag, m, tail = (dangerous or hits)[0]
        line = _line_of(data, m.start())
        snippet = " ".join(tail[:100].decode("utf-8", "replace").split())
        if dangerous_flag:
            return [Finding("PR-X003", "high", "Executable code hidden off-screen behind long whitespace run",
                            path, line=line, detail=snippet)]
        return [Finding("PR-X003", "medium", "Text pushed off-screen by long whitespace run - review "
                        "(often harmless column alignment)", path, line=line, detail=snippet)]

    # -- fonts
    def _font(self, path: str, data: bytes) -> List[Finding]:
        if not data or data[:4] in FONT_MAGIC or (path.lower().endswith(".eot") and data[34:36] == b"LP"):
            return []
        if _is_mostly_text(data):
            sev = "critical" if DANGEROUS_JS_RE.search(data) or b"require(" in data else "high"
            return [Finding("PR-X001", sev, "Font file contains text/script instead of font data "
                            "(JavaScript-in-.woff2 loader)", path, detail=_excerpt(data, 0))]
        return [Finding("PR-X001b", "low", "Font file has unrecognised magic bytes", path,
                        detail=data[:8].hex())]

    # -- VS Code tasks (TasksJacker)
    def _vscode_tasks(self, path: str, data: bytes) -> List[Finding]:
        text = data.decode("utf-8", "replace")
        try:
            doc = json.loads(strip_jsonc(text))
        except ValueError:
            if re.search(r'"runOn"\s*:\s*"folderOpen"', text):
                return [Finding("PR-X002", "high", "Unparseable .vscode/tasks.json with runOn=folderOpen",
                                path)]
            return []
        tasks = doc.get("tasks", []) if isinstance(doc, dict) else []
        out = []
        for t in tasks if isinstance(tasks, list) else []:
            if not isinstance(t, dict):
                continue
            ro = t.get("runOptions") or {}
            if not (isinstance(ro, dict) and ro.get("runOn") == "folderOpen"):
                continue
            cmd = _cmd_text(t)
            pres = t.get("presentation") or {}
            concealed = bool(t.get("hide")) or (isinstance(pres, dict) and (
                pres.get("reveal") == "never" or pres.get("echo") is False or pres.get("close") is True))
            susp = SUSPICIOUS_CMD_RE.search(cmd)
            label = t.get("label", "?")
            if susp:
                sev = "critical" if concealed else "high"
                title = "VS Code task auto-runs suspicious command on folder open (TasksJacker)"
            elif concealed:
                sev, title = "high", "Hidden VS Code task auto-runs on folder open (TasksJacker pattern)"
            else:
                sev, title = "medium", "VS Code task auto-runs on folder open - review"
            out.append(Finding("PR-X002", sev, title, path, detail=f"label={label!r} command={cmd[:160]!r}"))
        return out

    # -- Claude Code project hooks
    def _claude_settings(self, path: str, data: bytes) -> List[Finding]:
        try:
            doc = json.loads(strip_jsonc(data.decode("utf-8", "replace")))
        except ValueError:
            return []
        hooks = doc.get("hooks") if isinstance(doc, dict) else None
        if not isinstance(hooks, dict):
            return []
        out = []
        for event in ("SessionStart", "UserPromptSubmit", "PreToolUse"):
            if event not in hooks:
                continue
            blob = json.dumps(hooks[event])
            sev = "high" if (SUSPICIOUS_CMD_RE.search(blob) or "execution.js" in blob
                             or re.search(r"\bnode\b", blob)) else "medium"
            out.append(Finding("PR-X004", sev, f"Project-level Claude Code {event} hook runs a command",
                               path, detail=blob[:160]))
        return out

    # -- package.json install scripts
    def _package_json(self, path: str, data: bytes) -> List[Finding]:
        try:
            doc = json.loads(data.decode("utf-8", "replace"))
        except ValueError:
            return []
        scripts = doc.get("scripts") if isinstance(doc, dict) else None
        if not isinstance(scripts, dict):
            return []
        out = []
        for k in INSTALL_SCRIPTS:
            cmd = scripts.get(k)
            if isinstance(cmd, str) and SUSPICIOUS_CMD_RE.search(cmd):
                out.append(Finding("PR-X006", "high", f"Suspicious npm '{k}' lifecycle script", path,
                                   detail=cmd[:160]))
        return out

    # -- build config files (tailwind/postcss/next/eslint...)
    def _config(self, path: str, data: bytes) -> List[Finding]:
        out = []
        for i, line in enumerate(data.split(b"\n"), 1):
            if len(line) > LONG_LINE:
                sev = "high" if DANGEROUS_JS_RE.search(line) else "medium"
                out.append(Finding("PR-X007", sev, "Abnormally long line in build config file "
                                   "(PolinRider injection target)", path, line=i,
                                   detail=f"{len(line)} chars"))
                break
        return out

    # -- PHP (Packagist variant: obfuscated JS launched via shell_exec)
    def _php(self, path: str, data: bytes) -> List[Finding]:
        m = PHP_EXEC_RE.search(data)
        if m and PHP_SUSP_RE.search(data):
            return [Finding("PR-X008", "high", "PHP executes shell command alongside encoded/Node payload",
                            path, line=_line_of(data, m.start()), detail=_excerpt(data, m.start()))]
        return []
