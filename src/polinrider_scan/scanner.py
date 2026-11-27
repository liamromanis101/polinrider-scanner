"""Scan orchestration for remote repos (via gh + ssh) and local paths."""

from __future__ import annotations

import os
import posixpath
import tempfile
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from . import gitsource as g
from .rules import CONFIG_RE, GIT_HOOK_NAMES, SEV_RANK, ContentScanner, Finding

RISKY_PATH_RE = CONFIG_RE  # reused for history heuristics
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".tox", "dist", "build", ".next"}


@dataclass
class Options:
    history: bool = False
    activity: bool = False
    max_blob_bytes: int = 8 * 1024 * 1024
    keep_dir: Optional[str] = None
    include_vendor: bool = False
    backdate_days: int = 30
    include_tags: bool = True


@dataclass
class RepoResult:
    target: str
    findings: List[Finding] = field(default_factory=list)
    error: Optional[str] = None
    refs_scanned: int = 0
    blobs_scanned: int = 0
    seconds: float = 0.0

    @property
    def worst(self) -> Optional[str]:
        if not self.findings:
            return None
        return max((f.severity for f in self.findings), key=lambda s: SEV_RANK[s])

    @property
    def status(self) -> str:
        if self.error and not self.findings:
            return "ERROR"
        w = self.worst
        if w is None:
            return "EMPTY" if self.refs_scanned == 0 and self.blobs_scanned == 0 else "CLEAN"
        if SEV_RANK[w] >= SEV_RANK["critical"]:
            return "INFECTED"
        if SEV_RANK[w] >= SEV_RANK["high"]:
            return "LIKELY-INFECTED"
        return "REVIEW"

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "status": self.status,
            "worst_severity": self.worst,
            "refs_scanned": self.refs_scanned,
            "blobs_scanned": self.blobs_scanned,
            "seconds": round(self.seconds, 2),
            "error": self.error,
            "findings": [f.to_dict() for f in sorted(
                self.findings, key=lambda f: (-SEV_RANK[f.severity], f.path, f.rule_id))],
        }


def _scan_object_db(gitdir: str, scanner: ContentScanner, opts: Options, res: RepoResult) -> None:
    # oid -> (path, [refs])
    targets: Dict[str, Tuple[str, List[str]]] = {}
    tips = g.ref_tips(gitdir, opts.include_tags)
    res.refs_scanned = len(tips)
    for ref, commit in tips.items():
        for oid, path in g.tree_blobs(gitdir, commit):
            if oid in targets:
                targets[oid][1].append(ref)
            else:
                targets[oid] = (path, [ref])
    if opts.history:
        for oid, path in g.all_reachable_blobs(gitdir):
            if oid not in targets:
                targets[oid] = (path, ["(history)"])

    seen: Dict[Tuple[str, str], Finding] = {}
    for oid, data in g.read_blobs(gitdir, list(targets), opts.max_blob_bytes):
        res.blobs_scanned += 1
        path, refs = targets[oid]
        for f in scanner.scan(path, data):
            key = (f.rule_id, f"{path}@{oid}")
            if key in seen:
                seen[key].refs.extend(refs)
                continue
            f.refs, f.oid = list(refs), oid
            seen[key] = f
            res.findings.append(f)

    if opts.history:
        _history_heuristics(gitdir, opts, res)


def _history_heuristics(gitdir: str, opts: Options, res: RepoResult) -> None:
    limit = opts.backdate_days * 86400
    for sha, at, ct, who, paths in g.commits_with_dates(gitdir):
        risky = [p for p in paths if RISKY_PATH_RE.search(p) or p.endswith((".woff2", ".woff", "tasks.json"))
                 or "/.claude/" in "/" + p or posixpath.basename(p) == "temp_auto_push.bat"]
        if risky and ct - at > limit:
            res.findings.append(Finding(
                "PR-G001", "low",
                "Backdated commit touching injection-target files (possible history rewrite)",
                risky[0], detail=(f"commit {sha[:12]} by {who}: authored "
                                  f"{time.strftime('%Y-%m-%d', time.gmtime(at))}, committed "
                                  f"{time.strftime('%Y-%m-%d', time.gmtime(ct))}; files: {', '.join(risky[:5])}"),
                refs=[sha]))


def _dedupe(findings: List[Finding]) -> List[Finding]:
    merged: Dict[Tuple[str, str, Optional[int]], Finding] = {}
    for f in findings:
        key = (f.rule_id, f.path, f.line)
        if key in merged:
            merged[key].refs.extend(f.refs)
        else:
            merged[key] = f
    return list(merged.values())


def scan_remote(repo: dict, scanner: ContentScanner, opts: Options) -> RepoResult:
    name = repo.get("full_name") or repo.get("nameWithOwner") or "?"
    res = RepoResult(target=name)
    t0 = time.monotonic()
    url = repo.get("ssh_url") or repo.get("sshUrl")
    if not url:
        res.error = "no ssh_url for repository"
        return res
    if opts.keep_dir:
        os.makedirs(opts.keep_dir, exist_ok=True)
        gitdir = os.path.join(opts.keep_dir, name.replace("/", "__") + ".git")
        own_tmp = None
    else:
        own_tmp = tempfile.mkdtemp(prefix="polinrider-")
        gitdir = os.path.join(own_tmp, "repo.git")
    try:
        if os.path.isdir(gitdir):
            g.git(gitdir, "fetch", "--quiet", "--prune", "--prune-tags", "origin",
                  "+refs/heads/*:refs/heads/*", "+refs/tags/*:refs/tags/*", timeout=1800)
        else:
            g.clone_bare(url, gitdir)
        _scan_object_db(gitdir, scanner, opts, res)
        if opts.activity:
            for ev in g.force_push_activity(name):
                actor = (ev.get("actor") or {}).get("login", "?")
                res.findings.append(Finding(
                    "PR-G002", "info", "Force push recorded in repository activity log", ev.get("ref", "?"),
                    detail=f"{ev.get('timestamp', '?')} by {actor}: {ev.get('before', '')[:12]} -> "
                           f"{ev.get('after', '')[:12]}"))
    except g.ToolError as e:
        res.error = str(e)
    finally:
        if own_tmp:
            g.rmtree(own_tmp)
        res.seconds = time.monotonic() - t0
    return res


def _read_hooks_path(gitdir: str) -> Optional[str]:
    """Return core.hooksPath from a repo's local config without invoking git."""
    try:
        with open(os.path.join(gitdir, "config"), encoding="utf-8", errors="replace") as fh:
            section = ""
            for line in fh:
                t = line.strip()
                if t.startswith("["):
                    section = t.strip("[]").split()[0].lower() if t.strip("[]") else ""
                elif section == "core" and "=" in t:
                    k, v = t.split("=", 1)
                    if k.strip().lower() == "hookspath":
                        return v.strip().strip('"')
    except OSError:
        pass
    return None


def _local_git_hooks(root: str, scanner: ContentScanner, opts: Options) -> List[Finding]:
    """Active hooks in .git/hooks and in core.hooksPath (never pushed, so local-only)."""
    out: List[Finding] = []
    gitdir = os.path.join(root, ".git")
    if not os.path.isdir(gitdir):
        return out
    dirs = [(os.path.join(gitdir, "hooks"), ".git/hooks")]
    hp = _read_hooks_path(gitdir)
    if hp:
        full = hp if os.path.isabs(hp) else os.path.join(root, hp)
        full = os.path.expanduser(full)
        if os.path.normpath(full) != os.devnull:
            inside = os.path.abspath(full).startswith(os.path.abspath(root) + os.sep)
            label = os.path.relpath(full, root).replace(os.sep, "/") if inside else full
            out.append(Finding("PR-X010", "info", "Repository sets core.hooksPath (hooks run from a custom "
                               "directory)", ".git/config", detail=f"core.hooksPath = {hp}", refs=["(local)"]))
            dirs.append((full, label))
    for d, label in dirs:
        try:
            names = sorted(os.listdir(d))
        except OSError:
            continue
        for n in names:
            fp = os.path.join(d, n)
            if n.endswith(".sample") or not os.path.isfile(fp) or os.path.islink(fp):
                continue
            stem = n.rsplit(".", 1)[0] if n.endswith((".sh", ".ps1", ".cmd", ".bat")) else n
            if stem not in GIT_HOOK_NAMES:
                continue
            try:
                if os.path.getsize(fp) > opts.max_blob_bytes:
                    continue
                with open(fp, "rb") as fh:
                    data = fh.read()
            except OSError:
                continue
            for f in scanner.scan_hook(f"{label}/{n}", data) + scanner.scan(f"{label}/{n}", data):
                f.refs = ["(local)"]
                out.append(f)
    return _dedupe(out)


def scan_local(path: str, scanner: ContentScanner, opts: Options) -> RepoResult:
    """Scan a working tree on disk, plus its git object DB if present."""
    res = RepoResult(target=os.path.abspath(path))
    t0 = time.monotonic()
    root = os.path.abspath(path)
    try:
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d != ".git" and (opts.include_vendor or d not in SKIP_DIRS)]
            for fn in filenames:
                full = os.path.join(dirpath, fn)
                if os.path.islink(full):
                    continue
                try:
                    if os.path.getsize(full) > opts.max_blob_bytes:
                        continue
                    with open(full, "rb") as fh:
                        data = fh.read()
                except OSError:
                    continue
                res.blobs_scanned += 1
                rel = os.path.relpath(full, root).replace(os.sep, "/")
                for f in scanner.scan(rel, data):
                    f.refs = ["(worktree)"]
                    res.findings.append(f)
        res.findings.extend(_local_git_hooks(root, scanner, opts))
        gitdir = os.path.join(root, ".git")
        if os.path.isdir(gitdir) or (os.path.isfile(os.path.join(root, "HEAD")) and
                                     os.path.isdir(os.path.join(root, "objects"))):
            gd = gitdir if os.path.isdir(gitdir) else root
            _scan_object_db(gd, scanner, opts, res)
            res.findings = _dedupe(res.findings)
    except (g.ToolError, OSError) as e:
        res.error = str(e)
    res.seconds = time.monotonic() - t0
    return res
