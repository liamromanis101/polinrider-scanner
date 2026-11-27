"""Git and gh plumbing.

Safety model: remote repositories are cloned *bare* over SSH, so there is no
working tree, no checkout, no submodules and no hooks. Content is read straight
from the object database with ``git cat-file``. Hardening config is forced on
every git invocation so a hostile local repo config cannot run code either.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import threading
from typing import Dict, Iterator, List, Optional, Tuple

GIT_HARDENING = [
    "-c", "core.hooksPath=/dev/null",
    "-c", "core.fsmonitor=false",
    "-c", "core.sshCommand=" + os.environ.get("GIT_SSH_COMMAND", "ssh -o BatchMode=yes"),
    "-c", "submodule.recurse=false",
    "-c", "protocol.ext.allow=never",
    "-c", "credential.helper=",
    "-c", "uploadpack.packObjectsHook=",
]
def git_env() -> dict:
    return {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1", "GIT_LFS_SKIP_SMUDGE": "1"}


class ToolError(RuntimeError):
    pass


def _run(cmd: List[str], *, cwd: Optional[str] = None, input_: Optional[bytes] = None,
         timeout: Optional[int] = None) -> bytes:
    try:
        p = subprocess.run(cmd, cwd=cwd, input=input_, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, env=git_env(), timeout=timeout)
    except FileNotFoundError as e:
        raise ToolError(f"{cmd[0]} not found on PATH") from e
    except subprocess.TimeoutExpired as e:
        raise ToolError(f"timeout: {' '.join(cmd[:4])}") from e
    if p.returncode != 0:
        raise ToolError(f"{' '.join(cmd[:4])} failed: {p.stderr.decode('utf-8', 'replace').strip()[:400]}")
    return p.stdout


def git(gitdir: str, *args: str, input_: Optional[bytes] = None, timeout: Optional[int] = None) -> bytes:
    return _run(["git", *GIT_HARDENING, "--git-dir", gitdir, *args], input_=input_, timeout=timeout)


# --------------------------------------------------------------------------- gh

def gh_json(*args: str) -> object:
    return json.loads(_run(["gh", *args], timeout=600) or b"null")


def _json_stream(text: str) -> List[object]:
    """Parse concatenated JSON documents, e.g. `[...][...]` from `gh api --paginate`."""
    dec = json.JSONDecoder()
    docs: List[object] = []
    i, n = 0, len(text)
    while True:
        while i < n and text[i].isspace():
            i += 1
        if i >= n:
            return docs
        doc, i = dec.raw_decode(text, i)
        docs.append(doc)


def gh_api_paginated(endpoint: str) -> List[dict]:
    # No --slurp: it only exists in gh >= 2.48. Without it, gh prints one JSON
    # document per page back to back, which works on every gh version.
    out = _run(["gh", "api", "--paginate", endpoint], timeout=900)
    items: List[dict] = []
    for page in _json_stream(out.decode("utf-8")):
        if isinstance(page, list):
            items.extend(page)
        elif isinstance(page, dict) and isinstance(page.get("items"), list):
            items.extend(page["items"])
        elif page is not None:
            items.append(page)  # type: ignore[arg-type]
    return items


def resolve_repo(spec: str) -> dict:
    """Accept OWNER/REPO, https URL or ssh URL; return API repo record."""
    s = spec.strip()
    for prefix in ("https://github.com/", "http://github.com/", "git@github.com:", "ssh://git@github.com/"):
        if s.startswith(prefix):
            s = s[len(prefix):]
    s = s.removesuffix(".git").strip("/")
    if s.count("/") != 1:
        raise ToolError(f"cannot parse repository spec {spec!r} (expected OWNER/REPO)")
    return gh_json("api", f"repos/{s}")  # type: ignore[return-value]


def list_repos(owners: List[str], affiliation: str) -> List[dict]:
    if owners:
        repos: List[dict] = []
        for o in owners:
            kind = gh_json("api", f"users/{o}")
            ep = f"orgs/{o}/repos?per_page=100&type=all" if (isinstance(kind, dict) and kind.get("type") == "Organization") \
                else f"users/{o}/repos?per_page=100&type=all"
            repos.extend(gh_api_paginated(ep))
        return repos
    return gh_api_paginated(f"user/repos?per_page=100&affiliation={affiliation}")


def force_push_activity(full_name: str) -> List[dict]:
    """Repository activity API: force pushes (PolinRider rewrites history)."""
    try:
        return gh_api_paginated(f"repos/{full_name}/activity?activity_type=force_push&per_page=100")
    except ToolError:
        return []


# --------------------------------------------------------------------------- git objects

def clone_bare(url: str, dest: str, timeout: int = 1800) -> None:
    _run(["git", *GIT_HARDENING, "clone", "--bare", "--quiet", url, dest], timeout=timeout)


def ref_tips(gitdir: str, include_tags: bool = True) -> Dict[str, str]:
    """Map ref label -> commit for every branch and (optionally) tag.

    Annotated tags are peeled to their commit; tags pointing at non-commits are
    skipped. Empty repositories and repositories without tags or releases
    simply return fewer (or zero) refs.
    """
    patterns = ["refs/heads", "refs/remotes"] + (["refs/tags"] if include_tags else [])
    out = git(gitdir, "for-each-ref",
              "--format=%(objectname) %(objecttype) %(*objectname) %(*objecttype) %(refname)", *patterns)
    tips: Dict[str, str] = {}
    for line in out.decode("utf-8", "replace").splitlines():
        parts = line.split(" ", 4)
        if len(parts) != 5:
            continue
        oid, typ, peeled, peeled_typ, ref = parts
        if ref.endswith("/HEAD"):
            continue
        if typ == "tag":  # annotated tag
            if peeled_typ != "commit":
                continue
            oid = peeled
        elif typ != "commit":
            continue
        if ref.startswith("refs/tags/"):
            label = "tag:" + ref[len("refs/tags/"):]
        else:
            label = ref.removeprefix("refs/heads/").removeprefix("refs/remotes/")
        tips[label] = oid
    return tips


def tree_blobs(gitdir: str, commit: str) -> Iterator[Tuple[str, str]]:
    """Yield (blob_oid, path) for every blob in commit's tree."""
    out = git(gitdir, "ls-tree", "-r", "-z", "--full-tree", commit)
    for rec in out.split(b"\0"):
        if not rec:
            continue
        meta, path = rec.split(b"\t", 1)
        _mode, typ, oid = meta.split(b" ")
        if typ == b"blob":
            yield oid.decode(), path.decode("utf-8", "surrogateescape")


def all_reachable_blobs(gitdir: str) -> Iterator[Tuple[str, str]]:
    """Yield (oid, path) for every blob reachable from any ref (first path seen)."""
    out = git(gitdir, "rev-list", "--objects", "--all", "--filter=object:type=blob", timeout=3600)
    for line in out.decode("utf-8", "surrogateescape").splitlines():
        parts = line.split(" ", 1)
        if len(parts) == 2:
            yield parts[0], parts[1]


def read_blobs(gitdir: str, oids: List[str], max_size: int) -> Iterator[Tuple[str, bytes]]:
    """Stream blob contents via cat-file --batch, skipping blobs above max_size."""
    if not oids:
        return
    check = git(gitdir, "cat-file", "--batch-check", input_=("\n".join(oids) + "\n").encode())
    wanted = []
    for line in check.decode().splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[1] == "blob" and int(parts[2]) <= max_size:
            wanted.append(parts[0])
    if not wanted:
        return
    proc = subprocess.Popen(["git", *GIT_HARDENING, "--git-dir", gitdir, "cat-file", "--batch"],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            env=git_env())
    assert proc.stdin and proc.stdout

    def feed() -> None:
        try:
            proc.stdin.write(("\n".join(wanted) + "\n").encode())  # type: ignore[union-attr]
        finally:
            proc.stdin.close()  # type: ignore[union-attr]

    t = threading.Thread(target=feed, daemon=True)
    t.start()
    try:
        for _ in wanted:
            header = proc.stdout.readline().split()
            if len(header) < 3:
                break
            size = int(header[2])
            data = proc.stdout.read(size)
            proc.stdout.read(1)  # trailing LF
            yield header[0].decode(), data
    finally:
        proc.stdout.close()
        proc.wait()
        t.join(timeout=5)


def commits_with_dates(gitdir: str) -> Iterator[Tuple[str, int, int, str, List[str]]]:
    """Yield (sha, author_ts, committer_ts, author, paths) for every commit on any ref."""
    out = git(gitdir, "log", "--all", "--no-renames", "-z", "--name-only",
              "--format=%x01%H%x00%at%x00%ct%x00%an <%ae>", timeout=3600)
    for chunk in out.split(b"\x01")[1:]:
        fields = chunk.split(b"\0")
        if len(fields) < 4:
            continue
        sha, at, ct, who = (x.decode("utf-8", "replace") for x in fields[:4])
        paths = [p.decode("utf-8", "replace").strip("\n") for p in fields[4:] if p.strip(b"\n")]
        yield sha, int(at), int(ct), who, paths


def rmtree(path: str) -> None:
    shutil.rmtree(path, ignore_errors=True)
