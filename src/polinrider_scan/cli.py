"""Command-line interface."""

from __future__ import annotations

import argparse
import json
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import List

from . import __version__
from . import gitsource as g
from .iocs import load_iocs
from .rules import SEV_RANK, SEVERITIES, ContentScanner
from .scanner import Options, RepoResult, scan_local, scan_remote

COLORS = {"critical": "\033[1;31m", "high": "\033[31m", "medium": "\033[33m", "low": "\033[36m",
          "info": "\033[2m", "CLEAN": "\033[32m", "ERROR": "\033[35m", "reset": "\033[0m"}


def _common(p: argparse.ArgumentParser) -> None:
    p.add_argument("--history", action="store_true",
                   help="scan every blob reachable from any ref (not just branch tips) and flag backdated commits")
    p.add_argument("--activity", action="store_true",
                   help="also list force pushes from the GitHub repository activity log")
    p.add_argument("--no-tags", action="store_true",
                   help="scan branch tips only, not tags (tags are scanned by default; none is fine)")
    p.add_argument("--json", metavar="FILE", help="write a JSON report to FILE ('-' for stdout)")
    p.add_argument("--fail-on", choices=SEVERITIES, default="high",
                   help="exit 1 if any finding is at or above this severity (default: high)")
    p.add_argument("-j", "--jobs", type=int, default=4, help="repositories scanned in parallel (default 4)")
    p.add_argument("--max-blob-mb", type=float, default=8.0, help="skip blobs larger than this (default 8)")
    p.add_argument("--keep-clones", metavar="DIR", help="keep bare clones in DIR and fetch incrementally next run")
    p.add_argument("--iocs", metavar="FILE", action="append", default=[], help="extra IOC JSON file (repeatable)")
    p.add_argument("--min-severity", choices=SEVERITIES, default="low", help="hide findings below this level")
    p.add_argument("-q", "--quiet", action="store_true", help="only print repositories with findings or errors")
    p.add_argument("--no-color", action="store_true")


def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    _common(common)
    p = argparse.ArgumentParser(
        prog="polinrider-scan",
        description="Scan GitHub repositories for PolinRider / TasksJacker infection. "
                    "Clones bare over SSH via gh; never checks out or executes repository code.")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("repo", parents=[common], help="scan one or more repositories")
    r.add_argument("repos", nargs="+", metavar="OWNER/REPO", help="repository (OWNER/REPO or URL)")

    a = sub.add_parser("all", parents=[common], help="scan every repository you can access")
    a.add_argument("--owner", action="append", default=[],
                   help="only repositories of this user/org (repeatable); default: everything you can access")
    a.add_argument("--affiliation", default="owner,collaborator,organization_member",
                   help="gh affiliation filter when --owner is not given")
    a.add_argument("--skip-forks", action="store_true")
    a.add_argument("--skip-archived", action="store_true")
    a.add_argument("--match", metavar="SUBSTR", help="only repositories whose full name contains SUBSTR")

    loc = sub.add_parser("local", parents=[common], help="scan local checkouts / directories")
    loc.add_argument("paths", nargs="+")
    loc.add_argument("--include-vendor", action="store_true", help="also descend into node_modules, venv, dist...")
    return p


def _print_result(res: RepoResult, min_sev: str, quiet: bool, color: bool) -> None:
    c = (lambda k: COLORS.get(k, "")) if color else (lambda k: "")
    shown = [f for f in res.findings if SEV_RANK[f.severity] >= SEV_RANK[min_sev]]
    if quiet and not shown and not res.error:
        return
    status = res.status
    sc = "CLEAN" if status in ("CLEAN", "EMPTY") else ("ERROR" if status == "ERROR" else (res.worst or ""))
    print(f"{c(sc)}{status:<16}{c('reset')} {res.target}  "
          f"({res.refs_scanned} refs, {res.blobs_scanned} blobs, {res.seconds:.1f}s)")
    if res.error:
        print(f"    {c('ERROR')}error:{c('reset')} {res.error}")
    for f in sorted(shown, key=lambda f: (-SEV_RANK[f.severity], f.path)):
        loc = f"{f.path}:{f.line}" if f.line else f.path
        refs = f" [{', '.join(sorted(set(f.refs))[:4])}{'...' if len(set(f.refs)) > 4 else ''}]" if f.refs else ""
        print(f"    {c(f.severity)}{f.severity.upper():<8}{c('reset')} {f.rule_id:<9} {loc}{refs}")
        print(f"             {f.title}")
        if f.detail:
            print(f"             {f.detail}")
    sys.stdout.flush()


def main(argv: List[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    color = sys.stdout.isatty() and not args.no_color
    opts = Options(history=args.history, activity=args.activity,
                   max_blob_bytes=int(args.max_blob_mb * 1024 * 1024),
                   keep_dir=args.keep_clones, include_tags=not args.no_tags, include_vendor=getattr(args, "include_vendor", False))
    try:
        iocs = load_iocs([Path(x) for x in args.iocs])
    except (OSError, ValueError, KeyError) as e:
        print(f"error loading IOCs: {e}", file=sys.stderr)
        return 2
    scanner = ContentScanner(iocs)
    results: List[RepoResult] = []
    log = sys.stderr

    if args.cmd == "local":
        for pth in args.paths:
            res = scan_local(pth, scanner, opts)
            results.append(res)
            _print_result(res, args.min_severity, args.quiet, color)
    else:
        try:
            if args.cmd == "repo":
                repos = [g.resolve_repo(s) for s in args.repos]
            else:
                repos = g.list_repos(args.owner, args.affiliation)
                seen = set()
                filtered = []
                for r in repos:
                    fn = r.get("full_name", "")
                    if fn in seen:
                        continue
                    seen.add(fn)
                    if args.skip_forks and r.get("fork"):
                        continue
                    if args.skip_archived and r.get("archived"):
                        continue
                    if args.match and args.match.lower() not in fn.lower():
                        continue
                    filtered.append(r)
                repos = filtered
        except g.ToolError as e:
            msg = str(e)
            if "unknown flag" in msg or "unknown command" in msg:
                hint = "Your gh may be too old for this call; please report it (gh --version)."
            elif "401" in msg or "auth" in msg.lower():
                hint = "Check gh authentication: gh auth status"
            elif "404" in msg:
                hint = "Repository/owner not found, or your token can't see it."
            else:
                hint = "Check gh works: gh auth status && gh api user"
            print(f"error: {msg}\n{hint}", file=log)
            return 2
        print(f"polinrider-scan {__version__} | IOC set {iocs.version} | {len(repos)} repositories", file=log)
        with ThreadPoolExecutor(max_workers=max(1, args.jobs)) as pool:
            futs = [pool.submit(scan_remote, r, scanner, opts) for r in repos]
            for fut in as_completed(futs):
                res = fut.result()
                results.append(res)
                _print_result(res, args.min_severity, args.quiet, color)

    # summary
    counts = {}
    for r in results:
        counts[r.status] = counts.get(r.status, 0) + 1
    print("\nSummary: " + ", ".join(f"{k}={v}" for k, v in sorted(counts.items())), file=log)

    if args.json:
        doc = {"tool": "polinrider-scan", "version": __version__, "ioc_version": iocs.version,
               "history": opts.history, "results": [r.to_dict() for r in sorted(results, key=lambda r: r.target)]}
        text = json.dumps(doc, indent=2)
        if args.json == "-":
            print(text)
        else:
            Path(args.json).write_text(text + "\n", encoding="utf-8")

    threshold = SEV_RANK[args.fail_on]
    if any(SEV_RANK[f.severity] >= threshold for r in results for f in r.findings):
        if any(r.status != "CLEAN" for r in results):
            print("\nInfection indicators found. See README 'If you are infected'.", file=log)
        return 1
    return 2 if any(r.error for r in results) else 0


def main_entry() -> None:
    sys.exit(main())
