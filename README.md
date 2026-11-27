# polinrider-scan

[![SLSA 3](https://slsa.dev/images/gh-badge-level3.svg)](https://slsa.dev)
[![Latest release](https://img.shields.io/github/v/release/liamromanis101/polinrider-scanner)](https://github.com/liamromanis101/polinrider-scanner/releases/latest)

Scans GitHub repositories for signs of the DPRK-linked **PolinRider** supply-chain
campaign and the **TasksJacker** VS Code `tasks.json` technique it absorbed. You can
scan one repo, a list of repos, every repo you can access, or local checkouts.

* **Safe by design.** Repos are cloned **bare** over SSH. That means no checkout,
  no hooks, no submodules and no LFS. Content is read straight from git objects, and
  nothing from a scanned repository is ever executed.
* **Every branch and tag is scanned, not just the default branch.** In the
  Visanduma/Packagist case only the `dev-*` branches were infected. Tags are included
  because Go modules and many packages are installed from version tags. A tag that no
  branch points to gets scanned too.
* **Releases are not needed.** The scanner reads git refs directly. A repo with no
  releases or tags is scanned through its branches, and an empty repo reports `EMPTY`.
  Use `--no-tags` to scan branch tips only.
* **No third-party dependencies.** It uses only the Python standard library (3.9+),
  plus `git` and `gh`.
* **SLSA Build L3 releases.** Every release is built by GitHub Actions from a tagged
  commit, is reproducible, and comes with two independent provenance attestations.
  See [Releases](#releases).

## Releases

Signed **SLSA Build Level 3** releases are published at
**<https://github.com/liamromanis101/polinrider-scanner/releases>**. The current release is
[**v1.1.3**](https://github.com/liamromanis101/polinrider-scanner/releases/tag/v1.1.3).

Each release was built by [`release.yml`](.github/workflows/release.yml) on a
GitHub-hosted runner, straight from the tagged commit. It comes with:

* **SLSA Build L3 provenance** (`polinrider-scan.intoto.jsonl`) from
  [slsa-github-generator](https://github.com/slsa-framework/slsa-github-generator),
  checked with `slsa-verifier`;
* **GitHub artifact attestations** (Sigstore-signed SLSA provenance), checked with
  `gh attestation verify`;
* **reproducible builds**: rebuilding the tag gives byte-identical artifacts, so you
  can check the hashes yourself.

Quick verify-and-run for the current release:

```bash
gh release download v1.1.3 --repo liamromanis101/polinrider-scanner --dir polinrider-v1.1.3
cd polinrider-v1.1.3
gh attestation verify verify-release.sh --repo liamromanis101/polinrider-scanner
bash verify-release.sh --repo liamromanis101/polinrider-scanner
python3 polinrider-scan-1.1.3.pyz repo OWNER/REPO
```

Details are in [Getting it](#getting-it) below.

## Requirements

* `gh` authenticated (`gh auth status`). The scanner uses it only for API calls
  (resolving repos, listing repos, the activity log).
* SSH access to GitHub for `git clone git@github.com:...` (`gh auth login -p ssh` or
  your own key). The scanner forces `ssh -o BatchMode=yes`, so it fails fast rather
  than waiting at a prompt. Set `GIT_SSH_COMMAND` to override this.

## Getting it

### From a release (recommended)

Download **all** the assets from a release into one folder. Each release contains:

| File | What it is |
|---|---|
| `polinrider-scan-X.Y.Z.pyz` | Single-file scanner. Run it with `python3`, no install needed |
| `polinrider_scan-X.Y.Z-py3-none-any.whl`, `polinrider_scan-X.Y.Z.tar.gz` | Wheel and sdist, if you'd rather vendor or pip-install it |
| `polinrider-scan.intoto.jsonl` | SLSA Build L3 provenance (slsa-github-generator) |
| `SHA256SUMS` | Digests of everything above |
| `verify-release.sh` | Verifier for the files above |

```bash
gh release download v1.1.3 --repo liamromanis101/polinrider-scanner --dir polinrider-v1.1.3
cd polinrider-v1.1.3

# check the verifier itself first (one command, Sigstore-backed)
gh attestation verify verify-release.sh --repo liamromanis101/polinrider-scanner

bash verify-release.sh --repo liamromanis101/polinrider-scanner
python3 polinrider-scan-1.1.3.pyz repo OWNER/REPO
```

`--repo` is your trust anchor. Type the repo the scanner is published from yourself;
the script never reads it from the downloaded files. The script checks three things:

1. `SHA256SUMS`;
2. `gh attestation verify` on every artifact, which must be signed by this repo's
   `release.yml`, at that tag, on a GitHub-hosted runner;
3. `slsa-verifier` against the L3 provenance. If `slsa-verifier` isn't installed, this
   step is skipped with a warning.

If any check fails, it exits non-zero with "VERIFICATION FAILED". GitHub's
auto-generated "Source code" archives aren't covered by the provenance, so they're
ignored.

### From source

```bash
PYTHONPATH=src python3 -m polinrider_scan repo OWNER/REPO
```

## Usage

```bash
# (examples use `polinrider-scan`; with a release that's `python3 polinrider-scan-X.Y.Z.pyz`)
# one or more repos (OWNER/REPO, https or ssh URL)
polinrider-scan repo myorg/frontend git@github.com:me/site.git

# everything you own, collaborate on, or can see through org membership
polinrider-scan all

# only certain owners/orgs, skip forks, run 8 at a time, JSON report
polinrider-scan all --owner myorg --owner me --skip-forks -j 8 --json report.json

# deep mode: every blob in history (catches payloads later "cleaned" or rewritten),
# backdated commits that touch injection targets, and force pushes from the activity log
polinrider-scan repo myorg/frontend --history --activity

# local clones / folders (working tree + .git objects + active .git/hooks and core.hooksPath)
polinrider-scan local ~/src/*

# reuse clones between runs (incremental fetch)
polinrider-scan all --keep-clones ~/.cache/polinrider
```

Exit codes: `0` clean, `1` findings at or above `--fail-on` (default `high`),
`2` errors only. Statuses: `INFECTED` (critical), `LIKELY-INFECTED` (high),
`REVIEW` (medium/low), `CLEAN`, `EMPTY` (no commits), `ERROR`. Findings in tags are
labelled like `[tag:v1.2.3]`.

## What it detects

| ID | Severity | Indicator |
|---|---|---|
| PR-M001/2 | critical | Loader signature markers (original and rotated variants) |
| PR-M003, PR-R001 | critical/high | Decoder function names (original and rotated variants) |
| PR-R002/3 | critical | Injected `global[...]` identifier sets |
| PR-M005 | critical | EtherHiding dead-drop sender address |
| PR-M006–9 | high | Known C2 IPs |
| PR-M004 | high | StakingGame lure template UUID |
| PR-H001–5 | critical | SHA-256 of known `tailwind.config.js` payloads |
| PR-F001 | high | `temp_auto_push.bat` propagation script |
| PR-F002 | high | `config.bat` propagation variant (force-push, commit amend or clock manipulation) |
| PR-F003 | medium | `.gitignore` entry hiding `config.bat` / `temp_auto_push.bat` |
| PR-R004 | critical | Layer-2 decoder (`sfL` together with its published seed) |
| PR-M010/11 | critical/high | Git-hook and TasksJacker payload hosts |
| PR-X009 | medium/high | Git hook script (committed `.githooks/`, `.husky/` etc., or local `.git/hooks`) that downloads and runs code |
| PR-X010 | info | `local`: repo sets `core.hooksPath` (that directory is scanned too) |
| PR-X001 | high/critical | `.woff/.woff2/.ttf/.otf/.eot` that is really text or JS |
| PR-X002 | medium→critical | `.vscode/tasks.json` with `runOn: folderOpen` (severity rises if hidden, or if it runs fonts, curl-pipe-sh, encoded PowerShell and similar) |
| PR-X003 | medium/high | JS/PHP text pushed off-screen by a long whitespace run (high only if the hidden part does something dangerous, e.g. eval, require, child_process, global[...] or encoded blobs) |
| PR-X004/5 | medium/high | Project-level Claude Code hooks (`.claude/settings.json`, `.claude/execution.js`): the same primitive copied by other worms |
| PR-X006 | high | Suspicious npm lifecycle scripts |
| PR-X007 | medium/high | Abnormally long lines in `tailwind/postcss/next/eslint/vite… .config.*` |
| PR-X008 | high | PHP `shell_exec`/`exec` with an encoded or Node payload (Packagist variant) |
| PR-G001 | low | `--history`: commit authored more than 30 days before it was committed and touching injection targets |
| PR-G002 | info | `--activity`: force pushes in the repo activity log |

The IOC sources are the OpenSourceMalware PolinRider reports and Socket's Packagist
analysis. The marker strings in `src/polinrider_scan/iocs.json` are base64-encoded,
so this repository doesn't show up in PolinRider code-search hunts. Add new IOCs
without a release with `--iocs extra.json`, using the same schema. Plain `value` and
`all_of` fields are accepted.

Limits: the C2 domains, Tron/Aptos/BSC addresses and XOR keys have not been published
in full, so those can't be matched. The heuristics catch new variants of the
*techniques*, but a sufficiently novel loader can still evade signatures.

## If you are infected

1. **Don't open the repo in VS Code, Cursor or Claude Code, and don't run `npm install`.**
   Opening the folder or building the project is what triggers the payload.
2. Assume every machine that cloned and opened or built the repo is compromised. Rotate
   the GitHub tokens and SSH keys, npm/PyPI/Packagist tokens, cloud credentials
   (`~/.aws`, `~/.kube`, gcloud), `.env` secrets, AI-tool credentials and browser or
   crypto wallets.
3. Check those hosts for persistence: `~/.ssh/authorized_keys`, crontabs, systemd user
   units, launchd agents and Windows scheduled tasks.
4. On GitHub, review the security log, PATs, deploy keys, OAuth/GitHub Apps, branch
   protection, workflow files and force pushes (`--activity`). Remove the payload from
   **every branch**. History rewriting is optional, but tags and releases built from
   infected commits must be pulled.
5. If you publish packages, yank the affected versions and tell downstream users.
6. Set `"task.allowAutomaticTasks": "off"` and keep Workspace Trust enabled.

## Supply chain of this tool (SLSA)

`.github/workflows/release.yml` runs when a `vX.Y.Z` tag is pushed:

1. Build tooling is installed from `requirements-build.txt`, which is **hash-locked**
   (`--require-hashes`).
2. Tests run, and the scanner scans its own source (`--fail-on low`).
3. The wheel, sdist and `.pyz` are built **reproducibly**. `SOURCE_DATE_EPOCH` is set from the
   commit, and `scripts/normalize_sdist.py` fixes the tar metadata. The CI
   `reproducible` job builds twice and compares digests, so anyone can rebuild a tag
   and check the hashes.
4. `actions/attest-build-provenance` produces a Sigstore-signed SLSA provenance
   attestation (verify it with `gh attestation verify`).
5. `slsa-github-generator`'s `generator_generic_slsa3.yml` produces **SLSA Build L3**
   provenance in an isolated reusable workflow and attaches
   `polinrider-scan.intoto.jsonl` to the release (verify it with `slsa-verifier`).
6. Every third-party action is pinned to a full commit SHA, except the SLSA generator,
   which must be referenced by tag for its L3 guarantee. Dependabot keeps the pins
   current. All workflows default to `permissions: {}` or `contents: read`, and the
   checkout doesn't persist credentials.

Recommended repo settings: protect `main` and require reviews, add tag protection
rules for `v*` (only maintainers can push them), require signed commits and tags, and
enable "Require actions to be pinned to a full-length commit SHA".

To cut a release, bump `__version__` in `src/polinrider_scan/__init__.py`, merge, then
`git tag -s v1.0.1 && git push origin v1.0.1`.
