#!/usr/bin/env bash
# Verify a downloaded polinrider-scan release before running it. Installs nothing.
#
#   verify-release.sh --repo OWNER/REPO [--tag vX.Y.Z] [DIR]
#
#   --repo  the GitHub repo the scanner is PUBLISHED from (e.g. yourname/polinrider-scanner).
#           This is your trust anchor: always type it yourself, never take it from the
#           downloaded files.
#   --tag   expected release tag (default: v<version> from the artifact file names)
#   DIR     folder holding the downloaded release assets (default: .)
#
# Checks, all of which must pass:
#   1. SHA256SUMS matches every artifact (if SHA256SUMS was downloaded)
#   2. gh attestation verify: Sigstore-signed provenance from this repo's
#      .github/workflows/release.yml at refs/tags/<tag>, GitHub-hosted runner only
#   3. slsa-verifier: SLSA Build L3 provenance (polinrider-scan.intoto.jsonl)
#      (skipped with a warning if slsa-verifier is not installed)
#
# After that, run the scanner straight from the verified file, with no install:
#   python3 polinrider-scan-<version>.pyz repo OWNER/REPO
set -euo pipefail

REPO="" TAG="" DIR="."
while [ $# -gt 0 ]; do
  case "$1" in
    --repo) REPO=${2:-}; shift 2 ;;
    --tag)  TAG=${2:-}; shift 2 ;;
    -h|--help) sed -n '2,22p' "$0"; exit 0 ;;
    -*) echo "unknown option $1" >&2; exit 2 ;;
    *) DIR=$1; shift ;;
  esac
done
[ -n "$REPO" ] || { echo "error: --repo OWNER/REPO (where the scanner is published) is required" >&2; exit 2; }
command -v gh >/dev/null || { echo "error: gh not found" >&2; exit 2; }
if ! gh attestation verify --help >/dev/null 2>&1; then
  echo "error: your gh ($(gh --version | head -1)) has no 'gh attestation' command." >&2
  echo "       Attestation verification needs gh >= 2.49: https://github.com/cli/cli/releases" >&2
  exit 2
fi
cd "$DIR"

shopt -s nullglob
artifacts=( polinrider_scan-*.whl polinrider_scan-*.tar.gz polinrider-scan-*.pyz )
[ ${#artifacts[@]} -gt 0 ] || { echo "error: no polinrider-scan artifacts in $(pwd)" >&2; exit 1; }

# every artifact must carry the same version
versions=$(for a in "${artifacts[@]}"; do
  echo "$a" | sed -E 's/^polinrider[_-]scan-([0-9][^-]*)(-py3-none-any\.whl|\.tar\.gz|\.pyz)$/\1/'
done | sort -u)
[ "$(echo "$versions" | wc -l)" -eq 1 ] || { echo "error: mixed versions in $(pwd): $(echo $versions)" >&2; exit 1; }
TAG=${TAG:-v$versions}

for f in *; do
  case "$f" in
    polinrider_scan-*.whl|polinrider_scan-*.tar.gz|polinrider-scan-*.pyz|SHA256SUMS|polinrider-scan.intoto.jsonl|verify-release.sh) ;;
    *) echo "note: ignoring $f (not a signed release artifact; GitHub's auto-generated 'Source code' archives aren't covered by provenance)" ;;
  esac
done

fail=0
echo "==> release $REPO@$TAG: ${artifacts[*]}"

if [ -f SHA256SUMS ]; then
  echo "==> [1/3] SHA256SUMS"
  python3 - "${artifacts[@]}" <<'PY' || fail=1
import hashlib, sys
want = {}
for line in open("SHA256SUMS"):
    parts = line.split()
    if len(parts) == 2:
        want[parts[1].lstrip("*")] = parts[0].lower()
bad = 0
for a in sys.argv[1:]:
    got = hashlib.sha256(open(a, "rb").read()).hexdigest()
    if a not in want:
        print(f"    MISSING  {a} not listed in SHA256SUMS"); bad = 1
    elif want[a] != got:
        print(f"    FAIL     {a}"); bad = 1
    else:
        print(f"    OK       {a}")
sys.exit(bad)
PY
else
  echo "==> [1/3] SHA256SUMS not downloaded; skipping (signatures below still cover every file)"
fi

echo "==> [2/3] GitHub artifact attestations"
for a in "${artifacts[@]}"; do
  if gh attestation verify "$a" --repo "$REPO" \
       --signer-workflow "$REPO/.github/workflows/release.yml" \
       --source-ref "refs/tags/$TAG" \
       --deny-self-hosted-runners >/dev/null 2>"$a.attest.err"; then
    echo "    OK       $a"
    rm -f "$a.attest.err"
  else
    echo "    FAIL     $a  ($(tail -1 "$a.attest.err"))"
    fail=1
  fi
done

echo "==> [3/3] SLSA L3 provenance (slsa-verifier)"
if [ ! -f polinrider-scan.intoto.jsonl ]; then
  echo "    FAIL     polinrider-scan.intoto.jsonl not found (download it from the release too)"
  fail=1
elif ! command -v slsa-verifier >/dev/null; then
  echo "    SKIPPED  slsa-verifier not installed:"
  echo "             go install github.com/slsa-framework/slsa-verifier/v2/cli/slsa-verifier@latest"
else
  for a in "${artifacts[@]}"; do
    if slsa-verifier verify-artifact "$a" --provenance-path polinrider-scan.intoto.jsonl \
         --source-uri "github.com/$REPO" --source-tag "$TAG" >/dev/null 2>"$a.slsa.err"; then
      echo "    OK       $a"
      rm -f "$a.slsa.err"
    else
      echo "    FAIL     $a  ($(tail -1 "$a.slsa.err"))"
      fail=1
    fi
  done
fi

echo
if [ "$fail" -ne 0 ]; then
  echo "VERIFICATION FAILED. Do not run these files." >&2
  exit 1
fi
pyz=( polinrider-scan-*.pyz )
echo "VERIFIED: $REPO@$TAG"
[ ${#pyz[@]} -gt 0 ] && echo "Run:  python3 $(pwd)/${pyz[0]} repo OWNER/REPO   (or: all, local PATH)"
exit 0
