"""End-to-end CLI tests for `repo` and `all` using a fake `gh` on PATH."""

import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from polinrider_scan.cli import main
from polinrider_scan.iocs import load_iocs

MARKER = next(m for m in load_iocs().strings if m.id == "PR-M002").value.decode()


def _git(cwd, *a):
    env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@e", "GIT_COMMITTER_NAME": "t",
           "GIT_COMMITTER_EMAIL": "t@e"}
    subprocess.run(["git", *a], cwd=cwd, check=True, env=env, capture_output=True)


class FakeGhTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.repos = {}
        for name, infected in (("clean", False), ("bad", True)):
            d = root / name
            d.mkdir()
            _git(d, "init", "-q", "-b", "main")
            body = f"export default {{}}; // {MARKER}\n" if infected else "export default {};\n"
            (d / "postcss.config.mjs").write_text(body)
            _git(d, "add", ".")
            _git(d, "commit", "-q", "-m", "init")
            self.repos[f"me/{name}"] = {"full_name": f"me/{name}", "ssh_url": str(d), "fork": False,
                                        "archived": False, "size": 1, "pushed_at": "x"}
        data = root / "repos.json"
        data.write_text(json.dumps(self.repos))
        bindir = root / "bin"
        bindir.mkdir()
        gh = bindir / "gh"
        gh.write_text(f"""#!{sys.executable}
import json, sys
repos = json.load(open({str(data)!r}))
a = sys.argv[1:]
if "--slurp" in a:
    sys.stderr.write("unknown flag: --slurp"); sys.exit(1)   # emulate gh < 2.48
if a[:1] == ["api"] and "--paginate" in a:
    vals = list(repos.values())
    sys.stdout.write(json.dumps(vals[:1]) + json.dumps(vals[1:]) + "\\n")  # one doc per page
elif a[:1] == ["api"] and a[1].startswith("repos/"):
    name = a[1][len("repos/"):]
    if name not in repos:
        sys.stderr.write("HTTP 404"); sys.exit(1)
    print(json.dumps(repos[name]))
else:
    sys.exit(3)
""")
        gh.chmod(gh.stat().st_mode | stat.S_IEXEC)
        self.old_path = os.environ["PATH"]
        os.environ["PATH"] = f"{bindir}{os.pathsep}{self.old_path}"
        self.out = root / "report.json"

    def tearDown(self):
        os.environ["PATH"] = self.old_path
        self.tmp.cleanup()

    def test_repo_clean(self):
        self.assertEqual(main(["repo", "git@github.com:me/clean.git", "-q"]), 0)

    def test_repo_missing(self):
        self.assertEqual(main(["repo", "me/nope"]), 2)

    def test_all(self):
        rc = main(["all", "--json", str(self.out), "-j", "2"])
        self.assertEqual(rc, 1)
        status = {r["target"]: r["status"] for r in json.loads(self.out.read_text())["results"]}
        self.assertEqual(status, {"me/bad": "INFECTED", "me/clean": "CLEAN"})

    def test_all_match_filter(self):
        self.assertEqual(main(["all", "--match", "clean"]), 0)


if __name__ == "__main__":
    unittest.main()
