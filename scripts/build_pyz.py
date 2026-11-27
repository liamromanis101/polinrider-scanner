#!/usr/bin/env python3
"""Build a reproducible single-file zipapp: dist/polinrider-scan-<version>.pyz

Run it with:  python3 polinrider-scan-<version>.pyz repo OWNER/REPO
No installation, no dependencies (stdlib only). Entries are sorted and stamped
with SOURCE_DATE_EPOCH so rebuilding the same commit gives identical bytes.
"""

import os
import re
import sys
import time
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PKG = ROOT / "src" / "polinrider_scan"
MAIN = b"import sys\nfrom polinrider_scan.cli import main\nsys.exit(main())\n"


def build(outdir: Path) -> Path:
    version = re.search(r'__version__ = "([^"]+)"', (PKG / "__init__.py").read_text())[1]
    epoch = int(os.environ.get("SOURCE_DATE_EPOCH", "315532800"))
    stamp = time.gmtime(max(epoch, 315532800))[:6]  # zip can't go before 1980
    files = sorted(p for p in PKG.rglob("*") if p.is_file() and "__pycache__" not in p.parts
                   and p.suffix in (".py", ".json"))
    outdir.mkdir(parents=True, exist_ok=True)
    out = outdir / f"polinrider-scan-{version}.pyz"
    with open(out, "wb") as fh:
        fh.write(b"#!/usr/bin/env python3\n")
        with zipfile.ZipFile(fh, "w", compression=zipfile.ZIP_DEFLATED) as z:
            entries = [("__main__.py", MAIN)] + [
                (str(p.relative_to(PKG.parent)).replace(os.sep, "/"), p.read_bytes()) for p in files]
            for name, data in entries:
                info = zipfile.ZipInfo(name, date_time=stamp)
                info.compress_type = zipfile.ZIP_DEFLATED
                info.external_attr = 0o644 << 16
                info.create_system = 3
                z.writestr(info, data, compresslevel=9)
    out.chmod(0o755)
    return out


if __name__ == "__main__":
    print(build(Path(sys.argv[1] if len(sys.argv) > 1 else "dist")))
