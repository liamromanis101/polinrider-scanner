"""Loading of indicator-of-compromise (IOC) data.

The bundled ``iocs.json`` stores marker strings and regexes base64-encoded so
that this repository does not itself trip PolinRider hunting queries. Extra IOC
files supplied with ``--iocs`` may use either encoded (``value_b64`` /
``all_of_b64``) or plain (``value`` / ``all_of``) fields.
"""

from __future__ import annotations

import base64
import json
import re
from dataclasses import dataclass, field
import pkgutil
from pathlib import Path
from typing import Iterable, List, Optional, Pattern


@dataclass(frozen=True)
class StringMarker:
    id: str
    severity: str
    title: str
    value: bytes
    nocase: bool = False


@dataclass(frozen=True)
class RegexMarker:
    id: str
    severity: str
    title: str
    all_of: tuple  # tuple[Pattern[bytes], ...]


@dataclass
class IOCSet:
    version: str = "unknown"
    strings: List[StringMarker] = field(default_factory=list)
    regexes: List[RegexMarker] = field(default_factory=list)
    sha256: dict = field(default_factory=dict)  # hex -> (id, severity, title)
    filenames: dict = field(default_factory=dict)  # basename.lower() -> (id, severity, title)

    def merge(self, other: "IOCSet") -> None:
        self.strings.extend(other.strings)
        self.regexes.extend(other.regexes)
        self.sha256.update(other.sha256)
        self.filenames.update(other.filenames)
        self.version = f"{self.version}+{other.version}"


def _decode(entry: dict, key: str) -> Optional[str]:
    if f"{key}_b64" in entry:
        return base64.b64decode(entry[f"{key}_b64"]).decode("utf-8")
    return entry.get(key)


def _decode_list(entry: dict, key: str) -> List[str]:
    if f"{key}_b64" in entry:
        return [base64.b64decode(x).decode("utf-8") for x in entry[f"{key}_b64"]]
    return list(entry.get(key, []))


def parse_iocs(doc: dict) -> IOCSet:
    out = IOCSet(version=str(doc.get("version", "unknown")))
    for e in doc.get("string_markers", []):
        value = _decode(e, "value")
        if not value:
            continue
        nocase = bool(e.get("nocase", False))
        raw = value.encode("utf-8")
        out.strings.append(
            StringMarker(e["id"], e["severity"], e["title"], raw.lower() if nocase else raw, nocase)
        )
    for e in doc.get("regex_markers", []):
        pats: List[Pattern[bytes]] = [re.compile(p.encode("utf-8")) for p in _decode_list(e, "all_of")]
        if pats:
            out.regexes.append(RegexMarker(e["id"], e["severity"], e["title"], tuple(pats)))
    for e in doc.get("sha256", []):
        out.sha256[e["sha256"].lower()] = (e["id"], e["severity"], e["title"])
    for e in doc.get("filenames", []):
        out.filenames[e["basename"].lower()] = (e["id"], e["severity"], e["title"])
    return out


def load_iocs(extra: Iterable[Path] = ()) -> IOCSet:
    # pkgutil works from a wheel, an installed package and a .pyz zipapp on 3.9+
    raw = pkgutil.get_data("polinrider_scan", "iocs.json")
    if raw is None:
        raise OSError("bundled iocs.json not found")
    text = raw.decode("utf-8")
    iocs = parse_iocs(json.loads(text))
    for path in extra:
        iocs.merge(parse_iocs(json.loads(Path(path).read_text(encoding="utf-8"))))
    return iocs
