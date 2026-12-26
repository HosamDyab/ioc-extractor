"""Find indicators in free text, including the defanged forms used in reports."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable
from dataclasses import dataclass
from urllib.parse import urlsplit

REFANG = (
    (re.compile(r"\bh(?:xx|tt|XX)p(s?)\b", re.I), r"http\1"),
    (re.compile(r"\[(?:\.|dot)\]|\((?:\.|dot)\)|\{\.\}|\\\.", re.I), "."),
    (re.compile(r"\[(?:@|at)\]|\((?:@|at)\)", re.I), "@"),
    (re.compile(r"\[(:|://|/)\]"), r"\1"),
)
# Endings that are far more often file names than domains in incident reports.
FILE_ENDINGS = frozenset(
    "exe dll sys bat cmd ps1 vbs js jse hta lnk doc docx docm xls xlsx xlsm ppt pptx pdf txt log zip rar iso img "
    "png jpg jpeg gif bin dat tmp ini cfg conf json xml yml yaml py rb php asp aspx jsp html htm css md csv db".split())
PATTERNS = {
    "url": re.compile(r"\bhttps?://[^\s<>\"'`]+", re.I),
    "email": re.compile(r"\b[\w.+-]+@(?:[a-z0-9-]+\.)+[a-z]{2,}\b", re.I),
    "ipv4": re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d]|\.\d)"),
    "ipv6": re.compile(r"(?<![\w:.])(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?![\w:.])", re.I),
    "sha256": re.compile(r"\b[a-f0-9]{64}\b", re.I),
    "sha1": re.compile(r"\b[a-f0-9]{40}\b", re.I),
    "md5": re.compile(r"\b[a-f0-9]{32}\b", re.I),
    "cve": re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I),
    "attack_technique": re.compile(r"\bT1\d{3}(?:\.\d{3})?\b"),
    "domain": re.compile(r"(?<![@\w/.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b(?![\w-]*[@(])", re.I),
}


@dataclass(frozen=True, order=True)
class Indicator:
    type: str
    value: str


def refang(text: str) -> str:
    for pattern, replacement in REFANG:
        text = pattern.sub(replacement, text)
    return text


def defang(value: str) -> str:
    """Make a value safe to paste into mail and chat: nothing becomes a clickable link."""
    value = re.sub(r"^http", "hxxp", value, flags=re.I)
    return value.replace("@", "[@]").replace(".", "[.]")


def _address(value: str) -> str | None:
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def _clean(kind: str, value: str) -> str | None:
    if kind in ("ipv4", "ipv6"):
        return _address(value)
    if kind == "url":
        value = value.rstrip(".,;:!?")
        while value.endswith(")") and value.count(")") > value.count("("):
            value = value[:-1].rstrip(".,;:!?")
        try:
            return value if urlsplit(value).hostname else None
        except ValueError:
            return None
    if kind == "domain":
        value = value.lower()
        return None if value.rsplit(".", 1)[1] in FILE_ENDINGS else value
    return value.upper() if kind in ("cve", "attack_technique") else value.lower()


def extract(text: str, include_private: bool = False, allowlist: Iterable[str] = ()) -> list[Indicator]:
    """Return unique indicators. Private addresses are dropped unless requested."""
    text = refang(text)
    found: set[Indicator] = set()
    for kind, pattern in PATTERNS.items():
        for match in pattern.finditer(text):
            value = _clean(kind, match.group())
            if value is None:
                continue
            if kind.startswith("ip") and not include_private and is_internal(value):
                continue
            found.add(Indicator(kind, value))
    allowed = {entry.lower() for entry in allowlist}
    return sorted(i for i in found if not _allowed(i, allowed))


# Documentation ranges count as private in Python, but they are what sample reports use.
DOCUMENTATION = tuple(map(ipaddress.ip_network, (
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")))


def is_internal(value: str) -> bool:
    address = ipaddress.ip_address(value)
    if any(address in network for network in DOCUMENTATION if network.version == address.version):
        return False
    return not address.is_global


def _allowed(indicator: Indicator, allowed: set[str]) -> bool:
    host = indicator.value.lower()
    if indicator.type == "url":
        host = urlsplit(indicator.value).hostname or ""
    elif indicator.type == "email":
        host = host.rsplit("@", 1)[1]
    return any(host == entry or host.endswith(f".{entry}") for entry in allowed)
