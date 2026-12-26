"""STIX 2.1 export, the exchange format of MISP, OpenCTI and most SIEMs."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from .extract import Indicator

PATTERNS = {
    "url": "[url:value = '{}']",
    "domain": "[domain-name:value = '{}']",
    "email": "[email-addr:value = '{}']",
    "ipv4": "[ipv4-addr:value = '{}']",
    "ipv6": "[ipv6-addr:value = '{}']",
    "md5": "[file:hashes.MD5 = '{}']",
    "sha1": "[file:hashes.'SHA-1' = '{}']",
    "sha256": "[file:hashes.'SHA-256' = '{}']",
}
# A fixed namespace gives an indicator the same ID in every export, so imports do not duplicate it.
NAMESPACE = uuid.uuid5(uuid.NAMESPACE_URL, "https://github.com/HosamDyab/ioc-extractor")


def to_stix(indicators: list[Indicator], now: datetime | None = None) -> dict:
    stamp = (now or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    objects = []
    for item in indicators:
        common = {"spec_version": "2.1", "created": stamp, "modified": stamp, "name": item.value}
        key = f"{item.type}:{item.value}"
        if item.type == "cve":
            objects.append({
                "type": "vulnerability", "id": f"vulnerability--{uuid.uuid5(NAMESPACE, key)}", **common,
                "external_references": [{"source_name": "cve", "external_id": item.value}]})
        elif item.type in PATTERNS:
            value = item.value.replace("\\", "\\\\").replace("'", "\\'")
            objects.append({
                "type": "indicator", "id": f"indicator--{uuid.uuid5(NAMESPACE, key)}", **common,
                "pattern": PATTERNS[item.type].format(value), "pattern_type": "stix", "valid_from": stamp,
                "indicator_types": ["malicious-activity"]})
    return {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": objects}
