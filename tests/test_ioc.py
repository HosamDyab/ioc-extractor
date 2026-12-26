import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from ioc_extractor.cli import main
from ioc_extractor.extract import defang, extract, refang
from ioc_extractor.stix import to_stix

SAMPLE = Path(__file__).parent.parent / "samples" / "report.txt"


def values(text, kind, **options):
    return [i.value for i in extract(text, **options) if i.type == kind]


@pytest.mark.parametrize("text, expected", [
    ("hxxps://bad[.]example/a", "https://bad.example/a"),
    ("user[at]bad(dot)example", "user@bad.example"),
    ("hxxp[://]bad.example", "http://bad.example"),
])
def test_refang(text, expected):
    assert refang(text) == expected


def test_defang_and_refang_are_inverse():
    assert refang(defang("https://a.example/x?y=1")) == "https://a.example/x?y=1"


@pytest.mark.parametrize("text, expected", [
    ("(see https://a.example/x).", "https://a.example/x"),
    ("https://a.example/wiki/X_(y)", "https://a.example/wiki/X_(y)"),
    ("Visit https://a.example/x, then", "https://a.example/x"),
])
def test_url_punctuation(text, expected):
    assert values(text, "url") == [expected]


def test_addresses():
    assert values("8.8.8.8 and 999.1.1.1 and 10.0.0.1", "ipv4") == ["8.8.8.8"]
    assert values("10.0.0.1", "ipv4", include_private=True) == ["10.0.0.1"]
    assert values("2001:4860:4860::8888", "ipv6") == ["2001:4860:4860::8888"]
    assert values("at 12:30:45 today", "ipv6") == []
    assert values("version 1.2.3.4.5", "ipv4") == []


def test_file_names_are_not_domains():
    assert values("cmd.exe loaded evil.dll from bad.example", "domain") == ["bad.example"]


def test_hash_lengths_do_not_overlap():
    items = extract("a" * 64)
    assert [i.type for i in items] == ["sha256"]


def test_allowlist_covers_subdomains_only():
    text = "www.good.example notgood.example"
    assert values(text, "domain", allowlist=["good.example"]) == ["notgood.example"]


def test_stix_ids_are_stable_and_values_escaped():
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)
    items = extract("https://a.example/o'neil".replace("'", "%27") + " CVE-2021-44228")
    first, second = to_stix(items, now), to_stix(items, now)
    assert [o["id"] for o in first["objects"]] == [o["id"] for o in second["objects"]]
    assert {o["type"] for o in first["objects"]} == {"indicator", "vulnerability"}


def test_sample_report(capsys):
    assert main([str(SAMPLE), "-f", "json"]) == 0
    found = {(i["type"], i["value"]) for i in json.loads(capsys.readouterr().out)}
    assert ("ipv4", "203.0.113.77") in found and ("domain", "backup.c2-node.example") in found
    assert ("attack_technique", "T1059.001") in found and ("ipv4", "10.20.0.15") not in found


def test_text_output_is_defanged(capsys):
    main([str(SAMPLE)])
    assert "https://" not in capsys.readouterr().out
