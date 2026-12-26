![ioc-extractor, by Hosam Dyab](docs/banner.webp)

# ioc-extractor

[![CI](https://github.com/HosamDyab/ioc-extractor/actions/workflows/ci.yml/badge.svg)](https://github.com/HosamDyab/ioc-extractor/actions/workflows/ci.yml)

Turns an incident report into machine-readable indicators of compromise: URLs, domains, IP addresses, e-mail addresses, hashes, CVEs and MITRE ATT&CK techniques. Exports STIX 2.1 for MISP, OpenCTI or a SIEM. No dependencies.

![ioc-extractor running in a terminal](docs/screenshot.webp)

## Install and run

```bash
git clone https://github.com/HosamDyab/ioc-extractor && cd ioc-extractor
pip install .
ioc-extractor samples/report.txt
ioc-extractor samples/report.txt -f stix > bundle.json
```

```text
attack_technique  T1059.001
cve               CVE-2021-44228
domain            backup[.]c2-node[.]example
email             billing[@]payments-portal[.]example
ipv4              203[.]0[.]113[.]77
url               hxxps://update-check[.]example/files/stage2[.]bin
```

The sample report is fictional.

## How it works

```mermaid
flowchart LR
    R[Report] --> F[Refang<br/>hxxp, dot, at]
    F --> P[Patterns]
    P --> V[Validate<br/>addresses, file names, allowlist]
    V --> T[text, defanged]
    V --> J[JSON, CSV]
    V --> S[STIX 2.1]
```

## Details that matter in practice

- **Defanged input is understood** (`hxxps`, `[.]`, `(dot)`, `[at]`), and text output is defanged again, so nobody clicks a malicious link in a ticket.
- **File names are not domains.** `cmd.exe` and `invoice.docm` look like host names to a simple pattern.
- **Private addresses are dropped** unless `--private` is set. Blocking `10.0.0.1` at the firewall helps nobody.
- **STIX identifiers are stable.** The same indicator gets the same ID in every export, so repeated imports create no duplicates.
- `--allow microsoft.com` skips a trusted domain and its subdomains.

## Limits

The tool reads text and does not judge it: a legitimate site mentioned in a report is extracted too, so review the list before blocking anything. Domains with an ending that is also a file type, such as `.zip` or `.py`, are only found inside URLs. PDF files must be converted first, for example with `pdftotext`.

## Tests

![Test run of ioc-extractor, shortened](docs/tests.webp)

## Development

```bash
pip install -e ".[dev]"
pytest && ruff check .
```

MIT, see [LICENSE](LICENSE).
