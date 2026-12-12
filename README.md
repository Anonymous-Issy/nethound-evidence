# NetHound 0.1.0

**NetHound — Know what's on your network, and know why.**

Evidence-driven network discovery and asset attribution.

NetHound helps you understand network assets through observations, names, and
identifiers. Its library APIs support authorized discovery, offline ingestion,
and conservative asset correlation, retaining the evidence and reasoning behind
identity proposals.

## DISCOVER → CORRELATE → EXPLAIN

| Stage | What it means in NetHound |
|---|---|
| **Discover** | Bring in offline observations and, with explicit authorization, collect IPv4 ARP and bounded unicast DNS/PTR evidence. |
| **Correlate** | Normalize names, account for observation freshness, and compare identifier signals to propose relationships between candidate assets. |
| **Explain** | Inspect provenance, supporting and contradictory signals, confidence, rationale, and excluded observation IDs. |

Asset attribution is conservative: the correlation engine produces reviewable
proposals without merging assets or making final same-asset decisions.
Conflicting or insufficient evidence can yield an inconclusive result.

**NetHound v0.1.0 is publicly available on GitHub.** The frozen v0.1.0 release
remains unchanged. The public interface is a **Python library API**; the **CLI is
design only**. **License: [MIT](LICENSE).**

**Use NetHound only on systems and networks you own or have explicit permission
to assess. Active discovery requires explicit authorization.**

## Implemented capabilities

- Immutable evidence/identity models, provenance, deterministic name handling,
  and freshness/derivation logic.
- Conservative asset correlation proposals with confidence, rationale,
  supporting and contradictory signals, and excluded observation IDs.
- Offline evidence/name adapters, ingestion, and pipeline integration.
- Versioned SQLite persistence with frozen migrations **001 + 002**.
- Offline OUI registry/enrichment support using operator-supplied data.
- Authorized IPv4 ARP discovery with a transport boundary and optional Scapy
  backend. ARP is active traffic and can emit Ethernet broadcast requests;
  authorization and platform prerequisites remain mandatory.
- Frozen offline DNS wire encoding/decoding.
- Frozen authorized unicast UDP DNS/PTR transport for A, AAAA, CNAME, and PTR
  semantic requests, with explicit numeric resolver and local-address inputs.
- Frozen collector authorization, rate/resource limits, and retry policy.
  The transport itself has no retry or resolver fallback.

The UDP transport binds the explicitly selected local IP. A descriptive
interface name is metadata; the transport does not independently validate
physical interface ownership.

## Scope and requirements

- Python **3.11 or newer** is the source/runtime minimum: the code uses
  `enum.StrEnum`, along with modern annotations and dataclasses.
- Recorded validation used Windows and CPython **3.13.15**. The minimum version
  is not a claim that every Python version or operating system has been tested.
- Required runtime dependency: **`idna==3.19`**. Importing name functionality
  rejects other IDNA versions to preserve the frozen normalization policy.
- Optional ARP backend: **`scapy==2.7.0`**, selected with the `arp` extra.
  Scapy is not required for basic product imports or UDP DNS/PTR transport.
  Platform packet drivers and privileges, where required, must be provisioned
  and approved separately; NetHound does not install or elevate them.
- The `test` extra supplies `pytest==9.1.1` and `scapy==2.7.0` for the existing
  frozen test suite. These are not required for a basic library install.

## Installation

The following commands are **operator actions** and are not performed merely by
viewing or cloning this repository. Dependency installation/downloads require approval.
Use a reviewed local wheelhouse to avoid implicit Internet downloads.

From a supported Python environment, create a separate environment:

```powershell
python -m venv .release-install-venv
& '.\.release-install-venv\Scripts\python.exe' -m pip install --no-index --find-links '<APPROVED_WHEELHOUSE>' --only-binary=:all: '.\dist\nethound-0.1.0-py3-none-any.whl'
```

After installation, these commands read version metadata and import modules
without initiating a NetHound exchange or creating a database:

```powershell
& '.\.release-install-venv\Scripts\python.exe' -I -B -c "from importlib.metadata import version; print(version('nethound'))"
& '.\.release-install-venv\Scripts\python.exe' -I -B -c "import nethound_dns_codec, nethound_dns_transport; print('imports OK')"
```

For an explicitly approved optional ARP installation, select the local wheel's
extra; installing it does not authorize ARP traffic:

```powershell
& '.\.release-install-venv\Scripts\python.exe' -m pip install --no-index --find-links '<APPROVED_WHEELHOUSE>' --only-binary=:all: '.\dist\nethound-0.1.0-py3-none-any.whl[arp]'
```

Replace placeholders with reviewed local paths; do not run placeholder commands
unchanged. See the [v0.1.0 release record](docs/RELEASE.md) for clean/source/editable
installs and separate wheel/source-distribution builds.

## Public usage

Version 0.1.0 currently exposes a **Python library API**. It installs no
`nethound` console command. The proposed help/version and explicit-command CLI
is documented in [CLI design](docs/CLI_DESIGN.md); those proposed commands are
not executable features of this release.

An entirely offline codec example:

```python
from nethound_dns_codec import DnsWireName, DnsWireType, encode_dns_query

query = encode_dns_query(
    123,
    DnsWireName((b"example", b"com")),
    DnsWireType.A,
)
print(f"Encoded {len(query)} bytes; no network exchange performed.")
```

Offline evidence adapters, name normalization, identity derivation, and name
freshness processing are available as library APIs. Importing these APIs does
not authorize database use. Ingestion/persistence pipelines and repository
operations intentionally write data and require a separately approved database
target; they are not part of a no-persistence DNS smoke test.

## DNS/PTR transport limits

One transport exchange uses one UDP socket and at most one send, with at most
four received datagrams, a 4097-byte receive buffer, a 4096-byte accepted DNS
payload maximum, and at most 32 semantic answers.

The original monotonic deadline includes setup, processing, and cleanup before
final success/mismatch delivery. Supported exchange timeouts are greater than
zero and no more than two seconds. Responses require exact source endpoint and
DNS question/transaction correlation.

TC fails closed without TCP fallback. NXDOMAIN and NOERROR positive/NODATA are
distinct from unsupported RCODE failures such as SERVFAIL/REFUSED. Alias graph
traversal, identity inference from address RDATA, and automatic PTR query
generation are not performed. Live semantic wire names follow the frozen ASCII
policy; broader offline name normalization is a separate API.

Scoped, link-local IPv6 and all IPv4-mapped IPv6 endpoints are rejected.
Numeric address families must match. No resolver, route, or interface discovery
is performed by the UDP transport.

## Outside the v0.1 claims

NetHound does not claim unrestricted scanning, arbitrary public-network
compatibility, support for every operating system, or operation in every
resolver/network environment.

Multicast/broadcast name discovery (including mDNS, LLMNR, and NBNS), generalized
multicast/broadcast discovery, passive capture, and TCP DNS fallback are not
implemented. Recognizing imported offline evidence for a protocol does not
imply that NetHound collects it live. Authorized ARP is the separate active
Layer-2 capability described above.

## Validation evidence

Recorded project results, not rerun by this release-preparation step:

| Validation | Result |
|---|---|
| Full regression | **1058 passed / 0 failed** |
| Phase 6C.3 DNS transport focused suite | **194 passed / 0 failed** |
| Controlled live DNS smoke | **PASS: one authorized IPv4 UDP A-query exchange** |

The focused tests use fake sockets/clocks and a module-wide real-socket
sentinel. The one live test queried `example.com` through an explicitly approved
local bind and resolver, used a 1.0-second timeout, produced a positive response
with two semantic answers in approximately 4.63 ms, and confirmed socket
closure. No retry, scanning, persistence, or fallback occurred.

That smoke result covers one environment and one A query. It does not establish
live IPv6/PTR compatibility or broader platform/resolver coverage. Existing
authorization was for that single exchange and does not authorize another run.

## License and release status

**NetHound is licensed under the [MIT License](LICENSE).**

Copyright (c) 2026 Ismaeil Mohamed

The owner confirmed ownership/contributor rights for the published v0.1.0
source set. Third-party dependencies retain their own licenses, and future
redistribution changes should be reviewed for their applicable obligations.
Dependency licenses do not determine NetHound's license.

See the [v0.1.0 release record](docs/RELEASE.md#license-decision) for artifact
rules, validation notes, and the publication record.
