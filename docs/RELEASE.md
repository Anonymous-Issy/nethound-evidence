# NetHound 0.1.0 release preparation

Status: local public-beta release preparation complete. **License: MIT.
CLI: design only.**

No publication, Git initialization/tagging, dependency installation, database
access, or new live traffic is authorized by this document. Frozen production
source and tests remain unchanged.

## Public positioning

**NetHound — Know what's on your network, and know why.**

Evidence-driven network discovery and asset attribution.

The public product story is **DISCOVER → CORRELATE → EXPLAIN**:

- **Discover:** bring in offline observations and explicitly authorized IPv4 ARP
  and bounded unicast DNS/PTR evidence.
- **Correlate:** normalize names, account for observation freshness, and compare
  identifier signals to propose relationships between candidate assets.
- **Explain:** retain provenance, supporting and contradictory signals,
  confidence, rationale, and excluded observation IDs for review.

Lead release copy with evidence, attribution, and traceable reasoning. These
claims describe the implemented Python library APIs. Asset attribution remains
conservative: correlation produces proposals without merging assets or making
final same-asset decisions. Conflicting or insufficient evidence can remain
inconclusive.

## Release identity and scope

- Distribution: `nethound`, version **0.1.0**.
- Python minimum: **3.11**, required by `enum.StrEnum`; syntax/runtime metadata
  is separate from tested-platform coverage.
- Recorded development environment: Windows, CPython **3.13.15**.
- Core runtime requirement: `idna==3.19`.
- Optional `arp` extra: `scapy==2.7.0`.
- Optional `test` extra: `pytest==9.1.1` and `scapy==2.7.0`.
- CLI status: design only. No installed console entry point is declared.
- Current validation: full regression **1058/0**, focused DNS transport
  **194/0**, and **one controlled IPv4 UDP DNS A-query smoke PASS**.
  These are recorded results, not fresh installed-artifact validation.

The isolated release workspace must contain only reviewed product and release
inputs. Do not copy databases, captures, credentials, local virtual environments,
agent/control state, or temporary staging directories into it.

## License decision

The owner has selected **MIT** for NetHound 0.1.0. The owner-license decision
gate is **complete**.

Copyright (c) 2026 Ismaeil Mohamed

The approved grant is in [LICENSE](../LICENSE). Project metadata declares
`license = "MIT"` and `license-files = ["LICENSE"]`. The wheel must contain
`nethound-0.1.0.dist-info/licenses/LICENSE`; the sdist must contain `LICENSE`.
The artifact checker requires the approved MIT text and matching license
metadata.

Ownership/contributor-rights confirmation and third-party redistribution review
remain publication gates. Locally installed dependency metadata identifies
`idna` as BSD-3-Clause, optional Scapy as GPL-2.0-only, and pytest as MIT.
These dependencies retain their own licenses. Review required notices and
source/redistribution obligations for the exact distribution, especially when
optional Scapy is bundled or redistributed. Dependencies are declared rather
than vendored into the artifact. NetHound's MIT selection remains unchanged.

The completed license decision does not authorize publication. Build/install
validation, final source/artifact review, and separate publication approval
remain required.

## Artifact policy

The wheel contains exactly the 40 reviewed product Python source files across
ten packages and three top-level modules, plus standard distribution metadata
and `nethound-0.1.0.dist-info/licenses/LICENSE`.
Package auto-discovery and non-Python package data inclusion are disabled.

The sdist contains those product files, `pyproject.toml`, `README.md`, `LICENSE`,
`MANIFEST.in`, `requirements-build.txt`, these release/CLI design documents,
the artifact checker, and standard generated source metadata. Tests are
retained in the development/source workspace and are not shipped in artifacts.
A checkout's recorded full-regression count is not the count of a product-only
installed-artifact suite.

`MANIFEST.in` resets default source inclusion before explicitly adding approved
inputs. The checker rejects unexpected members, links, duplicate/traversal
paths, missing source, metadata/dependency drift, and source-byte differences.
It reads archives without extraction. It does not grant license approval or
certify runtime behavior. Inspect actual archives after every build; ignore
patterns alone are insufficient.

### Local/development-only file review

| Path | Public package (wheel/sdist) | Public source repository | Recommendation |
|---|---|---|---|
| `dev_bridge.py` | Exclude | Exclude | Private Codex/subprocess supervision and log/approval workflow |
| `dev_bridge_prompt.txt` | Exclude | Exclude | Local development-generation instructions |
| `.bridge_control/` | Exclude | Exclude | Generated machine-local approval/control state; contents were not read |
| `dev_supervisor/` | Exclude | Exclude | Internal supervision/checkpoint/reporting machinery |
| `AGENTS.md` | Exclude | Include | Maintainer policy and current authoritative checkpoint |
| `tests/test_dev_bridge.py`, `tests/dev_supervisor/` | Exclude | Exclude | Private automation tests paired with excluded tooling |

No file is deleted by these recommendations. `.gitignore` protects a future
source repository from newly adding private files; it does not remove already
tracked content. No Git repository or tag is created here. Before any future
source publication, review the exact selected source tree separately from the
wheel/sdist. The artifact checker does not audit a repository publication.

Never ship `.venv`, `venv`, `__pycache__`, pytest/build/tool caches, database
files or SQLite sidecars, captures, credentials/keys, logs, local agent files,
approval state, or temporary staging directories.

## Build toolchain and reproducibility

`requirements-build.txt` pins the chosen build frontend/backend/wheel tool.
These tools were absent from the project virtual environment during preparation.
No build, installation, or download was performed to obtain them.

Provision an explicitly approved **local wheelhouse** containing those tools,
their transitive dependencies, `idna==3.19`, and any selected extras. Installation
commands below use `--no-index`; builds use `--no-isolation` so a missing backend
fails instead of silently fetching it.

Before the final release, record the complete resolved toolchain, interpreter
version, wheelhouse/artifact hashes, and reproducible source identity. Direct
pins alone are not a hash-locked transitive environment or a claim of
byte-for-byte reproducibility. Rebuild in a second equivalent clean environment
and compare contents and hashes; investigate any differences before claiming
reproducibility.

## Exact future PowerShell commands

These are designs for later approved execution, **not commands run by release
preparation**. Start from a reviewed isolated release-source directory using
Python 3.11+; the recorded environment is 3.13.15. Replace placeholders first.
Keep network access denied.

### Build environment

```powershell
python -m venv .release-build-venv
& '.\.release-build-venv\Scripts\python.exe' -m pip install --no-index --find-links '<APPROVED_WHEELHOUSE>' --only-binary=:all: -r requirements-build.txt
```

### Wheel build

```powershell
& '.\.release-build-venv\Scripts\python.exe' -m build --no-isolation --wheel --outdir dist .
```

### Source distribution build

```powershell
& '.\.release-build-venv\Scripts\python.exe' -m build --no-isolation --sdist --outdir dist .
```

### Artifact contents and hashes

```powershell
& '.\.release-build-venv\Scripts\python.exe' -B tools/check_release_artifacts.py --source-root . dist/nethound-0.1.0-py3-none-any.whl dist/nethound-0.1.0.tar.gz
& '.\.release-build-venv\Scripts\python.exe' -m zipfile -l dist/nethound-0.1.0-py3-none-any.whl
& '.\.release-build-venv\Scripts\python.exe' -m tarfile -l dist/nethound-0.1.0.tar.gz
Get-FileHash -Algorithm SHA256 -LiteralPath 'dist/nethound-0.1.0-py3-none-any.whl','dist/nethound-0.1.0.tar.gz'
```

### Clean install from source

```powershell
python -m venv .release-source-venv
& '.\.release-source-venv\Scripts\python.exe' -m pip install --no-index --find-links '<APPROVED_WHEELHOUSE>' --only-binary=:all: -r requirements-build.txt
& '.\.release-source-venv\Scripts\python.exe' -m pip install --no-index --find-links '<APPROVED_WHEELHOUSE>' --no-build-isolation .
```

### Editable developer install

This environment intentionally imports the checkout; it is not the
installed-wheel verification environment.

```powershell
python -m venv .release-editable-venv
& '.\.release-editable-venv\Scripts\python.exe' -m pip install --no-index --find-links '<APPROVED_WHEELHOUSE>' --only-binary=:all: -r requirements-build.txt
& '.\.release-editable-venv\Scripts\python.exe' -m pip install --no-index --find-links '<APPROVED_WHEELHOUSE>' --no-build-isolation --editable .
```

### Clean install from the reviewed wheel

```powershell
python -m venv .release-install-venv
& '.\.release-install-venv\Scripts\python.exe' -m pip install --no-index --find-links '<APPROVED_WHEELHOUSE>' --only-binary=:all: '.\dist\nethound-0.1.0-py3-none-any.whl'
& '.\.release-install-venv\Scripts\python.exe' -I -B -c "from importlib.metadata import version; assert version('nethound') == '0.1.0'; print('NetHound 0.1.0')"
& '.\.release-install-venv\Scripts\python.exe' -I -B -c "import importlib.util, sys; import nethound_discovery, nethound_dns_transport, nethound_name_pipeline, nethound_enrichment; assert importlib.util.find_spec('scapy') is None; assert 'scapy' not in sys.modules; print('Core imports OK without Scapy')"
& '.\.release-install-venv\Scripts\python.exe' -m pip check
```

Use a new basic-install environment without system site packages or extras.
`-I` excludes checkout/PYTHONPATH shadowing for the installed import checks.
Verify imported module paths point inside that environment's site-packages.
Version lookup alone is not evidence that imports use the installed artifact.

### Optional ARP installation

Only after the basic no-Scapy check, and only with explicit dependency approval:

```powershell
& '.\.release-install-venv\Scripts\python.exe' -m pip install --no-index --find-links '<APPROVED_WHEELHOUSE>' --only-binary=:all: '.\dist\nethound-0.1.0-py3-none-any.whl[arp]'
```

Repeat imports with network/interface discovery denied. Do not invoke an ARP
exchange, Scapy interface resolution, or packet-driver installation. Scapy and
its license/prerequisites require their own review.

## Final release-candidate test sequence

1. Confirm owner license decision, reviewed source identity, exact scope, and
   approved local dependency wheelhouse. Preserve frozen source/test hashes.
2. Build wheel and sdist in clean isolated staging. Inspect filenames, metadata,
   content bytes, and hashes with the checker and manual archive listings.
3. Install the wheel into a clean non-editable virtual environment. Keep
   network/index access denied and do not reuse the development environment.
4. Run installed import/version/offline-codec smoke checks with socket/system
   DNS/interface/subprocess operations denied. Deny SQLite connects and
   database creation; compare the initially empty working directory afterward.
   Check import origins, not just distribution metadata.
5. With separate explicit approval for isolated temporary test databases, run
   the frozen source regression and/or a justified product release suite.
   Never open a user's existing database. Do not claim the historical 1058
   result as a new artifact run. For installed tests, prevent checkout imports
   and accommodate test-layout assumptions in release-only scaffolding rather
   than editing frozen tests.
6. Confirm no CLI entry point is installed or advertised as executable today.
   If a CLI is later implemented under separate approval, test help/version,
   default help, invalid inputs, and no-side-effect paths before exposing it.
7. Verify basic operation with Scapy absent. In a separate approved extra-enabled
   environment, verify lazy optional backend behavior without live traffic or
   interface enumeration.
8. Recheck no unexpected database, capture, log, or evidence file was created.
   Confirm frozen implementation/tests remain byte-for-byte unchanged.
9. Rebuild/verify from the sdist, repeat installed-artifact checks, and record
   exact platform/dependency/tool versions and validation results.
10. Conduct final read-only release-readiness/content/license review. Publication
    and any source hosting are separate explicitly authorized actions.

No new live smoke, scan, PTR query, or network compatibility sweep is part of
this sequence.

## Remaining release gates

- Ownership/contributor-rights confirmation and third-party redistribution review.
- Approved build toolchain/wheelhouse and completed clean artifact/install checks.
- Supported-version/platform validation or clearly bounded published support.
- Final public source-tree and artifact review.
- CLI decision: retain the documented library-only beta, or separately authorize
  and validate a minimal help/version CLI before claiming it exists.

No publication, Git initialization/tag, or live activity has been performed by
this release preparation.
