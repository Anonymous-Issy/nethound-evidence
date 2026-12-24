# NetHound 0.2.0rc1 release checklist

The [v0.1.0 release](https://github.com/Anonymous-Issy/nethound-evidence/releases/tag/v0.1.0)
remains library-only. This candidate changes the distribution name and adds
an offline command. Python module imports stay the same. Use a new environment
to avoid overlapping files with the older distribution.

## Build and check

From a clean checkout in an isolated Python 3.11+ environment, run

```sh
python -m pip install -r requirements-build.txt ".[test]"
python -m pytest -q
python -m build --no-isolation
python tools/check_release_artifacts.py --source-root . dist/nethound_evidence-0.2.0rc1-py3-none-any.whl dist/nethound_evidence-0.2.0rc1.tar.gz
```

The default build creates the wheel from the source distribution.
Check both archives against the reviewed checkout, including MIT license,
file allowlist, dependency pins and console entry point. Review third-party
terms separately. Optional Scapy is GPL-2.0-only and is not bundled.
Test the wheel in a second clean environment outside the checkout without
Scapy. Run pip check, help, version, demo and both examples in CLI_DESIGN.md.
Record results for each platform. Earlier validation does not cover this build.

## Publication

Confirm the distribution name on both indexes and maintainer rights before
publishing. Configure separate pending trusted publishers on TestPyPI and
PyPI for Anonymous-Issy/nethound-evidence, workflow publish.yml, environments
testpypi and pypi respectively. Protect production with a required reviewer.
Run the manual workflow on main with production enabled only for a reviewed release. Review the TestPyPI install and artifact
hashes before approving production. This version is a pre-release.
Never overwrite existing versions or move v0.1.0.
