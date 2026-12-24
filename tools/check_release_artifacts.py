"""Offline release-file, metadata, and frozen-source checks; never extract archives."""

from __future__ import annotations

import argparse
from email.parser import BytesParser
from hashlib import sha256
from pathlib import Path, PurePosixPath
import stat
import tarfile
import tomllib
import zipfile

VERSION = "0.2.0rc1"
MIT_LICENSE_SHA256 = "79b890105f816865e052ad9fef7294ef720aadbb3d10871299d2ccfc42fee709"
PRODUCT_FILES = frozenset({
    "nethound_discovery/__init__.py",
    "nethound_discovery/arp_collector.py",
    "nethound_discovery/arp_models.py",
    "nethound_discovery/arp_transport.py",
    "nethound_discovery/authorization.py",
    "nethound_discovery/lab_smoke.py",
    "nethound_discovery/orchestrator.py",
    "nethound_discovery/scapy_arp_transport.py",
    "nethound_dns_codec/__init__.py",
    "nethound_dns_codec/codec.py",
    "nethound_dns_transport/__init__.py",
    "nethound_dns_transport/udp.py",
    "nethound_enrichment/__init__.py",
    "nethound_enrichment/oui_enricher.py",
    "nethound_enrichment/oui_models.py",
    "nethound_enrichment/oui_registry.py",
    "nethound_cli.py",
    "nethound_identity.py",
    "nethound_models.py",
    "nethound_name_adapters/__init__.py",
    "nethound_name_adapters/adapters.py",
    "nethound_name_adapters/models.py",
    "nethound_name_collection/__init__.py",
    "nethound_name_collection/collector.py",
    "nethound_name_collection/models.py",
    "nethound_name_ingestion/__init__.py",
    "nethound_name_ingestion/ingestion.py",
    "nethound_name_ingestion/models.py",
    "nethound_name_pipeline/__init__.py",
    "nethound_name_pipeline/pipeline.py",
    "nethound_names/__init__.py",
    "nethound_names/derivation.py",
    "nethound_names/freshness.py",
    "nethound_names/models.py",
    "nethound_names/normalization.py",
    "nethound_observations.py",
    "nethound_persistence/__init__.py",
    "nethound_persistence/database.py",
    "nethound_persistence/migrations.py",
    "nethound_persistence/repositories.py",
    "nethound_persistence/serialization.py",
})
RELEASE_FILES = frozenset({
    "pyproject.toml", "README.md", "LICENSE", "MANIFEST.in", "requirements-build.txt",
    "docs/CLI_DESIGN.md", "docs/RELEASE.md", "tools/check_release_artifacts.py",
})
DIST_INFO = "nethound_evidence-0.2.0rc1.dist-info/"
WHEEL_LICENSE = DIST_INFO + "licenses/LICENSE"
EGG_INFO = "nethound_evidence.egg-info/"
WHEEL_METADATA = frozenset(DIST_INFO + name for name in (
    "METADATA", "WHEEL", "RECORD", "top_level.txt", "entry_points.txt",
))
SOURCE_METADATA = frozenset(EGG_INFO + name for name in (
    "PKG-INFO", "SOURCES.txt", "dependency_links.txt", "requires.txt", "top_level.txt", "entry_points.txt",
))
MAX_MEMBERS = 256
MAX_MEMBER_BYTES = 10 * 1024 * 1024
MAX_TOTAL_BYTES = 50 * 1024 * 1024


def _member_name(name):
    if not name or name.startswith("/") or "\\" in name or ":" in name:
        raise ValueError("unsafe archive member path")
    parts = name.rstrip("/").split("/")
    if any(part in {"", ".", ".."} for part in parts):
        raise ValueError("unsafe archive member path")
    return "/".join(parts)


def _parents(paths):
    return {
        str(parent)
        for path in paths
        for parent in PurePosixPath(path).parents
        if str(parent) != "."
    }


def _check_metadata(data):
    metadata = BytesParser().parsebytes(data)
    if (metadata.get("Name"), metadata.get("Version"), metadata.get("Requires-Python")) != (
        "nethound-evidence", VERSION, ">=3.11",
    ):
        raise ValueError("distribution identity/Python requirement mismatch")
    requirements = {
        value.replace(" ", "").replace("'", '"')
        for value in metadata.get_all("Requires-Dist", [])
    }
    if requirements != {
        "idna==3.19",
        'scapy==2.7.0;extra=="arp"',
        'pytest==9.1.1;extra=="test"',
        'scapy==2.7.0;extra=="test"',
    }:
        raise ValueError("runtime/optional dependency metadata mismatch")
    if set(metadata.get_all("Provides-Extra", [])) != {"arp", "test"}:
        raise ValueError("optional dependency groups mismatch")
    if metadata.get_all("Metadata-Version", []) != ["2.4"]:
        raise ValueError("MIT release requires Metadata-Version 2.4")
    if metadata.get_all("License-Expression", []) != ["MIT"]:
        raise ValueError("MIT License-Expression metadata mismatch")
    if metadata.get_all("License-File", []) != ["LICENSE"]:
        raise ValueError("MIT License-File metadata mismatch")
    if metadata.get_all("License", []) or any(
        value.startswith("License ::") for value in metadata.get_all("Classifier", [])
    ):
        raise ValueError("unexpected legacy license metadata")


def check_artifact(artifact, source_root):
    """Validate one wheel or sdist against exact allowed paths and source bytes."""
    artifact = Path(artifact)
    source_root = Path(source_root)
    license_source = source_root / "LICENSE"
    if license_source.is_symlink() or not license_source.is_file():
        raise ValueError("missing or linked MIT license source")
    license_data = license_source.read_bytes()
    if sha256(license_data).hexdigest() != MIT_LICENSE_SHA256:
        raise ValueError("approved MIT license content mismatch")
    if artifact.name == "nethound_evidence-0.2.0rc1-py3-none-any.whl":
        kind = "wheel"
        allowed = PRODUCT_FILES | WHEEL_METADATA | {WHEEL_LICENSE}
        required = PRODUCT_FILES | {
            DIST_INFO + "METADATA", DIST_INFO + "WHEEL", DIST_INFO + "RECORD", WHEEL_LICENSE,
        }
        metadata_name = DIST_INFO + "METADATA"
        prefix = ""
        archive = zipfile.ZipFile(artifact)
    elif artifact.name == "nethound_evidence-0.2.0rc1.tar.gz":
        kind = "sdist"
        allowed = PRODUCT_FILES | RELEASE_FILES | SOURCE_METADATA | {"PKG-INFO", "setup.cfg"}
        required = PRODUCT_FILES | RELEASE_FILES | {"PKG-INFO"}
        metadata_name = "PKG-INFO"
        prefix = "nethound_evidence-0.2.0rc1/"
        archive = tarfile.open(artifact, "r:gz")
    else:
        raise ValueError("unexpected artifact name/version/type")

    payloads = {}
    seen = set()
    total_size = 0
    allowed_directories = _parents(allowed)
    with archive:
        members = archive.infolist() if kind == "wheel" else archive.getmembers()
        if len(members) > MAX_MEMBERS:
            raise ValueError("archive member count exceeds release bound")
        for member in members:
            raw_name = member.filename if kind == "wheel" else member.name
            clean_name = _member_name(raw_name)
            is_directory = member.is_dir() if kind == "wheel" else member.isdir()
            if kind == "sdist":
                if clean_name == prefix.rstrip("/") and is_directory:
                    continue
                if not clean_name.startswith(prefix):
                    raise ValueError("sdist root directory mismatch")
                clean_name = clean_name[len(prefix):]
            if clean_name in seen:
                raise ValueError("duplicate archive member")
            seen.add(clean_name)
            if kind == "wheel":
                file_type = stat.S_IFMT(member.external_attr >> 16)
                if file_type not in (0, stat.S_IFREG, stat.S_IFDIR):
                    raise ValueError("wheel contains a non-regular entry")
                size = member.file_size
            else:
                if not is_directory and not member.isfile():
                    raise ValueError("sdist contains a link or non-regular entry")
                size = member.size
            if is_directory:
                if clean_name not in allowed_directories:
                    raise ValueError("unexpected archive directory: " + repr(clean_name))
                continue
            if clean_name not in allowed:
                raise ValueError("unexpected archive member: " + repr(clean_name))
            total_size += size
            if size < 0 or size > MAX_MEMBER_BYTES or total_size > MAX_TOTAL_BYTES:
                raise ValueError("archive content exceeds release bound")
            if kind == "wheel":
                data = archive.read(member)
            else:
                stream = archive.extractfile(member)
                if stream is None:
                    raise ValueError("unreadable regular archive member")
                with stream:
                    data = stream.read(MAX_MEMBER_BYTES + 1)
            if len(data) != size:
                raise ValueError("archive member size mismatch")
            payloads[clean_name] = data

    missing = required - payloads.keys()
    if missing:
        raise ValueError("missing required artifact files: " + repr(sorted(missing)))
    _check_metadata(payloads[metadata_name])
    entry = (DIST_INFO if kind == "wheel" else EGG_INFO) + "entry_points.txt"
    if (kind == "wheel" or entry in payloads) and payloads.get(entry, b"").splitlines() != [
        b"[console_scripts]", b"nethound-evidence = nethound_cli:main"
    ]:
        raise ValueError("missing or unexpected console script")
    if kind == "sdist":
        project = tomllib.loads(payloads["pyproject.toml"].decode())["project"]
        if project.get("scripts") != {"nethound-evidence": "nethound_cli:main"}:
            raise ValueError("unexpected project scripts")
    if kind == "sdist" and EGG_INFO + "PKG-INFO" in payloads:
        _check_metadata(payloads[EGG_INFO + "PKG-INFO"])
    license_name = WHEEL_LICENSE if kind == "wheel" else "LICENSE"
    if payloads[license_name] != license_data:
        raise ValueError("artifact license differs from approved MIT license")
    for relative_path in PRODUCT_FILES | (RELEASE_FILES if kind == "sdist" else set()):
        source = source_root / relative_path
        if source.is_symlink() or not source.is_file():
            raise ValueError("missing or linked source input: " + repr(relative_path))
        if payloads[relative_path] != source.read_bytes():
            raise ValueError("artifact differs from reviewed source: " + repr(relative_path))
    if kind == "sdist" and EGG_INFO + "SOURCES.txt" in payloads:
        sources = payloads[EGG_INFO + "SOURCES.txt"].decode("utf-8").splitlines()
        if any(_member_name(name) not in allowed for name in sources if name):
            raise ValueError("SOURCES.txt references unapproved release content")
    return kind


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-root", required=True, type=Path)
    parser.add_argument("artifacts", nargs="+", type=Path)
    args = parser.parse_args(argv)
    if len(args.artifacts) not in (1, 2):
        parser.error("supply one wheel, one sdist, or one of each")
    try:
        kinds = [check_artifact(path, args.source_root) for path in args.artifacts]
        if len(set(kinds)) != len(kinds):
            raise ValueError("duplicate artifact kind")
    except (OSError, ValueError, tarfile.TarError, zipfile.BadZipFile) as error:
        parser.exit(1, "Release artifact check failed: " + str(error) + "\n")
    print("Artifact contents, identity, dependencies, MIT license, and reviewed source bytes: PASS")
    print("Installed-artifact validation and publication approval remain separate release gates.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
