"""Strict local-file OUI registry provider. This module performs no I/O except file reads."""

from __future__ import annotations

import csv
import hashlib
import re
from pathlib import Path
from typing import Protocol, runtime_checkable

from nethound_identity import MacAddressClass, classify_mac

from .oui_models import (
    OuiLookupResult,
    OuiLookupStatus,
    OuiPrefixRecord,
    OuiRegistryError,
    OuiRegistryMetadata,
)


_HEX_RE = re.compile(r"^[0-9a-f]+$")


@runtime_checkable
class OuiRegistryProvider(Protocol):
    @property
    def metadata(self) -> OuiRegistryMetadata: ...

    def lookup(self, mac_address: str) -> OuiLookupResult: ...


def _parse_prefix(text: object, length_value: object) -> tuple[str, int, int]:
    if not isinstance(text, str) or not text.strip() or text != text.strip():
        raise OuiRegistryError("prefix must be nonblank text without outer whitespace")
    compact = re.sub(r"[:-]", "", text).casefold()
    try:
        length = int(length_value)
    except (TypeError, ValueError) as exc:
        raise OuiRegistryError("prefix_length must be an integer") from exc
    if isinstance(length_value, bool) or not 1 <= length <= 48:
        raise OuiRegistryError("prefix_length must be between 1 and 48")
    required_digits = (length + 3) // 4
    if len(compact) != required_digits or not _HEX_RE.fullmatch(compact):
        raise OuiRegistryError(
            "prefix must contain exactly enough hexadecimal digits for prefix_length"
        )
    raw_value = int(compact, 16)
    unused_nibble_bits = required_digits * 4 - length
    if unused_nibble_bits and raw_value & ((1 << unused_nibble_bits) - 1):
        raise OuiRegistryError("unused bits in the final prefix digit must be zero")
    network_value = raw_value << (48 - required_digits * 4)
    normalized = f"{compact}/{length}"
    return normalized, length, network_value


class CsvOuiRegistry:
    """An immutable, eagerly validated registry loaded from one explicit CSV file."""

    def __init__(
        self,
        path: Path,
        *,
        provider: str,
        dataset_version: str,
        expected_sha256: str,
    ) -> None:
        if not isinstance(path, Path):
            raise TypeError("path must be a pathlib.Path")
        if not isinstance(expected_sha256, str):
            raise TypeError("expected_sha256 must be text")
        checksum = expected_sha256.casefold()
        metadata = OuiRegistryMetadata(
            provider, dataset_version, f"sha256:{checksum}"
        )
        try:
            payload = path.read_bytes()
        except OSError as exc:
            raise OuiRegistryError(f"could not read local OUI registry: {path}") from exc
        actual = hashlib.sha256(payload).hexdigest()
        if actual != checksum:
            raise OuiRegistryError("local OUI registry checksum mismatch")
        records = self._load(payload)
        self._metadata = metadata
        self._records = records

    @staticmethod
    def _load(payload: bytes) -> tuple[OuiPrefixRecord, ...]:
        try:
            text = payload.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise OuiRegistryError("OUI registry must be UTF-8 CSV") from exc
        reader = csv.DictReader(text.splitlines())
        required = ("prefix", "prefix_length", "registrant")
        if reader.fieldnames != list(required):
            raise OuiRegistryError(
                "OUI registry header must be prefix,prefix_length,registrant"
            )
        by_key: dict[tuple[int, int], OuiPrefixRecord] = {}
        try:
            for row_number, row in enumerate(reader, start=2):
                if None in row or any(row.get(name) is None for name in required):
                    raise OuiRegistryError(f"malformed OUI registry row {row_number}")
                normalized, length, network = _parse_prefix(
                    row["prefix"], row["prefix_length"]
                )
                registrant = row["registrant"]
                if not isinstance(registrant, str) or not registrant.strip():
                    raise OuiRegistryError(f"blank registrant at row {row_number}")
                if registrant != registrant.strip():
                    raise OuiRegistryError(
                        f"registrant has outer whitespace at row {row_number}"
                    )
                record = OuiPrefixRecord(normalized, length, network, registrant)
                key = (network, length)
                previous = by_key.get(key)
                if previous is not None and previous != record:
                    raise OuiRegistryError(
                        f"conflicting duplicate prefix {normalized}"
                    )
                by_key[key] = record
        except csv.Error as exc:
            raise OuiRegistryError("malformed OUI registry CSV") from exc
        if not by_key:
            raise OuiRegistryError("OUI registry contains no records")
        return tuple(sorted(
            by_key.values(),
            key=lambda item: (-item.prefix_length, item.network_value, item.registrant),
        ))

    @property
    def metadata(self) -> OuiRegistryMetadata:
        return self._metadata

    @property
    def records(self) -> tuple[OuiPrefixRecord, ...]:
        return self._records

    def lookup(self, mac_address: str) -> OuiLookupResult:
        classification = classify_mac(mac_address)
        canonical = classification.normalized_value
        if classification.classification is not MacAddressClass.GLOBALLY_ADMINISTERED_UNICAST:
            return OuiLookupResult(
                OuiLookupStatus.INELIGIBLE, canonical, self.metadata,
            )
        mac_value = int(canonical.replace(":", ""), 16)
        for record in self.records:
            mask = ((1 << record.prefix_length) - 1) << (48 - record.prefix_length)
            if mac_value & mask == record.network_value:
                return OuiLookupResult(
                    OuiLookupStatus.MATCHED,
                    canonical,
                    self.metadata,
                    record.normalized_prefix,
                    record.prefix_length,
                    record.registrant,
                )
        return OuiLookupResult(OuiLookupStatus.UNMATCHED, canonical, self.metadata)
