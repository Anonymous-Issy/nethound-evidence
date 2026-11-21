"""Typed models for deterministic local MAC-prefix registry lookups."""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import StrEnum


_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def _text(value: object, name: str, *, token: bool = False) -> str:
    if not isinstance(value, str) or not value.strip():
        raise TypeError(f"{name} must be nonblank text")
    if value != value.strip():
        raise ValueError(f"{name} must not contain outer whitespace")
    if token and not _TOKEN_RE.fullmatch(value):
        raise ValueError(f"{name} must be a stable ASCII token")
    return value


class OuiLookupStatus(StrEnum):
    MATCHED = "matched"
    UNMATCHED = "unmatched"
    INELIGIBLE = "ineligible"
    REGISTRY_ERROR = "registry_error"


class OuiRegistryError(RuntimeError):
    """A local registry could not be loaded or queried reliably."""


@dataclass(frozen=True, slots=True)
class OuiRegistryMetadata:
    provider: str
    dataset_version: str
    dataset_checksum: str

    def __post_init__(self) -> None:
        _text(self.provider, "provider", token=True)
        _text(self.dataset_version, "dataset_version", token=True)
        if not isinstance(self.dataset_checksum, str):
            raise TypeError("dataset_checksum must be text")
        prefix, separator, digest = self.dataset_checksum.partition(":")
        if prefix != "sha256" or separator != ":" or not _SHA256_RE.fullmatch(digest):
            raise ValueError("dataset_checksum must be sha256:<64 lowercase hex digits>")

    @property
    def source(self) -> str:
        return f"oui.registry:{self.provider}:{self.dataset_version}"


@dataclass(frozen=True, slots=True)
class OuiPrefixRecord:
    normalized_prefix: str
    prefix_length: int
    network_value: int
    registrant: str

    def __post_init__(self) -> None:
        _text(self.normalized_prefix, "normalized_prefix")
        if isinstance(self.prefix_length, bool) or not isinstance(self.prefix_length, int):
            raise TypeError("prefix_length must be an integer")
        if not 1 <= self.prefix_length <= 48:
            raise ValueError("prefix_length must be between 1 and 48")
        if isinstance(self.network_value, bool) or not isinstance(self.network_value, int):
            raise TypeError("network_value must be an integer")
        if not 0 <= self.network_value < 2**48:
            raise ValueError("network_value must fit in 48 bits")
        host_mask = (1 << (48 - self.prefix_length)) - 1
        if self.network_value & host_mask:
            raise ValueError("network_value must be masked to prefix_length")
        _text(self.registrant, "registrant")
        if len(self.registrant) > 512:
            raise ValueError("registrant is too long")


@dataclass(frozen=True, slots=True)
class OuiLookupResult:
    status: OuiLookupStatus
    queried_mac: str | None
    metadata: OuiRegistryMetadata
    matched_prefix: str | None = None
    prefix_length: int | None = None
    registrant: str | None = None
    error_type: str | None = None
    error_message: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.status, OuiLookupStatus):
            raise TypeError("status must be an OuiLookupStatus")
        if not isinstance(self.metadata, OuiRegistryMetadata):
            raise TypeError("metadata must be OuiRegistryMetadata")
        if self.queried_mac is not None:
            _text(self.queried_mac, "queried_mac")
        matched = self.status is OuiLookupStatus.MATCHED
        if matched:
            if self.queried_mac is None or self.matched_prefix is None:
                raise ValueError("matched lookup requires MAC and prefix")
            if self.prefix_length is None or self.registrant is None:
                raise ValueError("matched lookup requires length and registrant")
            _text(self.matched_prefix, "matched_prefix")
            _text(self.registrant, "registrant")
        elif any(value is not None for value in (
            self.matched_prefix, self.prefix_length, self.registrant,
        )):
            raise ValueError("non-matched lookup cannot contain match data")
        errored = self.status is OuiLookupStatus.REGISTRY_ERROR
        if errored:
            _text(self.error_type, "error_type")
            _text(self.error_message, "error_message")
        elif self.error_type is not None or self.error_message is not None:
            raise ValueError("non-error lookup cannot contain error information")
