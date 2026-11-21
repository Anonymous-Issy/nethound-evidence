"""Canonical persistence encodings used by the v4 repositories."""

from __future__ import annotations

import ipaddress
import json
import math
import unicodedata
from datetime import datetime, timedelta, timezone
from uuid import UUID

from nethound_identity import IdentifierType, classify_mac


def uuid_to_db(value: UUID) -> str:
    if not isinstance(value, UUID):
        raise TypeError("UUID value required")
    return str(value)


def uuid_from_db(value: str) -> UUID:
    try:
        return UUID(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"invalid persisted UUID: {value!r}") from exc


def datetime_to_db(value: datetime) -> str:
    if not isinstance(value, datetime):
        raise TypeError("datetime value required")
    if value.tzinfo is None or value.utcoffset() != timedelta(0):
        raise ValueError("timestamp must use UTC (zero offset)")
    return value.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def datetime_from_db(value: str) -> datetime:
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%fZ").replace(
            tzinfo=timezone.utc
        )
    except (TypeError, ValueError) as exc:
        raise ValueError(f"invalid persisted UTC timestamp: {value!r}") from exc


def json_to_db(value) -> str:
    _validate_json_safe(value)
    try:
        return json.dumps(
            value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise ValueError("value is not deterministic JSON-safe data") from exc


def _validate_json_safe(value, path="value") -> None:
    if value is None or isinstance(value, (str, bool, int)):
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(f"{path} contains a non-finite float")
        return
    if isinstance(value, list):
        for index, item in enumerate(value):
            _validate_json_safe(item, f"{path}[{index}]")
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise ValueError(f"{path} contains a non-string dictionary key")
            _validate_json_safe(item, f"{path}[{key!r}]")
        return
    raise ValueError(f"{path} contains unsupported type {type(value).__name__}")


def json_from_db(value: str):
    try:
        return json.loads(value, parse_constant=lambda token: (_ for _ in ()).throw(
            ValueError(f"invalid JSON number: {token}")
        ))
    except (TypeError, json.JSONDecodeError, ValueError) as exc:
        raise ValueError("invalid persisted JSON") from exc


def duration_to_db(value: timedelta | None) -> int | None:
    return None if value is None else int(value.total_seconds() * 1_000_000)


def duration_from_db(value: int | None) -> timedelta | None:
    return None if value is None else timedelta(microseconds=value)


def normalize_identifier(identifier_type: IdentifierType, value: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("identifier value must be nonblank text")
    if identifier_type is IdentifierType.MAC_ADDRESS:
        classified = classify_mac(value)
        return classified.normalized_value or value.strip().replace("-", ":").casefold()
    if identifier_type is IdentifierType.IP_ADDRESS:
        return ipaddress.ip_address(value.strip()).compressed.casefold()
    text = unicodedata.normalize("NFKC", value).strip()
    if identifier_type in {
        IdentifierType.HOSTNAME, IdentifierType.MDNS_NAME,
        IdentifierType.LLMNR_NAME, IdentifierType.DHCP_HOSTNAME,
    }:
        return text.rstrip(".").casefold()
    return " ".join(text.split()).casefold()
