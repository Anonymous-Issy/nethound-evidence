"""Typed evidence and finding models for NetHound v4.

The frozen dataclasses provide structural (shallow) immutability. Evidence
defensively deep-copies JSON values so later changes to caller-owned containers
cannot alter a stored observation. Fully deep-immutable JSON may be considered
later if the application needs it.
"""

from __future__ import annotations

import math
from copy import deepcopy
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import StrEnum
from typing import TypeAlias
from uuid import UUID, uuid4


JsonPrimitive: TypeAlias = str | int | float | bool | None
JsonValue: TypeAlias = JsonPrimitive | list["JsonValue"] | dict[str, "JsonValue"]


class FindingStatus(StrEnum):
    CONFIRMED = "confirmed"
    LIKELY = "likely"
    POSSIBLE = "possible"
    INFORMATIONAL = "informational"
    NOT_APPLICABLE = "not_applicable"
    NOT_DETECTED = "not_detected"
    INCONCLUSIVE = "inconclusive"
    ERROR = "error"


class Confidence(StrEnum):
    VERY_LOW = "very_low"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    VERY_HIGH = "very_high"


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"
    UNKNOWN = "unknown"


class ProbeStatus(StrEnum):
    DETECTED = "detected"
    NOT_DETECTED = "not_detected"
    INCONCLUSIVE = "inconclusive"
    ERROR = "error"
    NOT_RUN = "not_run"


class ScanStatus(StrEnum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    PARTIAL = "partial"
    FAILED = "failed"
    CANCELLED = "cancelled"


CONFIRMING_OBSERVATION_TYPES = frozenset({"vulnerable_behaviour_observed"})

BEHAVIOURAL_OBSERVATION_TYPES = frozenset(
    {
        "open_tcp_port",
        "open_udp_port",
        "closed_tcp_port",
        "closed_udp_port",
        "connection_accepted",
        "connection_refused",
        "probe_response",
        "probe_timeout",
        "protocol_dialect_accepted",
        "service_banner",
        "service_version",
        "unauthenticated_operation_accepted",
        "vulnerable_behaviour_observed",
    }
)


def _require_nonempty_string(value: str, field_name: str) -> None:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} must be a non-empty string")


def _require_utc_datetime(value: datetime, field_name: str) -> None:
    if not isinstance(value, datetime):
        raise TypeError(f"{field_name} must be a datetime")
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{field_name} must be timezone-aware UTC")
    if value.utcoffset() != timedelta(0):
        raise ValueError(f"{field_name} must use UTC (zero offset)")


def _validate_json_value(value: JsonValue, path: str = "observed_value") -> None:
    if value is None or isinstance(value, (str, bool, int)):
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(f"{path} must not contain NaN or infinity")
        return
    if isinstance(value, list):
        for index, item in enumerate(value):
            _validate_json_value(item, f"{path}[{index}]")
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise TypeError(f"{path} dictionary keys must be strings")
            _validate_json_value(item, f"{path}[{key!r}]")
        return
    raise TypeError(
        f"{path} must contain only JSON-safe primitives, lists, and dictionaries"
    )


@dataclass(frozen=True, slots=True)
class AssetRef:
    asset_id: str | None = None
    mac_address: str | None = None
    ip_address: str | None = None
    hostname: str | None = None

    def __post_init__(self) -> None:
        identifiers = (
            self.asset_id,
            self.mac_address,
            self.ip_address,
            self.hostname,
        )
        if not any(
            isinstance(identifier, str) and identifier.strip()
            for identifier in identifiers
        ):
            raise ValueError("at least one asset identifier is required")
        for field_name, value in (
            ("asset_id", self.asset_id),
            ("mac_address", self.mac_address),
            ("ip_address", self.ip_address),
            ("hostname", self.hostname),
        ):
            if value is not None:
                _require_nonempty_string(value, field_name)


@dataclass(frozen=True, slots=True)
class ServiceRef:
    protocol: str
    port: int
    address: str | None = None
    service_name: str | None = None
    product: str | None = None
    version: str | None = None

    def __post_init__(self) -> None:
        _require_nonempty_string(self.protocol, "protocol")
        if isinstance(self.port, bool) or not isinstance(self.port, int):
            raise TypeError("port must be an integer")
        if not 1 <= self.port <= 65535:
            raise ValueError("port must be between 1 and 65535")
        for field_name, value in (
            ("address", self.address),
            ("service_name", self.service_name),
            ("product", self.product),
            ("version", self.version),
        ):
            if value is not None:
                _require_nonempty_string(value, field_name)


@dataclass(frozen=True, slots=True)
class Evidence:
    source: str
    observation_type: str
    observed_value: JsonValue
    timestamp: datetime
    reliability: Confidence
    session_id: UUID
    raw_reference: str | None = None
    evidence_id: UUID = field(default_factory=uuid4)

    def __post_init__(self) -> None:
        if not isinstance(self.evidence_id, UUID):
            raise TypeError("evidence_id must be a UUID")
        if not isinstance(self.session_id, UUID):
            raise TypeError("session_id must be a UUID")
        _require_nonempty_string(self.source, "source")
        _require_nonempty_string(self.observation_type, "observation_type")
        _require_utc_datetime(self.timestamp, "timestamp")
        if not isinstance(self.reliability, Confidence):
            raise TypeError("reliability must be a Confidence value")
        if self.raw_reference is not None:
            _require_nonempty_string(self.raw_reference, "raw_reference")
        _validate_json_value(self.observed_value)
        object.__setattr__(self, "observed_value", deepcopy(self.observed_value))


@dataclass(frozen=True, slots=True)
class Finding:
    rule_id: str
    title: str
    status: FindingStatus
    severity: Severity
    confidence: Confidence
    rationale: str
    evidence: tuple[Evidence, ...]
    timestamp: datetime
    remediation: str
    asset: AssetRef
    service: ServiceRef | None = None
    finding_id: UUID = field(default_factory=uuid4)

    def __post_init__(self) -> None:
        if not isinstance(self.finding_id, UUID):
            raise TypeError("finding_id must be a UUID")
        _require_nonempty_string(self.rule_id, "rule_id")
        _require_nonempty_string(self.title, "title")
        _require_nonempty_string(self.rationale, "rationale")
        _require_nonempty_string(self.remediation, "remediation")
        _require_utc_datetime(self.timestamp, "timestamp")
        if not isinstance(self.status, FindingStatus):
            raise TypeError("status must be a FindingStatus value")
        if not isinstance(self.severity, Severity):
            raise TypeError("severity must be a Severity value")
        if not isinstance(self.confidence, Confidence):
            raise TypeError("confidence must be a Confidence value")
        if not isinstance(self.asset, AssetRef):
            raise TypeError("asset must be an AssetRef")
        if self.service is not None and not isinstance(self.service, ServiceRef):
            raise TypeError("service must be a ServiceRef or None")
        if not isinstance(self.evidence, tuple):
            raise TypeError("evidence must be a tuple of Evidence objects")
        if not all(isinstance(item, Evidence) for item in self.evidence):
            raise TypeError("evidence must contain only Evidence objects")

        evidence_required = {
            FindingStatus.CONFIRMED,
            FindingStatus.LIKELY,
            FindingStatus.POSSIBLE,
        }
        if self.status in evidence_required and not self.evidence:
            raise ValueError(f"{self.status.value} findings require evidence")
        if self.status is FindingStatus.CONFIRMED and not any(
            item.observation_type in CONFIRMING_OBSERVATION_TYPES
            for item in self.evidence
        ):
            raise ValueError(
                "a confirmed finding requires confirmation-capable evidence"
            )


@dataclass(frozen=True, slots=True)
class ProbeResult:
    probe_id: str
    status: ProbeStatus
    summary: str
    evidence: tuple[Evidence, ...]
    timestamp: datetime
    asset: AssetRef
    service: ServiceRef | None = None
    error_type: str | None = None
    error_message: str | None = None
    duration_ms: int | None = None

    def __post_init__(self) -> None:
        _require_nonempty_string(self.probe_id, "probe_id")
        _require_nonempty_string(self.summary, "summary")
        _require_utc_datetime(self.timestamp, "timestamp")
        if not isinstance(self.status, ProbeStatus):
            raise TypeError("status must be a ProbeStatus value")
        if not isinstance(self.asset, AssetRef):
            raise TypeError("asset must be an AssetRef")
        if self.service is not None and not isinstance(self.service, ServiceRef):
            raise TypeError("service must be a ServiceRef or None")
        if not isinstance(self.evidence, tuple):
            raise TypeError("evidence must be a tuple of Evidence objects")
        if not all(isinstance(item, Evidence) for item in self.evidence):
            raise TypeError("evidence must contain only Evidence objects")
        if self.error_type is not None:
            _require_nonempty_string(self.error_type, "error_type")
        if self.error_message is not None:
            _require_nonempty_string(self.error_message, "error_message")

        has_error_information = (
            self.error_type is not None or self.error_message is not None
        )
        if self.status is ProbeStatus.ERROR and not has_error_information:
            raise ValueError(
                "an error ProbeResult requires error_type or error_message"
            )
        if self.status is not ProbeStatus.ERROR and has_error_information:
            raise ValueError(
                "a non-error ProbeResult cannot contain error information"
            )
        if self.status is ProbeStatus.NOT_RUN and any(
            item.observation_type in BEHAVIOURAL_OBSERVATION_TYPES
            for item in self.evidence
        ):
            raise ValueError(
                "a NOT_RUN ProbeResult cannot contain behavioural evidence"
            )
        if self.duration_ms is not None:
            if isinstance(self.duration_ms, bool) or not isinstance(
                self.duration_ms, int
            ):
                raise TypeError("duration_ms must be an integer or None")
            if self.duration_ms < 0:
                raise ValueError("duration_ms cannot be negative")
