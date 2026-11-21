"""Historical observations, scan sessions, and freshness derivation for v4.

These models record facts and collection outcomes only. Vulnerability
applicability and other security conclusions belong in Finding rules.
Derivation functions are pure: they never mutate or delete observation history.
"""

from __future__ import annotations

import re
from copy import deepcopy
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import StrEnum
from typing import Iterable, Mapping
from uuid import UUID, uuid4

from nethound_models import (
    AssetRef,
    Confidence,
    JsonValue,
    ScanStatus,
    ServiceRef,
)


TERMINAL_SCAN_STATUSES = frozenset(
    {
        ScanStatus.COMPLETED,
        ScanStatus.PARTIAL,
        ScanStatus.FAILED,
        ScanStatus.CANCELLED,
    }
)
ACTIVE_SCAN_STATUSES = frozenset({ScanStatus.PENDING, ScanStatus.RUNNING})
CURRENT_STATE_SESSION_STATUSES = frozenset(
    {ScanStatus.COMPLETED, ScanStatus.PARTIAL}
)


class ServiceState(StrEnum):
    OPEN = "open"
    CLOSED = "closed"
    FILTERED = "filtered"
    UNKNOWN = "unknown"


def _require_uuid(value: UUID, field_name: str) -> None:
    if not isinstance(value, UUID):
        raise TypeError(f"{field_name} must be a UUID")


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


def _validate_json_value(value: JsonValue, path: str) -> None:
    # Reuse the Phase 1 JSON contract without depending on its private helpers.
    import math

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
class ScanSession:
    session_id: UUID
    started_at: datetime
    completed_at: datetime | None
    status: ScanStatus
    target: str
    interface: str | None
    scan_type: str
    configuration: JsonValue
    error_summary: str | None = None

    def __post_init__(self) -> None:
        _require_uuid(self.session_id, "session_id")
        _require_utc_datetime(self.started_at, "started_at")
        _require_nonempty_string(self.target, "target")
        _require_nonempty_string(self.scan_type, "scan_type")
        if not isinstance(self.status, ScanStatus):
            raise TypeError("status must be a ScanStatus")
        if self.interface is not None:
            _require_nonempty_string(self.interface, "interface")
        _validate_json_value(self.configuration, "configuration")
        object.__setattr__(self, "configuration", deepcopy(self.configuration))

        if self.completed_at is not None:
            _require_utc_datetime(self.completed_at, "completed_at")
            if self.completed_at < self.started_at:
                raise ValueError("completed_at cannot precede started_at")
        if self.status in ACTIVE_SCAN_STATUSES and self.completed_at is not None:
            raise ValueError("PENDING/RUNNING sessions cannot have completed_at")
        if self.status in TERMINAL_SCAN_STATUSES and self.completed_at is None:
            raise ValueError("terminal scan sessions require completed_at")

        if self.error_summary is not None:
            _require_nonempty_string(self.error_summary, "error_summary")
            if self.status not in {ScanStatus.PARTIAL, ScanStatus.FAILED}:
                raise ValueError(
                    "error_summary is only valid for PARTIAL or FAILED sessions"
                )


@dataclass(frozen=True, slots=True)
class Observation:
    session_id: UUID
    timestamp: datetime
    source: str
    observation_type: str
    asset: AssetRef
    service: ServiceRef | None
    value: JsonValue
    reliability: Confidence
    success: bool
    error_type: str | None = None
    error_message: str | None = None
    observation_id: UUID = field(default_factory=uuid4)

    def __post_init__(self) -> None:
        _require_uuid(self.observation_id, "observation_id")
        _require_uuid(self.session_id, "session_id")
        _require_utc_datetime(self.timestamp, "timestamp")
        _require_nonempty_string(self.source, "source")
        _require_nonempty_string(self.observation_type, "observation_type")
        if not isinstance(self.asset, AssetRef):
            raise TypeError("asset must be an AssetRef")
        if self.service is not None and not isinstance(self.service, ServiceRef):
            raise TypeError("service must be a ServiceRef or None")
        if not isinstance(self.reliability, Confidence):
            raise TypeError("reliability must be a Confidence")
        if not isinstance(self.success, bool):
            raise TypeError("success must be a bool")
        _validate_json_value(self.value, "value")
        object.__setattr__(self, "value", deepcopy(self.value))
        _validate_outcome(self.success, self.error_type, self.error_message)


@dataclass(frozen=True, slots=True)
class ServiceObservation:
    session_id: UUID
    timestamp: datetime
    source: str
    asset: AssetRef
    service: ServiceRef
    state: ServiceState
    reliability: Confidence
    success: bool
    banner: str | None = None
    product: str | None = None
    version: str | None = None
    error_type: str | None = None
    error_message: str | None = None
    observation_id: UUID = field(default_factory=uuid4)

    def __post_init__(self) -> None:
        _require_uuid(self.observation_id, "observation_id")
        _require_uuid(self.session_id, "session_id")
        _require_utc_datetime(self.timestamp, "timestamp")
        _require_nonempty_string(self.source, "source")
        if not isinstance(self.asset, AssetRef):
            raise TypeError("asset must be an AssetRef")
        if not isinstance(self.service, ServiceRef):
            raise TypeError("service must be a ServiceRef")
        if not isinstance(self.state, ServiceState):
            raise TypeError("state must be a ServiceState")
        if not isinstance(self.reliability, Confidence):
            raise TypeError("reliability must be a Confidence")
        if not isinstance(self.success, bool):
            raise TypeError("success must be a bool")
        for field_name, value in (
            ("banner", self.banner),
            ("product", self.product),
            ("version", self.version),
        ):
            if value is not None:
                _require_nonempty_string(value, field_name)
        _validate_outcome(self.success, self.error_type, self.error_message)
        if not self.success and self.state is not ServiceState.UNKNOWN:
            raise ValueError("failed service observations must use UNKNOWN state")
        if self.state is not ServiceState.OPEN and any(
            value is not None for value in (self.banner, self.product, self.version)
        ):
            raise ValueError("banner, product, and version require an OPEN state")


def _validate_outcome(
    success: bool,
    error_type: str | None,
    error_message: str | None,
) -> None:
    if error_type is not None:
        _require_nonempty_string(error_type, "error_type")
    if error_message is not None:
        _require_nonempty_string(error_message, "error_message")
    has_error = error_type is not None or error_message is not None
    if success and has_error:
        raise ValueError("successful observations cannot contain error information")
    if not success and not has_error:
        raise ValueError("failed observations require error information")


@dataclass(frozen=True, slots=True)
class ServiceIdentity:
    asset_key: str
    interface: str | None
    address: str | None
    protocol: str
    port: int


@dataclass(frozen=True, slots=True)
class CurrentServiceState:
    identity: ServiceIdentity
    state: ServiceState
    banner: str | None
    product: str | None
    version: str | None
    reliability: Confidence
    observed_at: datetime
    session_id: UUID
    expires_at: datetime | None
    stale: bool
    conflicted: bool
    supporting_observation_ids: tuple[UUID, ...]


@dataclass(frozen=True, slots=True)
class FreshnessPolicy:
    service_state_ttl: timedelta | None
    include_running_sessions: bool = False

    def __post_init__(self) -> None:
        if self.service_state_ttl is not None and self.service_state_ttl < timedelta(0):
            raise ValueError("service_state_ttl cannot be negative")


_MAC_PATTERN = re.compile(r"^[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}$")
_CONFIDENCE_RANK = {
    Confidence.VERY_LOW: 0,
    Confidence.LOW: 1,
    Confidence.MEDIUM: 2,
    Confidence.HIGH: 3,
    Confidence.VERY_HIGH: 4,
}


def resolve_asset_key(asset: AssetRef, interface: str | None) -> str | None:
    """Resolve Phase 2 identity without multi-signal correlation."""
    if asset.asset_id:
        return f"asset:{asset.asset_id}"
    if asset.mac_address:
        mac = asset.mac_address.replace("-", ":").lower()
        if _MAC_PATTERN.fullmatch(mac):
            first_octet = int(mac[:2], 16)
            # A reusable MAC identity must be both globally administered
            # (U/L bit clear) and unicast (I/G bit clear).
            if not first_octet & 0x03:
                return f"mac:{mac}"
    if asset.ip_address:
        return f"ip:{interface or '<unknown>'}:{asset.ip_address}"
    return None


def derive_current_services(
    sessions: Iterable[ScanSession],
    observations: Iterable[ServiceObservation],
    *,
    as_of: datetime,
    policy: FreshnessPolicy,
    include_stale: bool = False,
) -> dict[ServiceIdentity, CurrentServiceState]:
    """Derive current service state without changing historical observations."""
    _require_utc_datetime(as_of, "as_of")
    session_index = {session.session_id: session for session in sessions}
    grouped: dict[ServiceIdentity, list[ServiceObservation]] = {}

    for observation in observations:
        session = session_index.get(observation.session_id)
        if session is None or not observation.success:
            continue
        eligible = session.status in CURRENT_STATE_SESSION_STATUSES or (
            policy.include_running_sessions and session.status is ScanStatus.RUNNING
        )
        if not eligible:
            continue
        asset_key = resolve_asset_key(observation.asset, session.interface)
        if asset_key is None:
            continue
        identity = ServiceIdentity(
            asset_key=asset_key,
            interface=session.interface,
            address=observation.service.address,
            protocol=observation.service.protocol.lower(),
            port=observation.service.port,
        )
        grouped.setdefault(identity, []).append(observation)

    current: dict[ServiceIdentity, CurrentServiceState] = {}
    for identity, candidates in grouped.items():
        latest_at = max(item.timestamp for item in candidates)
        latest = [item for item in candidates if item.timestamp == latest_at]
        states = {item.state for item in latest}
        expires_at = (
            latest_at + policy.service_state_ttl
            if policy.service_state_ttl is not None
            else None
        )
        stale = expires_at is not None and as_of > expires_at
        if stale and not include_stale:
            continue

        representative = _select_metadata_observation(latest, session_index)
        if len(states) > 1:
            current[identity] = CurrentServiceState(
                identity=identity,
                state=ServiceState.UNKNOWN,
                banner=None,
                product=None,
                version=None,
                reliability=min(
                    (item.reliability for item in latest),
                    key=_CONFIDENCE_RANK.__getitem__,
                ),
                observed_at=latest_at,
                session_id=representative.session_id,
                expires_at=expires_at,
                stale=stale,
                conflicted=True,
                supporting_observation_ids=tuple(
                    item.observation_id
                    for item in sorted(latest, key=lambda item: str(item.observation_id))
                ),
            )
            continue

        state = representative.state
        current[identity] = CurrentServiceState(
            identity=identity,
            state=state,
            banner=representative.banner if state is ServiceState.OPEN else None,
            product=representative.product if state is ServiceState.OPEN else None,
            version=representative.version if state is ServiceState.OPEN else None,
            reliability=representative.reliability,
            observed_at=latest_at,
            session_id=representative.session_id,
            expires_at=expires_at,
            stale=stale,
            conflicted=False,
            supporting_observation_ids=(representative.observation_id,),
        )
    return current


def _select_metadata_observation(
    observations: list[ServiceObservation],
    sessions: Mapping[UUID, ScanSession],
) -> ServiceObservation:
    """Choose metadata only after observations agree on state and timestamp."""
    minimum = datetime.min.replace(tzinfo=observations[0].timestamp.tzinfo)
    return max(
        observations,
        key=lambda item: (
            sessions[item.session_id].completed_at or minimum,
            sessions[item.session_id].started_at,
            str(item.observation_id),
        ),
    )


def derive_current_observations(
    sessions: Iterable[ScanSession],
    observations: Iterable[Observation],
    *,
    as_of: datetime,
    ttl_by_type: Mapping[str, timedelta | None],
    include_stale: bool = False,
) -> dict[tuple[str, str | None, str, str | None], Observation]:
    """Derive latest successful generic observations by asset, interface and type."""
    _require_utc_datetime(as_of, "as_of")
    session_index = {session.session_id: session for session in sessions}
    grouped: dict[
        tuple[str, str | None, str, str | None], list[Observation]
    ] = {}
    for observation in observations:
        session = session_index.get(observation.session_id)
        if (
            session is None
            or not observation.success
            or session.status not in CURRENT_STATE_SESSION_STATUSES
        ):
            continue
        asset_key = resolve_asset_key(observation.asset, session.interface)
        if asset_key is None:
            continue
        service_address = observation.service.address if observation.service else None
        key = (
            asset_key,
            session.interface,
            observation.observation_type,
            service_address,
        )
        grouped.setdefault(key, []).append(observation)

    current = {}
    for key, candidates in grouped.items():
        selected = max(candidates, key=lambda item: item.timestamp)
        ttl = ttl_by_type.get(selected.observation_type)
        stale = ttl is not None and as_of > selected.timestamp + ttl
        if not stale or include_stale:
            current[key] = selected
    return current
