"""Pure current-name views derived without mutating historical observations."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Iterable, Mapping

from .models import NameObservation, NameType


@dataclass(frozen=True, slots=True)
class CurrentName:
    observation: NameObservation
    stale: bool


def _utc(value: object) -> None:
    if not isinstance(value, datetime):
        raise TypeError("evaluated_at must be a datetime")
    if value.tzinfo is None or value.utcoffset() != timedelta(0):
        raise ValueError("evaluated_at must use UTC")


def derive_current_names(
    observations: Iterable[NameObservation],
    *,
    evaluated_at: datetime,
    ttl_by_name_type: Mapping[NameType, timedelta | None],
    include_stale: bool = False,
) -> tuple[CurrentName, ...]:
    _utc(evaluated_at)
    if not isinstance(include_stale, bool):
        raise TypeError("include_stale must be bool")
    for key, ttl in ttl_by_name_type.items():
        if not isinstance(key, NameType):
            raise TypeError("ttl_by_name_type keys must be NameType")
        if ttl is not None and (not isinstance(ttl, timedelta) or ttl < timedelta(0)):
            raise ValueError("fallback TTL values must be non-negative timedeltas or None")
    current = []
    for observation in observations:
        if not isinstance(observation, NameObservation):
            raise TypeError("observations must contain NameObservation values")
        if not observation.success:
            continue
        if observation.observed_at > evaluated_at:
            continue
        expiry = observation.expires_at
        if expiry is None:
            fallback = ttl_by_name_type.get(observation.name_type)
            if fallback is not None:
                expiry = observation.observed_at + fallback
        stale = expiry is not None and evaluated_at >= expiry
        if not stale or include_stale:
            current.append(CurrentName(observation, stale))
    return tuple(sorted(
        current,
        key=lambda item: (
            item.observation.observed_at,
            str(item.observation.observation_id),
        ),
    ))
