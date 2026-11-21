"""Typed, already-decoded evidence and results for offline name ingestion."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from uuid import UUID

from nethound_identity import InterfaceScope
from nethound_models import AssetRef, Confidence
from nethound_names import NameObservation, NameProtocolContext, NameType


@dataclass(frozen=True, slots=True)
class OfflineNameEvidence:
    session_id: UUID
    asset_id: UUID
    asset: AssetRef
    name_type: NameType
    name: str | None
    source: str
    observed_at: datetime
    reliability: Confidence
    success: bool
    interface: str | None = None
    interface_scope: InterfaceScope = InterfaceScope.COLLECTION_INTERFACE
    error_type: str | None = None
    error_message: str | None = None
    protocol_context: NameProtocolContext | None = None
    expires_at: datetime | None = None
    raw_reference: str | None = None
    derived_from_observation_ids: tuple[UUID, ...] = ()
    observation_id: UUID | None = None


@dataclass(frozen=True, slots=True)
class OfflineNameIngestionBatch:
    observations: tuple[NameObservation, ...]

    def __post_init__(self) -> None:
        if not isinstance(self.observations, tuple) or not all(
            isinstance(item, NameObservation) for item in self.observations
        ):
            raise TypeError("observations must be a tuple of NameObservation values")


class OfflineNameIngestionError(ValueError):
    """An offline evidence item could not be translated safely."""


class OfflineNamePersistenceError(RuntimeError):
    """Atomic persistence of an offline name batch failed."""
