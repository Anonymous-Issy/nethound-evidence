"""Pure OUI enrichment and optional atomic persistence composition."""

from __future__ import annotations

from contextlib import nullcontext
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Iterable
from uuid import UUID, uuid4

from nethound_identity import IdentifierObservation, IdentifierType
from nethound_models import Confidence

from .oui_models import OuiLookupResult, OuiLookupStatus, OuiRegistryError
from .oui_registry import OuiRegistryProvider


def _utc(value: object) -> None:
    if not isinstance(value, datetime):
        raise TypeError("enriched_at must be a datetime")
    if value.tzinfo is None or value.utcoffset() != timedelta(0):
        raise ValueError("enriched_at must use UTC")


@dataclass(frozen=True, slots=True)
class OuiEnrichmentOutcome:
    source_observation_id: UUID
    lookup: OuiLookupResult
    identifier: IdentifierObservation | None
    duplicate_in_batch: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.source_observation_id, UUID):
            raise TypeError("source_observation_id must be a UUID")
        if not isinstance(self.lookup, OuiLookupResult):
            raise TypeError("lookup must be an OuiLookupResult")
        if not isinstance(self.duplicate_in_batch, bool):
            raise TypeError("duplicate_in_batch must be bool")
        if self.lookup.status is OuiLookupStatus.MATCHED:
            if not isinstance(self.identifier, IdentifierObservation):
                raise ValueError("matched enrichment requires an identifier")
        elif self.identifier is not None:
            raise ValueError("non-matched enrichment cannot produce an identifier")


@dataclass(frozen=True, slots=True)
class OuiEnrichmentBatch:
    outcomes: tuple[OuiEnrichmentOutcome, ...]
    identifiers: tuple[IdentifierObservation, ...]

    def __post_init__(self) -> None:
        if not isinstance(self.outcomes, tuple) or not all(
            isinstance(item, OuiEnrichmentOutcome) for item in self.outcomes
        ):
            raise TypeError("outcomes must be a tuple of OuiEnrichmentOutcome")
        if not isinstance(self.identifiers, tuple) or not all(
            isinstance(item, IdentifierObservation) for item in self.identifiers
        ):
            raise TypeError("identifiers must be a tuple of IdentifierObservation")
        expected = tuple(
            item.identifier for item in self.outcomes
            if item.identifier is not None and not item.duplicate_in_batch
        )
        if self.identifiers != expected:
            raise ValueError("identifiers must be the unique ordered batch output")


class OuiEnricher:
    def __init__(self, registry: OuiRegistryProvider, *, uuid_factory=uuid4) -> None:
        if not isinstance(registry, OuiRegistryProvider):
            raise TypeError("registry must implement OuiRegistryProvider")
        self.registry = registry
        self.uuid_factory = uuid_factory

    def enrich_batch(
        self,
        mac_observations: Iterable[IdentifierObservation],
        *,
        enriched_at: datetime,
    ) -> OuiEnrichmentBatch:
        _utc(enriched_at)
        outcomes: list[OuiEnrichmentOutcome] = []
        identifiers: list[IdentifierObservation] = []
        created: dict[tuple[object, ...], IdentifierObservation] = {}
        for source in mac_observations:
            if not isinstance(source, IdentifierObservation):
                raise TypeError("enrichment inputs must be IdentifierObservation values")
            if source.identifier_type is not IdentifierType.MAC_ADDRESS:
                raise ValueError("OUI enrichment requires MAC_ADDRESS observations")
            try:
                lookup = self.registry.lookup(source.value)
            except OuiRegistryError as exc:
                lookup = OuiLookupResult(
                    OuiLookupStatus.REGISTRY_ERROR,
                    None,
                    self.registry.metadata,
                    error_type=type(exc).__name__,
                    error_message=str(exc),
                )
            identifier = None
            duplicate = False
            if lookup.status is OuiLookupStatus.MATCHED:
                key = (
                    source.observation_id,
                    lookup.metadata.provider,
                    lookup.metadata.dataset_version,
                    lookup.metadata.dataset_checksum,
                    lookup.matched_prefix,
                    lookup.registrant,
                )
                identifier = created.get(key)
                if identifier is None:
                    observation_id = self.uuid_factory()
                    if not isinstance(observation_id, UUID):
                        raise TypeError("uuid_factory must return UUID")
                    identifier = IdentifierObservation(
                        asset_id=source.asset_id,
                        identifier_type=IdentifierType.VENDOR_OUI,
                        value=lookup.registrant,
                        source=lookup.metadata.source,
                        timestamp=enriched_at,
                        session_id=source.session_id,
                        reliability=Confidence.HIGH,
                        interface=source.interface,
                        interface_scope=source.interface_scope,
                        derived_from_observation_ids=(source.observation_id,),
                        observation_id=observation_id,
                    )
                    created[key] = identifier
                    identifiers.append(identifier)
                else:
                    duplicate = True
            outcomes.append(OuiEnrichmentOutcome(
                source.observation_id, lookup, identifier, duplicate,
            ))
        return OuiEnrichmentBatch(tuple(outcomes), tuple(identifiers))


class OuiPersistenceError(RuntimeError):
    """Atomic persistence of a derived OUI batch failed."""


def persist_oui_enrichment(
    batch: OuiEnrichmentBatch,
    *,
    database,
    repository,
    connection=None,
) -> None:
    if not isinstance(batch, OuiEnrichmentBatch):
        raise TypeError("batch must be an OuiEnrichmentBatch")
    context = database.transaction() if connection is None else nullcontext(connection)
    try:
        with context as active_connection:
            for identifier in batch.identifiers:
                repository.add_identifier(identifier, connection=active_connection)
    except Exception as exc:
        raise OuiPersistenceError("OUI enrichment persistence failed") from exc
