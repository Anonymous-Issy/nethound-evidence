"""Pure translation and atomic persistence for decoded offline name evidence."""

from __future__ import annotations

from contextlib import nullcontext
from datetime import timedelta
from typing import Iterable
from uuid import UUID, uuid4

from nethound_names import NameObservation, normalize_name
from nethound_persistence import NameRepository, V4Database

from .models import (
    OfflineNameEvidence,
    OfflineNameIngestionBatch,
    OfflineNameIngestionError,
    OfflineNamePersistenceError,
)


def ingest_offline_name(
    evidence: OfflineNameEvidence,
    *,
    uuid_factory=uuid4,
) -> NameObservation:
    if not isinstance(evidence, OfflineNameEvidence):
        raise TypeError("evidence must be OfflineNameEvidence")

    observation_id = evidence.observation_id
    if observation_id is None:
        observation_id = uuid_factory()
    if not isinstance(observation_id, UUID):
        raise TypeError("observation_id and uuid_factory results must be UUID values")

    normalized_name = None
    if evidence.success:
        normalized_name = normalize_name(evidence.name_type, evidence.name)

    expires_at = evidence.expires_at
    context = evidence.protocol_context
    if context is not None and context.ttl_seconds is not None and expires_at is None:
        expires_at = evidence.observed_at + timedelta(seconds=context.ttl_seconds)

    return NameObservation(
        session_id=evidence.session_id,
        asset_id=evidence.asset_id,
        asset=evidence.asset,
        name_type=evidence.name_type,
        name=evidence.name,
        normalized_name=normalized_name,
        source=evidence.source,
        interface=evidence.interface,
        interface_scope=evidence.interface_scope,
        observed_at=evidence.observed_at,
        reliability=evidence.reliability,
        success=evidence.success,
        error_type=evidence.error_type,
        error_message=evidence.error_message,
        expires_at=expires_at,
        protocol_context=context,
        raw_reference=evidence.raw_reference,
        derived_from_observation_ids=evidence.derived_from_observation_ids,
        observation_id=observation_id,
    )


def ingest_offline_names(
    evidence: Iterable[OfflineNameEvidence],
    *,
    uuid_factory=uuid4,
) -> OfflineNameIngestionBatch:
    try:
        iterator = iter(evidence)
    except Exception as exc:
        raise OfflineNameIngestionError("evidence must be an iterable") from exc

    observations = []
    index = 0
    while True:
        try:
            item = next(iterator)
        except StopIteration:
            break
        except Exception as exc:
            raise OfflineNameIngestionError(
                f"offline name evidence iteration failed at input index {index}"
            ) from exc
        try:
            observations.append(ingest_offline_name(item, uuid_factory=uuid_factory))
        except Exception as exc:
            raise OfflineNameIngestionError(
                f"invalid offline name evidence at input index {index}"
            ) from exc
        index += 1
    return OfflineNameIngestionBatch(tuple(observations))


def persist_offline_names(
    batch: OfflineNameIngestionBatch,
    *,
    database: V4Database,
    repository: NameRepository,
    connection=None,
) -> None:
    if not isinstance(batch, OfflineNameIngestionBatch):
        raise TypeError("batch must be an OfflineNameIngestionBatch")
    if not isinstance(database, V4Database):
        raise TypeError("database must be a V4Database")
    if not isinstance(repository, NameRepository):
        raise TypeError("repository must be a NameRepository")
    if repository.db is not database:
        raise ValueError("repository must belong to database")

    context = database.transaction() if connection is None else nullcontext(connection)
    try:
        with context as active_connection:
            for observation in batch.observations:
                repository.add(observation, connection=active_connection)
    except Exception as exc:
        raise OfflineNamePersistenceError(
            "offline name batch persistence failed"
        ) from exc
