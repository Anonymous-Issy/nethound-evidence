"""Deterministic orchestration for heterogeneous offline name records."""

from __future__ import annotations

from typing import Iterable, TypeAlias
from uuid import uuid4

from nethound_name_adapters import (
    DhcpClientNameRecord, DnsNameRecord, LlmnrNameRecord, MdnsHostRecord,
    MdnsInstanceRecord, NetbiosNameRecord, PtrNameRecord,
    adapt_dhcp_client_name, adapt_dns_name, adapt_llmnr_name, adapt_mdns_host,
    adapt_mdns_instance, adapt_netbios_name, adapt_ptr_name,
)
from nethound_name_ingestion import (
    OfflineNameEvidence, OfflineNameIngestionBatch, ingest_offline_name,
    persist_offline_names,
)
from nethound_persistence import NameRepository, V4Database


SupportedRecord: TypeAlias = (
    DnsNameRecord | PtrNameRecord | MdnsHostRecord | MdnsInstanceRecord
    | LlmnrNameRecord | NetbiosNameRecord | DhcpClientNameRecord
)

_ADAPTERS = {
    DnsNameRecord: adapt_dns_name,
    PtrNameRecord: adapt_ptr_name,
    MdnsHostRecord: adapt_mdns_host,
    MdnsInstanceRecord: adapt_mdns_instance,
    LlmnrNameRecord: adapt_llmnr_name,
    NetbiosNameRecord: adapt_netbios_name,
    DhcpClientNameRecord: adapt_dhcp_client_name,
}


class OfflineNamePipelineError(RuntimeError):
    """A safely identified stage of offline name orchestration failed."""

    def __init__(
        self,
        *,
        stage: str,
        record_index: int | None,
        input_category: str | None,
    ) -> None:
        if stage not in {"dispatch", "adapter", "ingestion", "persistence"}:
            raise ValueError("invalid offline name pipeline stage")
        super().__init__(f"offline name pipeline {stage} failed")
        self.stage = stage
        self.record_index = record_index
        self.input_category = input_category


def _adapt_records(records: Iterable[SupportedRecord]):
    try:
        iterator = iter(records)
    except Exception as exc:
        raise OfflineNamePipelineError(
            stage="dispatch", record_index=0, input_category=None,
        ) from exc

    evidence = []
    categories = []
    index = 0
    while True:
        try:
            record = next(iterator)
        except StopIteration:
            break
        except Exception as exc:
            raise OfflineNamePipelineError(
                stage="dispatch", record_index=index, input_category=None,
            ) from exc

        category = type(record).__name__
        adapter = _ADAPTERS.get(type(record))
        if adapter is None:
            cause = TypeError("unsupported offline name record type")
            raise OfflineNamePipelineError(
                stage="dispatch", record_index=index,
                input_category=category,
            ) from cause
        try:
            adapted = adapter(record)
        except Exception as exc:
            raise OfflineNamePipelineError(
                stage="adapter", record_index=index,
                input_category=category,
            ) from exc
        evidence.append(adapted)
        categories.append(category)
        index += 1
    return tuple(evidence), tuple(categories)


def adapt_offline_name_records(
    records: Iterable[SupportedRecord],
) -> tuple[OfflineNameEvidence, ...]:
    """Adapt exact supported record classes without ingestion or persistence."""
    evidence, _ = _adapt_records(records)
    return evidence


def prepare_offline_name_pipeline(
    records: Iterable[SupportedRecord],
    *,
    uuid_factory=uuid4,
) -> OfflineNameIngestionBatch:
    """Fully adapt and validate a batch without touching a database."""
    evidence, categories = _adapt_records(records)
    observations = []
    for index, (item, category) in enumerate(zip(evidence, categories)):
        try:
            observations.append(
                ingest_offline_name(item, uuid_factory=uuid_factory)
            )
        except Exception as exc:
            raise OfflineNamePipelineError(
                stage="ingestion", record_index=index,
                input_category=category,
            ) from exc
    return OfflineNameIngestionBatch(tuple(observations))


def run_offline_name_pipeline(
    records: Iterable[SupportedRecord],
    *,
    database: V4Database,
    repository: NameRepository,
    uuid_factory=uuid4,
    connection=None,
) -> OfflineNameIngestionBatch:
    """Prepare completely, then persist once through the frozen batch API.

    When ``connection`` is supplied, transaction ownership remains with the
    caller.  After a persistence failure the caller must roll back before
    committing if batch atomicity is required.
    """
    batch = prepare_offline_name_pipeline(records, uuid_factory=uuid_factory)
    try:
        persist_offline_names(
            batch, database=database, repository=repository,
            connection=connection,
        )
    except Exception as exc:
        raise OfflineNamePipelineError(
            stage="persistence", record_index=None, input_category=None,
        ) from exc
    return batch
