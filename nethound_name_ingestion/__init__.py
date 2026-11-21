"""Public API for typed offline name ingestion."""

from .ingestion import (
    ingest_offline_name,
    ingest_offline_names,
    persist_offline_names,
)
from .models import (
    OfflineNameEvidence,
    OfflineNameIngestionBatch,
    OfflineNameIngestionError,
    OfflineNamePersistenceError,
)

__all__ = [
    "OfflineNameEvidence",
    "OfflineNameIngestionBatch",
    "OfflineNameIngestionError",
    "OfflineNamePersistenceError",
    "ingest_offline_name",
    "ingest_offline_names",
    "persist_offline_names",
]
