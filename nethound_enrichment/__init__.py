"""Offline, provenance-preserving identity enrichment."""

from .oui_enricher import (
    OuiEnrichmentBatch,
    OuiEnrichmentOutcome,
    OuiEnricher,
    OuiPersistenceError,
    persist_oui_enrichment,
)
from .oui_models import (
    OuiLookupResult,
    OuiLookupStatus,
    OuiPrefixRecord,
    OuiRegistryError,
    OuiRegistryMetadata,
)
from .oui_registry import CsvOuiRegistry, OuiRegistryProvider

__all__ = [
    "CsvOuiRegistry",
    "OuiEnrichmentBatch",
    "OuiEnrichmentOutcome",
    "OuiEnricher",
    "OuiLookupResult",
    "OuiLookupStatus",
    "OuiPersistenceError",
    "OuiPrefixRecord",
    "OuiRegistryError",
    "OuiRegistryMetadata",
    "OuiRegistryProvider",
    "persist_oui_enrichment",
]
