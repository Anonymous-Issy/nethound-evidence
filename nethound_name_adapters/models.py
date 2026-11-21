"""Typed semantic records for deterministic offline name adapters."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from uuid import UUID

from nethound_identity import InterfaceScope
from nethound_models import AssetRef, Confidence
from nethound_names import NameType


@dataclass(frozen=True, slots=True)
class OfflineNameAttribution:
    session_id: UUID
    asset_id: UUID
    asset: AssetRef
    source: str
    observed_at: datetime
    reliability: Confidence
    interface: str | None = None
    interface_scope: InterfaceScope = InterfaceScope.COLLECTION_INTERFACE
    raw_reference: str | None = None
    derived_from_observation_ids: tuple[UUID, ...] = ()
    observation_id: UUID | None = None


@dataclass(frozen=True, slots=True)
class DnsNameRecord:
    attribution: OfflineNameAttribution
    name_type: NameType
    name: str | None
    query_name: str | None
    answer_owner: str | None
    record_type: str | None
    responder_ip: str | None
    ttl_seconds: int | None
    success: bool
    error_type: str | None = None
    error_message: str | None = None


@dataclass(frozen=True, slots=True)
class PtrNameRecord:
    attribution: OfflineNameAttribution
    name: str | None
    query_name: str | None
    answer_owner: str | None
    responder_ip: str | None
    ttl_seconds: int | None
    success: bool
    error_type: str | None = None
    error_message: str | None = None


@dataclass(frozen=True, slots=True)
class MdnsHostRecord:
    attribution: OfflineNameAttribution
    name: str | None
    query_name: str | None
    answer_owner: str | None
    record_type: str | None
    responder_ip: str | None
    ttl_seconds: int | None
    success: bool
    error_type: str | None = None
    error_message: str | None = None


@dataclass(frozen=True, slots=True)
class MdnsInstanceRecord:
    attribution: OfflineNameAttribution
    name: str | None
    query_name: str | None
    answer_owner: str | None
    responder_ip: str | None
    ttl_seconds: int | None
    success: bool
    error_type: str | None = None
    error_message: str | None = None


@dataclass(frozen=True, slots=True)
class LlmnrNameRecord:
    attribution: OfflineNameAttribution
    name: str | None
    query_name: str | None
    answer_owner: str | None
    record_type: str | None
    responder_ip: str | None
    ttl_seconds: int | None
    success: bool
    error_type: str | None = None
    error_message: str | None = None


@dataclass(frozen=True, slots=True)
class NetbiosNameRecord:
    attribution: OfflineNameAttribution
    name: str | None
    suffix: int | None
    responder_ip: str | None
    success: bool
    error_type: str | None = None
    error_message: str | None = None


class DhcpNameOption(Enum):
    OPTION_12 = 12
    OPTION_81 = 81


@dataclass(frozen=True, slots=True)
class DhcpClientNameRecord:
    attribution: OfflineNameAttribution
    name: str | None
    option: DhcpNameOption | None
    success: bool
    error_type: str | None = None
    error_message: str | None = None


class OfflineNameAdapterError(ValueError):
    """A typed protocol record violates the offline adapter contract."""

    def __init__(self, protocol: str, message: str, *, field_category=None):
        super().__init__(message)
        self.protocol = protocol
        self.field_category = field_category


class UnsupportedNameRecordError(OfflineNameAdapterError):
    """A typed record uses a protocol feature outside Phase 6B.4."""
