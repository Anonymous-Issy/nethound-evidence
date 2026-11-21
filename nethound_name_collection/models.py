"""Immutable contracts for zero-network semantic DNS/PTR collection."""

from __future__ import annotations

import ipaddress
import math
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum
from typing import Protocol, TypeAlias
from uuid import UUID

from nethound_models import AssetRef, Confidence
from nethound_name_adapters import DnsNameRecord, PtrNameRecord
from nethound_names import NameType


def _utc(value, field):
    if not isinstance(value, datetime):
        raise TypeError(f"{field} must be a datetime")
    if value.tzinfo is None or value.utcoffset() != timedelta(0):
        raise ValueError(f"{field} must use UTC")


def _text(value, field):
    if not isinstance(value, str) or not value.strip() or value != value.strip():
        raise ValueError(f"{field} must be normalized nonblank text")


def _uuid(value, field):
    if not isinstance(value, UUID):
        raise TypeError(f"{field} must be a UUID")


class NameCollectionCapability(StrEnum):
    DNS_UNICAST = "dns_unicast"
    PTR_UNICAST = "ptr_unicast"


class DnsQueryType(StrEnum):
    A = "A"
    AAAA = "AAAA"
    CNAME = "CNAME"
    PTR = "PTR"


@dataclass(frozen=True, slots=True)
class ResolverEndpoint:
    ip_address: str
    port: int = 53

    def __post_init__(self):
        if not isinstance(self.ip_address, str):
            raise TypeError("ip_address must be canonical IP text")
        try:
            address = ipaddress.ip_address(self.ip_address)
        except ValueError as exc:
            raise ValueError("invalid resolver IP address") from exc
        if str(address) != self.ip_address:
            raise ValueError("resolver IP address must use canonical text")
        if isinstance(self.port, bool) or not isinstance(self.port, int):
            raise TypeError("port must be an integer")
        if not 1 <= self.port <= 65535:
            raise ValueError("port must be in 1..65535")


@dataclass(frozen=True, slots=True)
class SelectedCollectionInterface:
    interface: str
    local_address: str

    def __post_init__(self):
        _text(self.interface, "interface")
        if not isinstance(self.local_address, str):
            raise TypeError("local_address must be canonical IP text")
        try:
            address = ipaddress.ip_address(self.local_address)
        except ValueError as exc:
            raise ValueError("invalid local address") from exc
        if str(address) != self.local_address:
            raise ValueError("local_address must use canonical text")


@dataclass(frozen=True, slots=True)
class AuthorizedNameQuery:
    query_name: str
    query_type: DnsQueryType

    def __post_init__(self):
        _text(self.query_name, "query_name")
        if not isinstance(self.query_type, DnsQueryType):
            raise TypeError("query_type must be a DnsQueryType")


@dataclass(frozen=True, slots=True)
class NameCollectionSubject:
    session_id: UUID
    asset_id: UUID
    asset: AssetRef
    reliability: Confidence
    derived_from_observation_ids: tuple[UUID, ...] = ()
    observation_id: UUID | None = None

    def __post_init__(self):
        _uuid(self.session_id, "session_id")
        _uuid(self.asset_id, "asset_id")
        if not isinstance(self.asset, AssetRef):
            raise TypeError("asset must be an AssetRef")
        if not isinstance(self.reliability, Confidence):
            raise TypeError("reliability must be Confidence")
        if not isinstance(self.derived_from_observation_ids, tuple) or not all(
            isinstance(item, UUID) for item in self.derived_from_observation_ids
        ):
            raise TypeError("lineage must be a tuple of UUID values")
        if self.observation_id is not None:
            _uuid(self.observation_id, "observation_id")


@dataclass(frozen=True, slots=True)
class DnsCollectionWorkItem:
    subject: NameCollectionSubject
    query_name: str
    query_type: DnsQueryType
    name_type: NameType

    def __post_init__(self):
        if not isinstance(self.subject, NameCollectionSubject):
            raise TypeError("subject must be NameCollectionSubject")
        _text(self.query_name, "query_name")
        if self.query_type not in {DnsQueryType.A, DnsQueryType.AAAA, DnsQueryType.CNAME}:
            raise ValueError("DNS work supports A, AAAA, or CNAME")
        if self.name_type not in {NameType.HOSTNAME, NameType.FQDN}:
            raise ValueError("DNS work name_type must be HOSTNAME or FQDN")


@dataclass(frozen=True, slots=True)
class PtrCollectionWorkItem:
    subject: NameCollectionSubject
    query_name: str

    def __post_init__(self):
        if not isinstance(self.subject, NameCollectionSubject):
            raise TypeError("subject must be NameCollectionSubject")
        _text(self.query_name, "query_name")


CollectionWorkItem: TypeAlias = DnsCollectionWorkItem | PtrCollectionWorkItem


@dataclass(frozen=True, slots=True)
class NameCollectionLimits:
    max_queries_per_run: int = 32
    max_queries_per_second: float = 2.0
    retries: int = 0
    response_timeout_seconds: float = 2.0
    max_run_duration_seconds: float = 30.0
    max_records_per_response: int = 32
    max_records_per_run: int = 128

    def __post_init__(self):
        for field, value, low, high in (
            ("max_queries_per_run", self.max_queries_per_run, 1, 32),
            ("retries", self.retries, 0, 1),
            ("max_records_per_response", self.max_records_per_response, 1, 32),
            ("max_records_per_run", self.max_records_per_run, 1, 128),
        ):
            if isinstance(value, bool) or not isinstance(value, int):
                raise TypeError(f"{field} must be an integer")
            if not low <= value <= high:
                raise ValueError(f"{field} is outside its allowed bounds")
        for field, value, high in (
            ("max_queries_per_second", self.max_queries_per_second, 2.0),
            ("response_timeout_seconds", self.response_timeout_seconds, 2.0),
            ("max_run_duration_seconds", self.max_run_duration_seconds, 30.0),
        ):
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise TypeError(f"{field} must be numeric")
            if not math.isfinite(value) or value <= 0 or value > high:
                raise ValueError(f"{field} is outside its allowed bounds")


@dataclass(frozen=True, slots=True)
class NameCollectionAuthorization:
    authorization_id: UUID
    granted_at: datetime
    expires_at: datetime
    session_id: UUID
    allowed_capabilities: frozenset[NameCollectionCapability]
    allowed_interfaces: tuple[SelectedCollectionInterface, ...]
    allowed_resolvers: tuple[ResolverEndpoint, ...]
    allowed_queries: tuple[AuthorizedNameQuery, ...]
    allowed_asset_ids: frozenset[UUID]
    rationale: str

    def __post_init__(self):
        _uuid(self.authorization_id, "authorization_id")
        _uuid(self.session_id, "session_id")
        _utc(self.granted_at, "granted_at")
        _utc(self.expires_at, "expires_at")
        if self.expires_at <= self.granted_at:
            raise ValueError("expires_at must follow granted_at")
        if not isinstance(self.allowed_capabilities, frozenset) or not all(
            isinstance(item, NameCollectionCapability) for item in self.allowed_capabilities
        ):
            raise TypeError("allowed_capabilities must be a typed frozenset")
        for field, values, expected in (
            ("allowed_interfaces", self.allowed_interfaces, SelectedCollectionInterface),
            ("allowed_resolvers", self.allowed_resolvers, ResolverEndpoint),
            ("allowed_queries", self.allowed_queries, AuthorizedNameQuery),
        ):
            if not isinstance(values, tuple) or not all(isinstance(x, expected) for x in values):
                raise TypeError(f"{field} must be a typed tuple")
        if not isinstance(self.allowed_asset_ids, frozenset) or not all(
            isinstance(item, UUID) for item in self.allowed_asset_ids
        ):
            raise TypeError("allowed_asset_ids must be a UUID frozenset")
        _text(self.rationale, "rationale")


@dataclass(frozen=True, slots=True)
class NameCollectionPlan:
    resolver: ResolverEndpoint
    selected_interface: SelectedCollectionInterface
    work_items: tuple[CollectionWorkItem, ...]
    limits: NameCollectionLimits = NameCollectionLimits()

    def __post_init__(self):
        if not isinstance(self.resolver, ResolverEndpoint):
            raise TypeError("resolver must be ResolverEndpoint")
        if not isinstance(self.selected_interface, SelectedCollectionInterface):
            raise TypeError("selected_interface must be SelectedCollectionInterface")
        if not isinstance(self.work_items, tuple) or not all(
            type(item) in {DnsCollectionWorkItem, PtrCollectionWorkItem}
            for item in self.work_items
        ):
            raise TypeError("work_items must contain exact DNS/PTR work types")
        if not isinstance(self.limits, NameCollectionLimits):
            raise TypeError("limits must be NameCollectionLimits")


@dataclass(frozen=True, slots=True)
class DnsPtrSemanticRequest:
    request_id: UUID
    resolver: ResolverEndpoint
    selected_interface: SelectedCollectionInterface
    query_name: str
    query_type: DnsQueryType

    def __post_init__(self):
        _uuid(self.request_id, "request_id")
        if not isinstance(self.resolver, ResolverEndpoint):
            raise TypeError("resolver must be ResolverEndpoint")
        if not isinstance(self.selected_interface, SelectedCollectionInterface):
            raise TypeError("selected_interface must be SelectedCollectionInterface")
        _text(self.query_name, "query_name")
        if not isinstance(self.query_type, DnsQueryType):
            raise TypeError("query_type must be DnsQueryType")


@dataclass(frozen=True, slots=True)
class DnsSemanticAnswer:
    name: str
    answer_owner: str
    record_type: DnsQueryType
    responder_ip: str
    ttl_seconds: int

    def __post_init__(self):
        _text(self.name, "name")
        _text(self.answer_owner, "answer_owner")
        if self.record_type not in {DnsQueryType.A, DnsQueryType.AAAA, DnsQueryType.CNAME}:
            raise ValueError("invalid DNS answer record type")
        ResolverEndpoint(self.responder_ip)
        if isinstance(self.ttl_seconds, bool) or not isinstance(self.ttl_seconds, int):
            raise TypeError("ttl_seconds must be an integer")
        if not 0 <= self.ttl_seconds <= 0xFFFFFFFF:
            raise ValueError("ttl_seconds is outside bounds")


@dataclass(frozen=True, slots=True)
class PtrSemanticAnswer:
    name: str
    answer_owner: str
    responder_ip: str
    ttl_seconds: int

    def __post_init__(self):
        _text(self.name, "name")
        _text(self.answer_owner, "answer_owner")
        ResolverEndpoint(self.responder_ip)
        if isinstance(self.ttl_seconds, bool) or not isinstance(self.ttl_seconds, int):
            raise TypeError("ttl_seconds must be an integer")
        if not 0 <= self.ttl_seconds <= 0xFFFFFFFF:
            raise ValueError("ttl_seconds is outside bounds")


SemanticAnswer: TypeAlias = DnsSemanticAnswer | PtrSemanticAnswer


class SemanticResponseOutcome(StrEnum):
    POSITIVE = "positive"
    NXDOMAIN = "nxdomain"
    NODATA = "nodata"


@dataclass(frozen=True, slots=True)
class DnsPtrSemanticResponse:
    request_id: UUID
    query_name: str
    query_type: DnsQueryType
    responder: ResolverEndpoint
    selected_interface: SelectedCollectionInterface
    received_at: datetime
    outcome: SemanticResponseOutcome
    answers: tuple[SemanticAnswer, ...] = ()

    def __post_init__(self):
        _uuid(self.request_id, "request_id")
        _text(self.query_name, "query_name")
        if not isinstance(self.query_type, DnsQueryType):
            raise TypeError("query_type must be DnsQueryType")
        if not isinstance(self.responder, ResolverEndpoint):
            raise TypeError("responder must be ResolverEndpoint")
        if not isinstance(self.selected_interface, SelectedCollectionInterface):
            raise TypeError("selected_interface must be SelectedCollectionInterface")
        _utc(self.received_at, "received_at")
        if not isinstance(self.outcome, SemanticResponseOutcome):
            raise TypeError("outcome must be SemanticResponseOutcome")
        if not isinstance(self.answers, tuple) or not all(
            type(item) in {DnsSemanticAnswer, PtrSemanticAnswer} for item in self.answers
        ):
            raise TypeError("answers must be exact semantic answer types")
        if self.outcome is SemanticResponseOutcome.POSITIVE and not self.answers:
            raise ValueError("positive response requires answers")
        if self.outcome is not SemanticResponseOutcome.POSITIVE and self.answers:
            raise ValueError("negative response cannot contain answers")


class NameCollectionStatus(StrEnum):
    COMPLETED = "completed"
    PARTIAL = "partial"
    CANCELLED = "cancelled"
    FAILED = "failed"


@dataclass(frozen=True, slots=True)
class NameCollectionError:
    category: str
    operation_index: int | None
    exception_type: str | None = None

    def __post_init__(self):
        _text(self.category, "category")
        if self.operation_index is not None and (
            isinstance(self.operation_index, bool) or not isinstance(self.operation_index, int)
            or self.operation_index < 0
        ):
            raise ValueError("operation_index must be a non-negative integer or None")
        if self.exception_type is not None:
            _text(self.exception_type, "exception_type")


@dataclass(frozen=True, slots=True)
class NameCollectionResult:
    status: NameCollectionStatus
    records: tuple[DnsNameRecord | PtrNameRecord, ...]
    errors: tuple[NameCollectionError, ...]
    started_at: datetime
    completed_at: datetime
    sent_queries: int
    received_messages: int
    ignored_messages: int
    cancelled: bool

    def __post_init__(self):
        if not isinstance(self.status, NameCollectionStatus):
            raise TypeError("status must be NameCollectionStatus")
        if not isinstance(self.records, tuple) or not all(
            type(item) in {DnsNameRecord, PtrNameRecord} for item in self.records
        ):
            raise TypeError("records must contain exact DNS/PTR record types")
        if not isinstance(self.errors, tuple) or not all(
            isinstance(item, NameCollectionError) for item in self.errors
        ):
            raise TypeError("errors must contain NameCollectionError values")
        _utc(self.started_at, "started_at")
        _utc(self.completed_at, "completed_at")
        if self.completed_at < self.started_at:
            raise ValueError("completed_at cannot precede started_at")
        for field in ("sent_queries", "received_messages", "ignored_messages"):
            value = getattr(self, field)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ValueError(f"{field} must be a non-negative integer")
        if not isinstance(self.cancelled, bool):
            raise TypeError("cancelled must be bool")
        if (self.status is NameCollectionStatus.CANCELLED) != self.cancelled:
            raise ValueError("cancelled status and flag must agree")
        if self.status is NameCollectionStatus.COMPLETED and self.errors:
            raise ValueError("completed collection cannot contain errors")
        if self.status is NameCollectionStatus.PARTIAL and (
            not self.records or not self.errors
        ):
            raise ValueError("partial collection requires records and errors")
        if self.status is NameCollectionStatus.FAILED and (
            self.records or not self.errors
        ):
            raise ValueError("failed collection requires errors and no records")


class DnsPtrSemanticTransport(Protocol):
    def exchange(
        self, request: DnsPtrSemanticRequest, *, timeout_seconds: float,
    ) -> DnsPtrSemanticResponse: ...


class CancellationCheck(Protocol):
    def __call__(self) -> bool: ...


class NameCollectionAuthorizationError(PermissionError):
    pass


class NameCollectionPreflightError(ValueError):
    pass
