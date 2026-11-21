"""Immutable factual ARP and discovery result models."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum
from uuid import UUID

from nethound_identity import classify_mac, MacAddressClass
from nethound_models import ScanStatus


class CollectionStatus(StrEnum):
    SUCCESS = "success"
    PARTIAL = "partial"
    ERROR = "error"


class DiscoveryErrorType(StrEnum):
    AUTHORIZATION_REQUIRED = "authorization_required"
    INVALID_TARGET = "invalid_target"
    INVALID_INTERFACE = "invalid_interface"
    PERMISSION_DENIED = "permission_denied"
    TRANSPORT_ERROR = "transport_error"
    MALFORMED_REPLY = "malformed_reply"
    UNEXPECTED_ERROR = "unexpected_error"
    PERSISTENCE_ERROR = "persistence_error"
    SESSION_FINALIZATION_ERROR = "session_finalization_error"


@dataclass(frozen=True, slots=True)
class DiscoveryError:
    error_type: DiscoveryErrorType
    message: str
    reply_index: int | None = None
    exception_type: str | None = None


@dataclass(frozen=True, slots=True)
class RawArpReply:
    ip_address: str
    mac_address: str


@dataclass(frozen=True, slots=True)
class ArpReply:
    ip_address: str
    mac_address: str
    observed_ip_address: str
    observed_mac_address: str
    observed_at: datetime

    def __post_init__(self):
        if not isinstance(self.ip_address, str):
            raise TypeError("ip_address must be canonical IPv4 text")
        try:
            address = ipaddress.ip_address(self.ip_address)
        except ValueError as exc:
            raise ValueError("invalid ARP IPv4 address") from exc
        if not isinstance(address, ipaddress.IPv4Address):
            raise ValueError("ARP replies require IPv4 addresses")
        if str(address) != self.ip_address:
            raise ValueError("ip_address must use canonical IPv4 text")
        if not isinstance(self.mac_address, str):
            raise TypeError("mac_address must be canonical text")
        classification = classify_mac(self.mac_address)
        if classification.classification not in {
            MacAddressClass.GLOBALLY_ADMINISTERED_UNICAST,
            MacAddressClass.LOCALLY_ADMINISTERED_RANDOMIZED,
        }:
            raise ValueError("ARP sender MAC must be a valid unicast address")
        if classification.normalized_value != self.mac_address or "-" in self.mac_address:
            raise ValueError("mac_address must be canonical lowercase colon-delimited text")
        for name, value in (
            ("observed_ip_address", self.observed_ip_address),
            ("observed_mac_address", self.observed_mac_address),
        ):
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{name} must be nonblank text")
        if not isinstance(self.observed_at, datetime):
            raise TypeError("observed_at must be a datetime")
        if self.observed_at.tzinfo is None or self.observed_at.utcoffset() != timedelta(0):
            raise ValueError("observed_at must use UTC")


@dataclass(frozen=True, slots=True)
class ArpCollectionResult:
    status: CollectionStatus
    target: str
    interface: str | None
    replies: tuple[ArpReply, ...]
    errors: tuple[DiscoveryError, ...]
    started_at: datetime
    completed_at: datetime

    def __post_init__(self):
        if not isinstance(self.status, CollectionStatus):
            raise TypeError("status must be a CollectionStatus")
        if not isinstance(self.replies, tuple) or not all(
            isinstance(item, ArpReply) for item in self.replies
        ):
            raise TypeError("replies must be a tuple of ArpReply values")
        if not isinstance(self.errors, tuple) or not all(
            isinstance(item, DiscoveryError) for item in self.errors
        ):
            raise TypeError("errors must be a tuple of DiscoveryError values")
        for name, value in (("started_at", self.started_at),
                            ("completed_at", self.completed_at)):
            if not isinstance(value, datetime):
                raise TypeError(f"{name} must be a datetime")
            if value.tzinfo is None or value.utcoffset() != timedelta(0):
                raise ValueError(f"{name} must use UTC")
        if self.completed_at < self.started_at:
            raise ValueError("completed_at cannot precede started_at")
        if self.status is CollectionStatus.SUCCESS and self.errors:
            raise ValueError("successful collection cannot contain errors")
        if self.status is CollectionStatus.PARTIAL and (not self.replies or not self.errors):
            raise ValueError("partial collection requires replies and errors")
        if self.status is CollectionStatus.ERROR and (self.replies or not self.errors):
            raise ValueError("failed collection requires errors and no replies")


@dataclass(frozen=True, slots=True)
class DiscoveryRunResult:
    session_id: UUID | None
    status: ScanStatus | None
    discovered_asset_ids: tuple[UUID, ...]
    arp_observation_ids: tuple[UUID, ...]
    identifier_observation_ids: tuple[UUID, ...]
    errors: tuple[DiscoveryError, ...]

    def __post_init__(self):
        id_fields = (
            ("discovered_asset_ids", self.discovered_asset_ids),
            ("arp_observation_ids", self.arp_observation_ids),
            ("identifier_observation_ids", self.identifier_observation_ids),
        )
        for name, values in id_fields:
            if not isinstance(values, tuple) or not all(
                isinstance(value, UUID) for value in values
            ):
                raise TypeError(f"{name} must be a tuple of UUID values")
        if not isinstance(self.errors, tuple) or not all(
            isinstance(error, DiscoveryError) for error in self.errors
        ):
            raise TypeError("errors must be a tuple of DiscoveryError values")

        if self.session_id is None:
            if self.status is not None:
                raise ValueError("a run without a session cannot have a status")
            if any(values for _, values in id_fields):
                raise ValueError("a run without a session cannot contain persisted IDs")
            return

        if not isinstance(self.session_id, UUID):
            raise TypeError("session_id must be a UUID or None")
        if not isinstance(self.status, ScanStatus):
            raise TypeError("a run with a session must have a ScanStatus")
