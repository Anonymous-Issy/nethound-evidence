"""Immutable factual observations of name assertions."""

from __future__ import annotations

import ipaddress
import unicodedata
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import StrEnum
from uuid import UUID, uuid4

from nethound_identity import InterfaceScope
from nethound_models import AssetRef, Confidence

from .normalization import normalize_name


class NameType(StrEnum):
    HOSTNAME = "hostname"
    FQDN = "fqdn"
    MDNS_HOST = "mdns_host"
    MDNS_INSTANCE = "mdns_instance"
    LLMNR_NAME = "llmnr_name"
    NETBIOS_NAME = "netbios_name"
    DHCP_CLIENT_NAME = "dhcp_client_name"
    PTR_NAME = "ptr_name"
    USER_LABEL = "user_label"


def _text(value: object, name: str, *, max_length: int | None = None) -> None:
    if not isinstance(value, str) or not value.strip():
        raise TypeError(f"{name} must be nonblank text")
    if value != value.strip():
        raise ValueError(f"{name} must be normalized without outer whitespace")
    if any(unicodedata.category(char) == "Cc" for char in value):
        raise ValueError(f"{name} must not contain control characters")
    if max_length is not None and len(value) > max_length:
        raise ValueError(f"{name} exceeds maximum length {max_length}")


def _utc(value: object, name: str) -> None:
    if not isinstance(value, datetime):
        raise TypeError(f"{name} must be a datetime")
    if value.tzinfo is None or value.utcoffset() != timedelta(0):
        raise ValueError(f"{name} must use UTC")


@dataclass(frozen=True, slots=True)
class NameProtocolContext:
    query_name: str | None = None
    answer_owner: str | None = None
    responder_ip: str | None = None
    record_type: str | None = None
    ttl_seconds: int | None = None
    netbios_suffix: int | None = None

    def __post_init__(self) -> None:
        for field_name in ("query_name", "answer_owner", "record_type"):
            value = getattr(self, field_name)
            if value is not None:
                _text(value, field_name, max_length=1024)
        if self.responder_ip is not None:
            if not isinstance(self.responder_ip, str):
                raise TypeError("responder_ip must be canonical IP text")
            try:
                canonical = str(ipaddress.ip_address(self.responder_ip))
            except ValueError as exc:
                raise ValueError("responder_ip must be a valid IP address") from exc
            if self.responder_ip != canonical:
                raise ValueError("responder_ip must use canonical textual form")
        for name, value, maximum in (
            ("ttl_seconds", self.ttl_seconds, 4_294_967_295),
            ("netbios_suffix", self.netbios_suffix, 255),
        ):
            if value is not None:
                if isinstance(value, bool) or not isinstance(value, int):
                    raise TypeError(f"{name} must be an integer")
                if not 0 <= value <= maximum:
                    raise ValueError(f"{name} must be between 0 and {maximum}")


@dataclass(frozen=True, slots=True)
class NameObservation:
    session_id: UUID
    asset_id: UUID
    asset: AssetRef
    name_type: NameType
    name: str | None
    normalized_name: str | None
    source: str
    interface: str | None
    interface_scope: InterfaceScope
    observed_at: datetime
    reliability: Confidence
    success: bool
    error_type: str | None = None
    error_message: str | None = None
    expires_at: datetime | None = None
    protocol_context: NameProtocolContext | None = None
    raw_reference: str | None = None
    derived_from_observation_ids: tuple[UUID, ...] = ()
    observation_id: UUID = field(default_factory=uuid4)

    def __post_init__(self) -> None:
        for name, value in (
            ("observation_id", self.observation_id),
            ("session_id", self.session_id),
            ("asset_id", self.asset_id),
        ):
            if not isinstance(value, UUID):
                raise TypeError(f"{name} must be a UUID")
        if not isinstance(self.asset, AssetRef):
            raise TypeError("asset must be an AssetRef")
        if not isinstance(self.name_type, NameType):
            raise TypeError("name_type must be a NameType")
        if not isinstance(self.interface_scope, InterfaceScope):
            raise TypeError("interface_scope must be an InterfaceScope")
        if not isinstance(self.reliability, Confidence):
            raise TypeError("reliability must be a Confidence")
        if not isinstance(self.success, bool):
            raise TypeError("success must be bool")
        _text(self.source, "source", max_length=512)
        if self.interface is not None:
            _text(self.interface, "interface", max_length=256)
        _utc(self.observed_at, "observed_at")
        if self.expires_at is not None:
            _utc(self.expires_at, "expires_at")
            if self.expires_at < self.observed_at:
                raise ValueError("expires_at cannot precede observed_at")
        if self.protocol_context is not None and not isinstance(
            self.protocol_context, NameProtocolContext
        ):
            raise TypeError("protocol_context must be NameProtocolContext")
        if self.raw_reference is not None:
            _text(self.raw_reference, "raw_reference", max_length=2048)

        if self.success:
            if self.name is None or self.normalized_name is None:
                raise ValueError("successful name observation requires name values")
            expected = normalize_name(self.name_type, self.name)
            if self.normalized_name != expected:
                raise ValueError("normalized_name does not match deterministic normalization")
            if self.error_type is not None or self.error_message is not None:
                raise ValueError("successful observation cannot contain error information")
        else:
            if self.name is not None or self.normalized_name is not None:
                raise ValueError("failed observation cannot contain a factual name")
            _text(self.error_type, "error_type", max_length=128)
            _text(self.error_message, "error_message", max_length=2048)

        context = self.protocol_context
        if context and context.ttl_seconds is not None:
            expected_expiry = self.observed_at + timedelta(seconds=context.ttl_seconds)
            if self.expires_at != expected_expiry:
                raise ValueError("expires_at must equal observed_at plus ttl_seconds")
        if self.success and self.name_type is NameType.PTR_NAME:
            if (
                not context or context.record_type is None
                or context.record_type.casefold() != "ptr"
            ):
                raise ValueError("PTR name requires PTR protocol context")
            if context.query_name is None or context.answer_owner is None:
                raise ValueError("PTR name requires query and answer-owner context")
        if self.success and self.name_type is NameType.NETBIOS_NAME:
            if not context or context.netbios_suffix is None:
                raise ValueError("NetBIOS name requires a suffix in protocol context")
        if self.success and self.name_type is NameType.DHCP_CLIENT_NAME:
            allowed = {"dhcp_option_12", "dhcp_option_81"}
            if (
                not context or context.record_type is None
                or context.record_type.casefold() not in allowed
            ):
                raise ValueError("DHCP client name requires Option 12 or Option 81 context")
        if self.name_type is NameType.USER_LABEL and context is not None:
            raise ValueError("user labels cannot contain network protocol context")

        try:
            lineage = tuple(sorted(set(self.derived_from_observation_ids), key=str))
        except TypeError as exc:
            raise TypeError("derived_from_observation_ids must be iterable UUIDs") from exc
        if not all(isinstance(item, UUID) for item in lineage):
            raise TypeError("derived_from_observation_ids must contain UUIDs")
        object.__setattr__(self, "derived_from_observation_ids", lineage)
