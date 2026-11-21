"""Pure target validation and explicit active-discovery authorization."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum
from uuid import UUID

from .arp_models import DiscoveryError, DiscoveryErrorType


class ActiveDiscoveryCapability(StrEnum):
    ARP = "arp"
    ICMP = "icmp"
    TCP_CONNECT = "tcp_connect"
    SYN = "syn"


@dataclass(frozen=True, slots=True)
class ActiveDiscoveryAuthorization:
    authorization_id: UUID
    granted_at: datetime
    capabilities: frozenset[ActiveDiscoveryCapability]
    allowed_ipv4_networks: tuple[ipaddress.IPv4Network, ...]
    rationale: str

    def __post_init__(self):
        if not isinstance(self.authorization_id, UUID):
            raise TypeError("authorization_id must be a UUID")
        if not isinstance(self.granted_at, datetime):
            raise TypeError("granted_at must be a datetime")
        if self.granted_at.tzinfo is None or self.granted_at.utcoffset() != timedelta(0):
            raise ValueError("granted_at must use UTC")
        if not isinstance(self.capabilities, frozenset) or not all(
            isinstance(item, ActiveDiscoveryCapability) for item in self.capabilities
        ):
            raise TypeError("capabilities must contain ActiveDiscoveryCapability values")
        if not isinstance(self.rationale, str) or not self.rationale.strip():
            raise ValueError("authorization rationale must be nonblank")
        if not isinstance(self.allowed_ipv4_networks, tuple) or not all(
            isinstance(item, ipaddress.IPv4Network)
            for item in self.allowed_ipv4_networks
        ):
            raise TypeError("allowed targets must be IPv4Network values")

    def allows(self, capability, target):
        return capability in self.capabilities and any(
            target.subnet_of(allowed) for allowed in self.allowed_ipv4_networks
        )


@dataclass(frozen=True, slots=True)
class ArpPreflight:
    requested_target: str
    target: ipaddress.IPv4Network | None
    interface: str | None
    error: DiscoveryError | None

    @property
    def accepted(self):
        return self.error is None


def preflight_arp(target: str, interface, authorization: ActiveDiscoveryAuthorization) -> ArpPreflight:
    if interface is not None and (
        not isinstance(interface, str) or not interface.strip()
    ):
        return ArpPreflight(target, None, None, DiscoveryError(
            DiscoveryErrorType.INVALID_INTERFACE,
            "interface must be None or nonblank text",
        ))
    normalized_interface = interface.strip() if interface is not None else None
    try:
        network = ipaddress.ip_network(target, strict=True)
    except (TypeError, ValueError) as exc:
        return ArpPreflight(target, None, normalized_interface, DiscoveryError(
            DiscoveryErrorType.INVALID_TARGET, str(exc), exception_type=type(exc).__name__
        ))
    if not isinstance(network, ipaddress.IPv4Network):
        return ArpPreflight(target, None, normalized_interface, DiscoveryError(
            DiscoveryErrorType.INVALID_TARGET, "ARP discovery supports IPv4 networks only"
        ))
    if not isinstance(authorization, ActiveDiscoveryAuthorization):
        return ArpPreflight(target, network, normalized_interface, DiscoveryError(
            DiscoveryErrorType.AUTHORIZATION_REQUIRED,
            "a valid active-discovery authorization object is required",
        ))
    if not authorization.allows(ActiveDiscoveryCapability.ARP, network):
        return ArpPreflight(target, network, normalized_interface, DiscoveryError(
            DiscoveryErrorType.AUTHORIZATION_REQUIRED,
            "ARP capability and explicit target scope are required",
        ))
    return ArpPreflight(target, network, normalized_interface, None)
