"""Optional live Scapy adapter for the Phase 5 ARP transport boundary.

Scapy is deliberately imported only when an authorized exchange begins.
"""

from __future__ import annotations

import ipaddress
import math
from collections import Counter
from dataclasses import dataclass
from dataclasses import field
from enum import StrEnum
from itertools import islice
from typing import Iterable

from .arp_models import RawArpReply
from .arp_transport import ArpTransportError
from .authorization import ActiveDiscoveryAuthorization, ActiveDiscoveryCapability


_MAX_ARP_HOST_TARGETS = 256


def _load_scapy():
    """Load the optional live backend at the last responsible moment."""
    from scapy.all import ARP, Dot1AD, Dot1Q, Ether, conf, srp
    from scapy.interfaces import resolve_iface
    from scapy.sessions import DefaultSession

    return Ether, ARP, Dot1Q, Dot1AD, DefaultSession, conf, resolve_iface, srp


class _VlanDecisionReason(StrEnum):
    NORMALIZED = "normalized"
    NOT_ETHERNET = "not_ethernet"
    NO_VLAN = "no_vlan"
    UNSUPPORTED_INTERMEDIATE_LAYER = "unsupported_intermediate_layer"
    NO_ARP = "no_arp"
    WRONG_ARP_OPCODE = "wrong_arp_opcode"
    MALFORMED_SENDER_IP = "malformed_sender_ip"
    SENDER_IP_OUTSIDE_TARGET = "sender_ip_outside_target"
    PROTOCOL_DESTINATION_MISMATCH = "protocol_destination_mismatch"
    ARP_HARDWARE_DESTINATION_MISMATCH = "arp_hardware_destination_mismatch"
    ETHERNET_DESTINATION_MISMATCH = "ethernet_destination_mismatch"
    SESSION_PROCESSING_EXCEPTION = "session_processing_exception"


@dataclass(slots=True)
class _ExchangeDiagnostics:
    counts: Counter = field(default_factory=Counter)
    exception: Exception | None = None

    def record(self, reason):
        self.counts[reason] += 1

    def snapshot(self):
        return _ExchangeDiagnosticsSnapshot(
            tuple(sorted(
                ((reason.value, count) for reason, count in self.counts.items()),
                key=lambda item: item[0],
            )),
            type(self.exception).__name__ if self.exception else None,
            str(self.exception) if self.exception else None,
        )


@dataclass(frozen=True, slots=True)
class _ExchangeDiagnosticsSnapshot:
    counts: tuple[tuple[str, int], ...]
    exception_type: str | None
    exception_message: str | None


def _usable_ip(value):
    try:
        address = ipaddress.ip_address(value)
    except (TypeError, ValueError):
        return None
    return address if isinstance(address, ipaddress.IPv4Address) else None


def _usable_mac(value):
    if not isinstance(value, str):
        return None
    normalized = value.strip().lower().replace("-", ":")
    if normalized in {"", "00:00:00:00:00:00"}:
        return None
    parts = normalized.split(":")
    if len(parts) != 6 or any(
        len(part) != 2 or any(char not in "0123456789abcdef" for char in part)
        for part in parts
    ):
        return None
    return normalized


def _source_mac(value):
    normalized = _usable_mac(value)
    if normalized is None or int(normalized.split(":")[0], 16) & 1:
        return None
    return normalized


def _interface_matches(left, right):
    if left is right or left == right:
        return True
    left_values = {
        str(value).casefold() for value in (
            getattr(left, "name", None), getattr(left, "network_name", None),
            getattr(left, "description", None), left,
        ) if value not in (None, "")
    }
    right_values = {
        str(value).casefold() for value in (
            getattr(right, "name", None), getattr(right, "network_name", None),
            getattr(right, "description", None), right,
        ) if value not in (None, "")
    }
    return bool(left_values & right_values)


def _resolve_request_source(target, interface, conf, resolve_iface):
    destination = str(target.network_address)
    try:
        if interface is None:
            route_interface, source_ip, _gateway = conf.route.route(
                destination, verbose=0
            )
            selected = resolve_iface(route_interface)
        else:
            selected = resolve_iface(interface)
            route_interface, source_ip, _gateway = conf.route.route(
                destination, dev=selected, verbose=0
            )
        if not _interface_matches(route_interface, selected):
            raise ArpTransportError(
                "route interface does not match the selected ARP interface"
            )
    except ArpTransportError:
        raise
    except Exception as exc:
        raise ArpTransportError(
            "could not resolve ARP source interface metadata"
        ) from exc

    source_address = _usable_ip(source_ip)
    if source_address is None or source_address.is_unspecified:
        raise ArpTransportError("selected ARP interface has no usable source IPv4")
    metadata_ipv4 = {
        str(address) for address in getattr(selected, "ips", {}).get(4, ())
        if _usable_ip(address) is not None
    }
    primary_ip = getattr(selected, "ip", None)
    if _usable_ip(primary_ip) is not None:
        metadata_ipv4.add(str(_usable_ip(primary_ip)))
    if metadata_ipv4 and str(source_address) not in metadata_ipv4:
        raise ArpTransportError(
            "route source IPv4 does not belong to the selected ARP interface"
        )
    source_mac = _source_mac(getattr(selected, "mac", None))
    if source_mac is None:
        raise ArpTransportError("selected ARP interface has no usable unicast MAC")
    return selected, str(source_address), source_mac


def _bounded_host_destinations(target):
    """Materialize only a small, complete set of usable IPv4 destinations."""
    destinations = tuple(islice(target.hosts(), _MAX_ARP_HOST_TARGETS + 1))
    if len(destinations) > _MAX_ARP_HOST_TARGETS:
        raise ArpTransportError(
            "ARP target exceeds the transport host expansion limit of "
            f"{_MAX_ARP_HOST_TARGETS} addresses"
        )
    if not destinations or any(address not in target for address in destinations):
        raise ArpTransportError("ARP target did not produce valid contained hosts")
    return tuple(str(address) for address in destinations)


def _layer(packet, layer_type):
    try:
        return packet.getlayer(layer_type)
    except (AttributeError, TypeError):
        return None


def _make_vlan_matching_session(
    *, Ether, ARP, Dot1Q, Dot1AD, DefaultSession, target, request,
    diagnostics=None,
):
    """Create a receive session that supplies Scapy a VLAN-neutral match view."""
    vlan_types = tuple(dict.fromkeys((Dot1Q, Dot1AD)))
    request_arp = _layer(request, ARP)
    request_ether = _layer(request, Ether)
    diagnostics = diagnostics or _ExchangeDiagnostics()

    class _VlanArpMatchingSession(DefaultSession):
        def process(self, packet):
            try:
                packet = super().process(packet)
                if packet is None or not isinstance(packet, Ether):
                    diagnostics.record(_VlanDecisionReason.NOT_ETHERNET)
                    return packet

                payload = packet.payload
                if isinstance(payload, ARP):
                    diagnostics.record(_VlanDecisionReason.NO_VLAN)
                    return packet
                vlan_count = 0
                while isinstance(payload, vlan_types):
                    vlan_count += 1
                    payload = payload.payload
                if vlan_count == 0:
                    diagnostics.record(
                        _VlanDecisionReason.UNSUPPORTED_INTERMEDIATE_LAYER
                        if _layer(packet, ARP) is not None
                        else _VlanDecisionReason.NO_VLAN
                    )
                    return packet
                if not isinstance(payload, ARP):
                    diagnostics.record(
                        _VlanDecisionReason.UNSUPPORTED_INTERMEDIATE_LAYER
                        if _layer(packet, ARP) is not None
                        else _VlanDecisionReason.NO_ARP
                    )
                    return packet

                received_arp = payload
                try:
                    opcode = int(received_arp.op)
                except (TypeError, ValueError):
                    opcode = None
                if opcode != 2:
                    diagnostics.record(_VlanDecisionReason.WRONG_ARP_OPCODE)
                    return packet
                sender_ip = _usable_ip(received_arp.psrc)
                if sender_ip is None:
                    diagnostics.record(_VlanDecisionReason.MALFORMED_SENDER_IP)
                    return packet
                if sender_ip not in target:
                    diagnostics.record(_VlanDecisionReason.SENDER_IP_OUTSIDE_TARGET)
                    return packet

                expected_ip = _usable_ip(getattr(request_arp, "psrc", None))
                if expected_ip is not None:
                    if _usable_ip(received_arp.pdst) != expected_ip:
                        diagnostics.record(
                            _VlanDecisionReason.PROTOCOL_DESTINATION_MISMATCH
                        )
                        return packet
                expected_mac = _usable_mac(getattr(request_arp, "hwsrc", None))
                if expected_mac is not None:
                    if _usable_mac(received_arp.hwdst) != expected_mac:
                        diagnostics.record(
                            _VlanDecisionReason.ARP_HARDWARE_DESTINATION_MISMATCH
                        )
                        return packet
                expected_ether_destination = _usable_mac(
                    getattr(request_ether, "src", None)
                )
                if expected_ether_destination is not None:
                    if _usable_mac(packet.dst) != expected_ether_destination:
                        diagnostics.record(
                            _VlanDecisionReason.ETHERNET_DESTINATION_MISMATCH
                        )
                        return packet

                normalized = Ether(
                    src=packet.src, dst=packet.dst, type=0x0806,
                ) / received_arp.copy()
                for attribute in ("time", "sniffed_on", "wirelen"):
                    if hasattr(packet, attribute):
                        try:
                            setattr(normalized, attribute, getattr(packet, attribute))
                        except (AttributeError, TypeError):
                            pass
                diagnostics.record(_VlanDecisionReason.NORMALIZED)
                return normalized
            except Exception as exc:
                diagnostics.record(_VlanDecisionReason.SESSION_PROCESSING_EXCEPTION)
                if diagnostics.exception is None:
                    diagnostics.exception = exc
                raise

    return _VlanArpMatchingSession()


def _answered_record_corresponds(sent, received, target, authorization, ARP, Ether):
    if not authorization.allows(ActiveDiscoveryCapability.ARP, target):
        return False
    sent_arp = _layer(sent, ARP)
    received_arp = _layer(received, ARP)
    # Fake backends and malformed answered records remain untrusted input for
    # the collector.  Real Scapy packets always take the strict branch below.
    if sent_arp is None or received_arp is None:
        return not hasattr(received, "getlayer")
    try:
        if int(sent_arp.op) != 1 or int(received_arp.op) != 2:
            return False
    except (TypeError, ValueError):
        return False
    sender_ip = _usable_ip(received_arp.psrc)
    if sender_ip is None or sender_ip not in target:
        return False
    requested_ip = _usable_ip(sent_arp.pdst)
    if requested_ip is not None and sender_ip != requested_ip:
        return False
    request_source_ip = _usable_ip(sent_arp.psrc)
    if request_source_ip is not None:
        if _usable_ip(received_arp.pdst) != request_source_ip:
            return False
    request_source_mac = _usable_mac(sent_arp.hwsrc)
    if request_source_mac is not None:
        if _usable_mac(received_arp.hwdst) != request_source_mac:
            return False
    sent_ether = _layer(sent, Ether)
    received_ether = _layer(received, Ether)
    sent_source_mac = _usable_mac(getattr(sent_ether, "src", None))
    if sent_source_mac is not None and received_ether is not None:
        if _usable_mac(received_ether.dst) != sent_source_mac:
            return False
    return True


@dataclass(frozen=True, slots=True)
class ScapyArpTransport:
    timeout: float = 3.0
    retry: int = 1
    _last_diagnostics: _ExchangeDiagnosticsSnapshot | None = field(
        default=None, init=False, repr=False, compare=False,
    )

    def __post_init__(self):
        if (
            isinstance(self.timeout, bool)
            or not isinstance(self.timeout, (int, float))
            or not math.isfinite(self.timeout)
            or self.timeout <= 0
        ):
            raise ValueError("timeout must be a finite positive number")
        if isinstance(self.retry, bool) or not isinstance(self.retry, int):
            raise TypeError("retry must be a non-negative integer")
        if self.retry < 0:
            raise ValueError("retry must be a non-negative integer")

    def exchange(
        self,
        target: ipaddress.IPv4Network,
        interface: str | None,
        authorization: ActiveDiscoveryAuthorization,
    ) -> Iterable[RawArpReply]:
        """Yield untrusted sender fields from answered ARP packets."""
        object.__setattr__(self, "_last_diagnostics", None)
        if not isinstance(target, ipaddress.IPv4Network):
            raise ArpTransportError("ARP target must be an IPv4Network")
        if not isinstance(authorization, ActiveDiscoveryAuthorization):
            raise ArpTransportError("valid active-discovery authorization is required")
        if not authorization.allows(ActiveDiscoveryCapability.ARP, target):
            raise ArpTransportError("authorization does not allow ARP for this target")
        if interface is not None and (
            not isinstance(interface, str)
            or not interface.strip()
            or interface != interface.strip()
        ):
            raise ArpTransportError(
                "interface must be None or normalized nonblank text"
            )

        host_destinations = _bounded_host_destinations(target)

        try:
            (
                Ether, ARP, Dot1Q, Dot1AD, DefaultSession, conf,
                resolve_iface, srp,
            ) = _load_scapy()
        except ImportError as exc:
            raise ArpTransportError(
                "Scapy is required for live ARP transport but is not installed"
            ) from exc

        try:
            selected_interface, source_ip, source_mac = _resolve_request_source(
                target, interface, conf, resolve_iface
            )
            packet = Ether(
                src=source_mac, dst="ff:ff:ff:ff:ff:ff"
            ) / ARP(
                hwsrc=source_mac, psrc=source_ip, pdst=list(host_destinations)
            )
            diagnostics = _ExchangeDiagnostics()
            session = _make_vlan_matching_session(
                Ether=Ether, ARP=ARP, Dot1Q=Dot1Q, Dot1AD=Dot1AD,
                DefaultSession=DefaultSession, target=target, request=packet,
                diagnostics=diagnostics,
            )
            kwargs = {
                "timeout": self.timeout,
                "retry": self.retry,
                "verbose": 0,
                "multi": True,
                "session": session,
                "iface": selected_interface,
            }
            try:
                answered, _unanswered = srp(packet, **kwargs)
            finally:
                object.__setattr__(
                    self, "_last_diagnostics", diagnostics.snapshot()
                )
            if diagnostics.exception is not None:
                raise ArpTransportError(
                    "VLAN ARP receive-session processing failed"
                ) from diagnostics.exception
            for record in answered:
                try:
                    _sent, received = record
                except (TypeError, ValueError):
                    received = None
                    _sent = None
                if not _answered_record_corresponds(
                    _sent, received, target, authorization, ARP, Ether
                ):
                    continue
                received_arp = _layer(received, ARP)
                yield RawArpReply(
                    ip_address=getattr(
                        received_arp if received_arp is not None else received,
                        "psrc", None,
                    ),
                    mac_address=getattr(
                        received_arp if received_arp is not None else received,
                        "hwsrc", None,
                    ),
                )
        except PermissionError:
            raise
        except ArpTransportError:
            raise
        except OSError:
            raise
        except Exception as exc:
            raise ArpTransportError(f"Scapy ARP exchange failed: {exc}") from exc
