"""Transport-independent ARP collection and validation."""

from __future__ import annotations

import ipaddress
from datetime import datetime, timezone

from nethound_identity import MacAddressClass, classify_mac

from .arp_models import (
    ArpCollectionResult, ArpReply, CollectionStatus, DiscoveryError,
    DiscoveryErrorType,
)
from .arp_transport import ArpTransportError
from .authorization import (
    ActiveDiscoveryAuthorization, ActiveDiscoveryCapability, ArpPreflight,
    preflight_arp,
)


class ArpCollector:
    def __init__(self, transport, *, clock=lambda: datetime.now(timezone.utc)):
        self.transport = transport
        self.clock = clock

    def collect(self, target, interface, authorization):
        preflight = preflight_arp(target, interface, authorization)
        if not preflight.accepted:
            now = self.clock()
            return ArpCollectionResult(CollectionStatus.ERROR, target, interface, (),
                                       (preflight.error,), now, now)
        return self.collect_preflight(preflight, authorization)

    def collect_preflight(self, preflight, authorization):
        started = self.clock()
        error = None
        if not isinstance(preflight, ArpPreflight):
            error = DiscoveryError(
                DiscoveryErrorType.AUTHORIZATION_REQUIRED,
                "a valid ARP preflight is required",
            )
        elif preflight.error is not None or not preflight.accepted:
            error = preflight.error or DiscoveryError(
                DiscoveryErrorType.AUTHORIZATION_REQUIRED,
                "an accepted ARP preflight is required",
            )
        elif not isinstance(preflight.target, ipaddress.IPv4Network):
            error = DiscoveryError(
                DiscoveryErrorType.INVALID_TARGET,
                "ARP preflight target must be an IPv4Network",
            )
        elif preflight.interface is not None and (
            not isinstance(preflight.interface, str)
            or not preflight.interface.strip()
            or preflight.interface != preflight.interface.strip()
        ):
            error = DiscoveryError(
                DiscoveryErrorType.INVALID_INTERFACE,
                "ARP preflight interface must be normalized nonblank text or None",
            )
        elif (
            not isinstance(authorization, ActiveDiscoveryAuthorization)
            or not authorization.allows(ActiveDiscoveryCapability.ARP, preflight.target)
        ):
            error = DiscoveryError(
                DiscoveryErrorType.AUTHORIZATION_REQUIRED,
                "ARP transport authorization recheck failed",
            )

        if error is not None:
            return ArpCollectionResult(
                CollectionStatus.ERROR,
                preflight.requested_target if isinstance(preflight, ArpPreflight) else "<invalid>",
                preflight.interface if (
                    isinstance(preflight, ArpPreflight)
                    and (preflight.interface is None or isinstance(preflight.interface, str))
                ) else None,
                (), (error,), started, self.clock(),
            )
        interface = preflight.interface
        valid, errors = [], []
        try:
            iterator = iter(self.transport.exchange(preflight.target, interface, authorization))
            index = 0
            while True:
                try:
                    raw = next(iterator)
                except StopIteration:
                    break
                try:
                    valid.append(self._validate(raw))
                except (TypeError, ValueError) as exc:
                    errors.append(DiscoveryError(
                        DiscoveryErrorType.MALFORMED_REPLY, str(exc), index,
                        type(exc).__name__,
                    ))
                index += 1
        except PermissionError as exc:
            errors.append(DiscoveryError(DiscoveryErrorType.PERMISSION_DENIED,
                                         str(exc), exception_type=type(exc).__name__))
        except (ArpTransportError, OSError) as exc:
            errors.append(DiscoveryError(DiscoveryErrorType.TRANSPORT_ERROR,
                                         str(exc), exception_type=type(exc).__name__))
        except Exception as exc:
            errors.append(DiscoveryError(DiscoveryErrorType.UNEXPECTED_ERROR,
                                         str(exc), exception_type=type(exc).__name__))

        deduped = {}
        for reply in valid:
            deduped.setdefault((reply.ip_address, reply.mac_address), reply)
        replies = tuple(sorted(deduped.values(), key=lambda item: (
            int(ipaddress.ip_address(item.ip_address)), item.mac_address
        )))
        status = (CollectionStatus.SUCCESS if not errors else
                  CollectionStatus.PARTIAL if replies else CollectionStatus.ERROR)
        return ArpCollectionResult(status, str(preflight.target), interface, replies,
                                   tuple(errors), started, self.clock())

    def _validate(self, raw):
        if not hasattr(raw, "ip_address") or not hasattr(raw, "mac_address"):
            raise TypeError("ARP transport reply lacks IP or MAC fields")
        if not isinstance(raw.ip_address, str):
            raise TypeError("ARP reply IP field must be text")
        if not isinstance(raw.mac_address, str):
            raise TypeError("ARP reply MAC field must be text")
        address = ipaddress.ip_address(raw.ip_address.strip())
        if not isinstance(address, ipaddress.IPv4Address):
            raise ValueError("ARP reply address is not IPv4")
        mac = classify_mac(raw.mac_address)
        if mac.classification not in {
            MacAddressClass.GLOBALLY_ADMINISTERED_UNICAST,
            MacAddressClass.LOCALLY_ADMINISTERED_RANDOMIZED,
        }:
            raise ValueError("ARP reply sender MAC must be unicast")
        return ArpReply(str(address), mac.normalized_value,
                        raw.ip_address, raw.mac_address, self.clock())
