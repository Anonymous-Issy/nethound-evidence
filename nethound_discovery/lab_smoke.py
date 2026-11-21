"""Explicit, dry-run-by-default composition root for lab ARP smoke tests.

The operator rationale is carried by the runtime authorization object.  The
frozen Phase 5 orchestrator does not currently persist that rationale in its
ScanSession configuration.
"""

from __future__ import annotations

import ipaddress
import math
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable, Literal
from uuid import UUID, uuid4

from nethound_persistence import V4Database

from .arp_collector import ArpCollector
from .arp_models import DiscoveryRunResult
from .authorization import ActiveDiscoveryAuthorization, ActiveDiscoveryCapability
from .orchestrator import ArpDiscoveryOrchestrator
from .scapy_arp_transport import ScapyArpTransport


MAX_SMOKE_TARGET_ADDRESSES = 256


class LabSmokeConfigurationError(ValueError):
    """Raised before any active or persistence side effect is permitted."""


@dataclass(frozen=True, slots=True)
class LabSmokePlan:
    target: str
    authorization_scope: str
    interface: str | None
    database_path: Path
    timeout: float
    retry: int
    capability: ActiveDiscoveryCapability
    rationale: str
    execute: Literal[False] = False

    def __post_init__(self):
        if self.execute is not False:
            raise ValueError("LabSmokePlan can represent dry-run execution only")


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _network(value: str, name: str) -> ipaddress.IPv4Network:
    if not isinstance(value, str) or not value.strip():
        raise LabSmokeConfigurationError(f"{name} must be a nonblank string")
    try:
        network = ipaddress.ip_network(value, strict=True)
    except ValueError as exc:
        raise LabSmokeConfigurationError(f"invalid {name}: {exc}") from exc
    if not isinstance(network, ipaddress.IPv4Network):
        raise LabSmokeConfigurationError(f"{name} must be an IPv4 network")
    return network


def _validate_configuration(
    *, target, database_path, authorization_scope, rationale, interface,
    timeout, retry, execute,
):
    if type(execute) is not bool:
        raise LabSmokeConfigurationError("execute must be exactly bool")
    target_network = _network(target, "target")
    scope_network = _network(authorization_scope, "authorization_scope")
    if target_network.num_addresses > MAX_SMOKE_TARGET_ADDRESSES:
        raise LabSmokeConfigurationError(
            f"smoke target exceeds {MAX_SMOKE_TARGET_ADDRESSES} IPv4 addresses"
        )
    if not target_network.subnet_of(scope_network):
        raise LabSmokeConfigurationError("target is outside authorization scope")

    if not isinstance(database_path, Path):
        raise LabSmokeConfigurationError("database_path must be a pathlib.Path")
    resolved_path = database_path.expanduser().resolve(strict=False)
    if resolved_path.name.casefold() == "nethound.db":
        raise LabSmokeConfigurationError("the v3 nethound.db path is prohibited")
    if resolved_path.exists() and resolved_path.is_dir():
        raise LabSmokeConfigurationError("database_path resolves to a directory")

    if not isinstance(rationale, str) or not rationale.strip():
        raise LabSmokeConfigurationError("rationale must be a nonblank string")
    normalized_rationale = rationale
    if interface is not None and not isinstance(interface, str):
        raise LabSmokeConfigurationError("interface must be None or text")
    normalized_interface = interface.strip() if interface is not None else None
    if interface is not None and not normalized_interface:
        raise LabSmokeConfigurationError("interface must be nonblank")

    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not math.isfinite(timeout)
        or timeout <= 0
    ):
        raise LabSmokeConfigurationError("timeout must be a finite positive number")
    if isinstance(retry, bool) or not isinstance(retry, int) or retry < 0:
        raise LabSmokeConfigurationError("retry must be a non-negative integer")
    return (
        target_network, scope_network, resolved_path, normalized_rationale,
        normalized_interface,
    )


def run_arp_lab_smoke(
    *,
    target: str,
    database_path: Path,
    authorization_scope: str,
    rationale: str,
    interface: str | None = None,
    timeout: float = 3.0,
    retry: int = 1,
    execute: bool = False,
    clock: Callable[[], datetime] = _utc_now,
    uuid_factory: Callable[[], UUID] = uuid4,
    database_factory=V4Database,
    transport_factory=ScapyArpTransport,
    collector_factory=ArpCollector,
    orchestrator_factory=ArpDiscoveryOrchestrator,
) -> LabSmokePlan | DiscoveryRunResult:
    """Validate and plan, or deliberately execute, one authorized ARP run."""
    target_network, scope_network, resolved_path, rationale, interface = (
        _validate_configuration(
            target=target, database_path=database_path,
            authorization_scope=authorization_scope, rationale=rationale,
            interface=interface, timeout=timeout, retry=retry, execute=execute,
        )
    )
    if execute is False:
        return LabSmokePlan(
            str(target_network), str(scope_network), interface, resolved_path,
            timeout, retry, ActiveDiscoveryCapability.ARP, rationale,
        )

    granted_at = clock()
    if not isinstance(granted_at, datetime):
        raise LabSmokeConfigurationError("clock must return a datetime")
    if granted_at.tzinfo is None or granted_at.utcoffset() != timedelta(0):
        raise LabSmokeConfigurationError("clock must return a UTC datetime")
    authorization_id = uuid_factory()
    if not isinstance(authorization_id, UUID):
        raise LabSmokeConfigurationError("uuid_factory must return a UUID")

    authorization = ActiveDiscoveryAuthorization(
        authorization_id=authorization_id,
        granted_at=granted_at,
        capabilities=frozenset({ActiveDiscoveryCapability.ARP}),
        allowed_ipv4_networks=(scope_network,),
        rationale=rationale,
    )
    database = database_factory(resolved_path)
    database.initialize()
    transport = transport_factory(timeout=timeout, retry=retry)
    collector = collector_factory(transport)
    orchestrator = orchestrator_factory(database, collector)
    return orchestrator.run(str(target_network), interface, authorization)
