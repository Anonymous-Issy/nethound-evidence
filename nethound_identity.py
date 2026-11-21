"""Conservative, provenance-preserving asset correlation proposals.

Phase 3 never merges assets and never resolves two candidate asset IDs as the
same identity. It produces a deterministic proposal from fresh identifier
evidence while retaining the contributing and excluded observation IDs.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import StrEnum
from itertools import combinations
from typing import Callable, Iterable, TypeAlias
from uuid import UUID, uuid4, uuid5

from nethound_models import Confidence


class AssetStatus(StrEnum):
    PROVISIONAL = "provisional"
    ACTIVE = "active"
    ARCHIVED = "archived"


class IdentifierType(StrEnum):
    MAC_ADDRESS = "mac_address"
    IP_ADDRESS = "ip_address"
    HOSTNAME = "hostname"
    NETBIOS_NAME = "netbios_name"
    MDNS_NAME = "mdns_name"
    LLMNR_NAME = "llmnr_name"
    DHCP_HOSTNAME = "dhcp_hostname"
    VENDOR_OUI = "vendor_oui"
    SERVICE_FINGERPRINT = "service_fingerprint"
    TTL_FAMILY = "ttl_family"
    DEVICE_FAMILY = "device_family"
    TIMING_PATTERN = "timing_pattern"
    NETWORK_LOCATION = "network_location"


class InterfaceScope(StrEnum):
    COLLECTION_INTERFACE = "collection_interface"
    ASSET_INTERFACE = "asset_interface"


class MacAddressClass(StrEnum):
    GLOBALLY_ADMINISTERED_UNICAST = "globally_administered_unicast"
    LOCALLY_ADMINISTERED_RANDOMIZED = "locally_administered_randomized"
    MULTICAST = "multicast"
    BROADCAST = "broadcast"
    INVALID = "invalid"


class CorrelationSignalFamily(StrEnum):
    MAC_IDENTITY = "mac_identity"
    ADDRESS = "address"
    HOSTNAME = "hostname"
    SERVICE_IDENTITY = "service_identity"
    VENDOR = "vendor"
    DEVICE_FAMILY = "device_family"
    TIMING = "timing"
    NETWORK_LOCATION = "network_location"


class SignalDirection(StrEnum):
    SUPPORTING = "supporting"
    CONTRADICTORY = "contradictory"


class SignalStrength(StrEnum):
    STRONG = "strong"
    MEDIUM = "medium"
    WEAK = "weak"


class CorrelationSignalType(StrEnum):
    SAME_STABLE_MAC = "same_stable_mac"
    INCOMPATIBLE_ASSET_INTERFACE_MAC = "incompatible_asset_interface_mac"
    SAME_IP = "same_ip"
    SAME_HOSTNAME = "same_hostname"
    SAME_HOSTNAME_AND_SERVICE = "same_hostname_and_service"
    COMPATIBLE_SERVICE_FINGERPRINT = "compatible_service_fingerprint"
    INCOMPATIBLE_SERVICE_FINGERPRINT = "incompatible_service_fingerprint"
    SAME_VENDOR = "same_vendor"
    DIFFERENT_VENDOR = "different_vendor"
    SAME_DEVICE_FAMILY = "same_device_family"
    INCOMPATIBLE_DEVICE_FAMILY = "incompatible_device_family"
    SAME_TTL_FAMILY = "same_ttl_family"
    SIMILAR_TIMING = "similar_timing"
    SAME_NETWORK_LOCATION = "same_network_location"
    MUTUALLY_EXCLUSIVE_NETWORK_LOCATION = "mutually_exclusive_network_location"
    IMPOSSIBLE_SIMULTANEOUS_PRESENCE = "impossible_simultaneous_presence"


class CorrelationDecision(StrEnum):
    SAME_ASSET = "same_asset"  # Reserved for a future accepted-link operation.
    PROBABLY_SAME = "probably_same"
    POSSIBLY_SAME = "possibly_same"
    INCONCLUSIVE = "inconclusive"
    PROBABLY_DIFFERENT = "probably_different"
    DIFFERENT = "different"


@dataclass(frozen=True, slots=True)
class Asset:
    asset_id: UUID
    created_at: datetime
    status: AssetStatus
    primary_label: str | None = None

    def __post_init__(self) -> None:
        _require_uuid(self.asset_id, "asset_id")
        _require_utc(self.created_at, "created_at")
        if not isinstance(self.status, AssetStatus):
            raise TypeError("status must be an AssetStatus")
        if self.primary_label is not None:
            _require_text(self.primary_label, "primary_label")


@dataclass(frozen=True, slots=True)
class ServiceFingerprint:
    protocol: str
    port: int
    service_name: str | None = None
    product: str | None = None
    version: str | None = None
    fingerprint: str | None = None

    def __post_init__(self) -> None:
        _require_text(self.protocol, "protocol")
        if isinstance(self.port, bool) or not isinstance(self.port, int):
            raise TypeError("port must be an integer")
        if not 1 <= self.port <= 65535:
            raise ValueError("port must be between 1 and 65535")
        values = (self.service_name, self.product, self.version, self.fingerprint)
        if not any(value is not None for value in values):
            raise ValueError("a service fingerprint requires identifying data")
        for name, value in zip(
            ("service_name", "product", "version", "fingerprint"), values
        ):
            if value is not None:
                _require_text(value, name)


IdentifierValue: TypeAlias = str | ServiceFingerprint


@dataclass(frozen=True, slots=True)
class IdentifierObservation:
    asset_id: UUID
    identifier_type: IdentifierType
    value: IdentifierValue
    source: str
    timestamp: datetime
    session_id: UUID
    reliability: Confidence
    interface: str | None = None
    interface_scope: InterfaceScope = InterfaceScope.COLLECTION_INTERFACE
    derived_from_observation_ids: tuple[UUID, ...] = ()
    observation_id: UUID = field(default_factory=uuid4)

    def __post_init__(self) -> None:
        _require_uuid(self.asset_id, "asset_id")
        _require_uuid(self.session_id, "session_id")
        _require_uuid(self.observation_id, "observation_id")
        _require_utc(self.timestamp, "timestamp")
        _require_text(self.source, "source")
        if not isinstance(self.identifier_type, IdentifierType):
            raise TypeError("identifier_type must be an IdentifierType")
        if not isinstance(self.reliability, Confidence):
            raise TypeError("reliability must be a Confidence")
        if not isinstance(self.interface_scope, InterfaceScope):
            raise TypeError("interface_scope must be an InterfaceScope")
        if self.interface is not None:
            _require_text(self.interface, "interface")
        if self.identifier_type is IdentifierType.SERVICE_FINGERPRINT:
            if not isinstance(self.value, ServiceFingerprint):
                raise TypeError("SERVICE_FINGERPRINT requires ServiceFingerprint")
        elif not isinstance(self.value, str) or not self.value.strip():
            raise TypeError("non-service identifier values must be nonblank strings")
        lineage = tuple(sorted(set(self.derived_from_observation_ids), key=str))
        if not all(isinstance(item, UUID) for item in lineage):
            raise TypeError("derived_from_observation_ids must contain UUIDs")
        object.__setattr__(self, "derived_from_observation_ids", lineage)


@dataclass(frozen=True, slots=True)
class MacClassification:
    original_value: str
    normalized_value: str | None
    classification: MacAddressClass
    rationale: str

    @property
    def is_strong_identity_signal(self) -> bool:
        return self.classification is MacAddressClass.GLOBALLY_ADMINISTERED_UNICAST


@dataclass(frozen=True, slots=True)
class CorrelationSignal:
    signal_id: UUID
    signal_type: CorrelationSignalType
    signal_family: CorrelationSignalFamily
    direction: SignalDirection
    strength: SignalStrength
    left_asset_id: UUID
    right_asset_id: UUID
    reliability: Confidence
    supporting_observation_ids: tuple[UUID, ...]
    root_observation_ids: tuple[UUID, ...]
    timestamp: datetime
    rationale: str


@dataclass(frozen=True, slots=True)
class CorrelationPolicy:
    max_evidence_age: timedelta | None
    max_cross_observation_gap: timedelta | None
    stable_identity_max_gap: timedelta | None
    minimum_vendor_reliability: Confidence = Confidence.MEDIUM

    def __post_init__(self) -> None:
        for name, value in (
            ("max_evidence_age", self.max_evidence_age),
            ("max_cross_observation_gap", self.max_cross_observation_gap),
            ("stable_identity_max_gap", self.stable_identity_max_gap),
        ):
            if value is not None and value < timedelta(0):
                raise ValueError(f"{name} cannot be negative")
        if not isinstance(self.minimum_vendor_reliability, Confidence):
            raise TypeError("minimum_vendor_reliability must be a Confidence")


@dataclass(frozen=True, slots=True)
class CorrelationResult:
    left_asset_id: UUID
    right_asset_id: UUID
    decision: CorrelationDecision
    confidence: Confidence
    supporting_signals: tuple[CorrelationSignal, ...]
    contradictory_signals: tuple[CorrelationSignal, ...]
    excluded_observation_ids: tuple[UUID, ...]
    rationale: str
    evaluated_at: datetime


_MAC_RE = re.compile(r"^[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}$")
_SIGNAL_NAMESPACE = UUID("0d21e592-0732-5bac-a5f6-98df458d1df8")
_CONFIDENCE_RANK = {
    Confidence.VERY_LOW: 0,
    Confidence.LOW: 1,
    Confidence.MEDIUM: 2,
    Confidence.HIGH: 3,
    Confidence.VERY_HIGH: 4,
}
_RANK_CONFIDENCE = {value: key for key, value in _CONFIDENCE_RANK.items()}
_STRENGTH_RANK = {SignalStrength.WEAK: 0, SignalStrength.MEDIUM: 1, SignalStrength.STRONG: 2}


def classify_mac(value: str) -> MacClassification:
    original = value
    normalized = value.strip().replace("-", ":").lower() if isinstance(value, str) else ""
    if not _MAC_RE.fullmatch(normalized) or normalized == "00:00:00:00:00:00":
        return MacClassification(original, None, MacAddressClass.INVALID, "Invalid or reserved all-zero MAC address")
    if normalized == "ff:ff:ff:ff:ff:ff":
        return MacClassification(original, normalized, MacAddressClass.BROADCAST, "Ethernet broadcast address")
    first = int(normalized[:2], 16)
    if first & 0x01:
        return MacClassification(original, normalized, MacAddressClass.MULTICAST, "I/G bit is set")
    if first & 0x02:
        return MacClassification(original, normalized, MacAddressClass.LOCALLY_ADMINISTERED_RANDOMIZED, "U/L bit is set")
    return MacClassification(original, normalized, MacAddressClass.GLOBALLY_ADMINISTERED_UNICAST, "Globally administered unicast address")


def propose_asset_correlation(
    left: Asset,
    right: Asset,
    left_identifiers: Iterable[IdentifierObservation],
    right_identifiers: Iterable[IdentifierObservation],
    *,
    evaluated_at: datetime,
    policy: CorrelationPolicy,
) -> CorrelationResult:
    _require_utc(evaluated_at, "evaluated_at")
    if left.asset_id == right.asset_id:
        raise ValueError("correlation candidates must have different asset IDs")

    supplied = {
        left.asset_id: tuple(left_identifiers),
        right.asset_id: tuple(right_identifiers),
    }
    canonical_ids = tuple(sorted((left.asset_id, right.asset_id), key=str))
    for asset_id, observations in supplied.items():
        if any(item.asset_id != asset_id for item in observations):
            raise ValueError("identifier observation references the wrong asset")

    all_observations = supplied[canonical_ids[0]] + supplied[canonical_ids[1]]
    by_id = {item.observation_id: item for item in all_observations}
    excluded = []
    eligible_by_asset: dict[UUID, list[IdentifierObservation]] = {canonical_ids[0]: [], canonical_ids[1]: []}
    for asset_id in canonical_ids:
        for item in supplied[asset_id]:
            age = evaluated_at - item.timestamp
            if age < timedelta(0):
                raise ValueError("identifier observations cannot be future-dated")
            if policy.max_evidence_age is not None and age > policy.max_evidence_age:
                excluded.append(item.observation_id)
            else:
                eligible_by_asset[asset_id].append(item)

    roots_cache: dict[UUID, frozenset[UUID]] = {}

    def roots(item: IdentifierObservation, visiting: frozenset[UUID] = frozenset()) -> frozenset[UUID]:
        if item.observation_id in roots_cache:
            return roots_cache[item.observation_id]
        if item.observation_id in visiting:
            return frozenset({item.observation_id})
        if not item.derived_from_observation_ids:
            result = frozenset({item.observation_id})
        else:
            collected: set[UUID] = set()
            for parent_id in item.derived_from_observation_ids:
                parent = by_id.get(parent_id)
                collected.update(roots(parent, visiting | {item.observation_id}) if parent else {parent_id})
            result = frozenset(collected)
        roots_cache[item.observation_id] = result
        return result

    signals: dict[UUID, CorrelationSignal] = {}
    left_items = eligible_by_asset[canonical_ids[0]]
    right_items = eligible_by_asset[canonical_ids[1]]

    def add_signal(
        signal_type: CorrelationSignalType,
        family: CorrelationSignalFamily,
        direction: SignalDirection,
        strength: SignalStrength,
        observations: tuple[IdentifierObservation, ...],
        rationale: str,
    ) -> None:
        observation_ids = tuple(sorted({item.observation_id for item in observations}, key=str))
        root_ids = tuple(sorted(set().union(*(roots(item) for item in observations)), key=str))
        identity = "|".join(
            [str(canonical_ids[0]), str(canonical_ids[1]), signal_type.value, family.value, direction.value]
            + [str(item) for item in observation_ids]
        )
        signal_id = uuid5(_SIGNAL_NAMESPACE, identity)
        reliability = min((item.reliability for item in observations), key=_CONFIDENCE_RANK.__getitem__)
        signals[signal_id] = CorrelationSignal(
            signal_id=signal_id,
            signal_type=signal_type,
            signal_family=family,
            direction=direction,
            strength=strength,
            left_asset_id=canonical_ids[0],
            right_asset_id=canonical_ids[1],
            reliability=reliability,
            supporting_observation_ids=observation_ids,
            root_observation_ids=root_ids,
            timestamp=max(item.timestamp for item in observations),
            rationale=rationale,
        )

    for a in left_items:
        for b in right_items:
            if a.identifier_type is not b.identifier_type:
                continue
            gap_policy = policy.stable_identity_max_gap if a.identifier_type is IdentifierType.MAC_ADDRESS else policy.max_cross_observation_gap
            if gap_policy is not None and abs(a.timestamp - b.timestamp) > gap_policy:
                continue
            if a.identifier_type is IdentifierType.MAC_ADDRESS:
                ma, mb = classify_mac(str(a.value)), classify_mac(str(b.value))
                if ma.is_strong_identity_signal and mb.is_strong_identity_signal:
                    if ma.normalized_value == mb.normalized_value:
                        add_signal(CorrelationSignalType.SAME_STABLE_MAC, CorrelationSignalFamily.MAC_IDENTITY, SignalDirection.SUPPORTING, SignalStrength.STRONG, (a, b), "Same globally administered unicast MAC")
                    elif (
                        a.interface_scope is InterfaceScope.ASSET_INTERFACE
                        and b.interface_scope is InterfaceScope.ASSET_INTERFACE
                        and a.interface and a.interface == b.interface
                    ):
                        add_signal(CorrelationSignalType.INCOMPATIBLE_ASSET_INTERFACE_MAC, CorrelationSignalFamily.MAC_IDENTITY, SignalDirection.CONTRADICTORY, SignalStrength.MEDIUM, (a, b), "Different stable MACs attributed to the same explicit asset interface")
                continue

            av, bv = _normalized_value(a), _normalized_value(b)
            if a.identifier_type is IdentifierType.IP_ADDRESS and av == bv:
                add_signal(CorrelationSignalType.SAME_IP, CorrelationSignalFamily.ADDRESS, SignalDirection.SUPPORTING, SignalStrength.WEAK, (a, b), "Same IP address; IP reuse remains possible")
            elif a.identifier_type in _NAME_TYPES and av == bv:
                add_signal(CorrelationSignalType.SAME_HOSTNAME, CorrelationSignalFamily.HOSTNAME, SignalDirection.SUPPORTING, SignalStrength.WEAK, (a, b), "Same normalized host name")
            elif a.identifier_type is IdentifierType.SERVICE_FINGERPRINT:
                if av == bv:
                    add_signal(CorrelationSignalType.COMPATIBLE_SERVICE_FINGERPRINT, CorrelationSignalFamily.SERVICE_IDENTITY, SignalDirection.SUPPORTING, SignalStrength.MEDIUM, (a, b), "Compatible service fingerprint")
                elif _fingerprints_incompatible(a.value, b.value):
                    add_signal(CorrelationSignalType.INCOMPATIBLE_SERVICE_FINGERPRINT, CorrelationSignalFamily.SERVICE_IDENTITY, SignalDirection.CONTRADICTORY, SignalStrength.MEDIUM, (a, b), "Incompatible fingerprints for the same service endpoint")
            elif a.identifier_type is IdentifierType.VENDOR_OUI:
                if _credible_vendor(a, policy, by_id, roots) and _credible_vendor(b, policy, by_id, roots):
                    kind = CorrelationSignalType.SAME_VENDOR if av == bv else CorrelationSignalType.DIFFERENT_VENDOR
                    direction = SignalDirection.SUPPORTING if av == bv else SignalDirection.CONTRADICTORY
                    add_signal(kind, CorrelationSignalFamily.VENDOR, direction, SignalStrength.WEAK, (a, b), "Independent vendor observations agree" if av == bv else "Independent vendor observations differ")
            elif a.identifier_type is IdentifierType.DEVICE_FAMILY:
                add_signal(CorrelationSignalType.SAME_DEVICE_FAMILY if av == bv else CorrelationSignalType.INCOMPATIBLE_DEVICE_FAMILY, CorrelationSignalFamily.DEVICE_FAMILY, SignalDirection.SUPPORTING if av == bv else SignalDirection.CONTRADICTORY, SignalStrength.MEDIUM, (a, b), "Device-family observations agree" if av == bv else "Device-family observations are incompatible")
            elif a.identifier_type is IdentifierType.TTL_FAMILY and av == bv:
                add_signal(CorrelationSignalType.SAME_TTL_FAMILY, CorrelationSignalFamily.DEVICE_FAMILY, SignalDirection.SUPPORTING, SignalStrength.WEAK, (a, b), "Same broad TTL family")
            elif a.identifier_type is IdentifierType.TIMING_PATTERN and av == bv:
                add_signal(CorrelationSignalType.SIMILAR_TIMING, CorrelationSignalFamily.TIMING, SignalDirection.SUPPORTING, SignalStrength.WEAK, (a, b), "Similar timing pattern")
            elif a.identifier_type is IdentifierType.NETWORK_LOCATION:
                if av == bv:
                    add_signal(CorrelationSignalType.SAME_NETWORK_LOCATION, CorrelationSignalFamily.NETWORK_LOCATION, SignalDirection.SUPPORTING, SignalStrength.WEAK, (a, b), "Same network location")
                elif _decisive_location(a, b):
                    add_signal(CorrelationSignalType.IMPOSSIBLE_SIMULTANEOUS_PRESENCE, CorrelationSignalFamily.NETWORK_LOCATION, SignalDirection.CONTRADICTORY, SignalStrength.STRONG, (a, b), "High-reliability mutually exclusive simultaneous locations")

    # A name plus service match remains one medium SERVICE_IDENTITY family;
    # it does not manufacture another independent medium hostname family.
    if any(s.signal_type is CorrelationSignalType.COMPATIBLE_SERVICE_FINGERPRINT for s in signals.values()) and any(s.signal_type is CorrelationSignalType.SAME_HOSTNAME for s in signals.values()):
        related = tuple(
            item for item in left_items + right_items
            if item.identifier_type in _NAME_TYPES | {IdentifierType.SERVICE_FINGERPRINT}
        )
        if related:
            add_signal(CorrelationSignalType.SAME_HOSTNAME_AND_SERVICE, CorrelationSignalFamily.SERVICE_IDENTITY, SignalDirection.SUPPORTING, SignalStrength.MEDIUM, related, "Host name corroborates a compatible service fingerprint")

    ordered = sorted(signals.values(), key=_signal_sort_key)
    supporting = tuple(item for item in ordered if item.direction is SignalDirection.SUPPORTING)
    contradictory = tuple(item for item in ordered if item.direction is SignalDirection.CONTRADICTORY)
    decision, confidence, rationale = _decide(supporting, contradictory)
    if decision is CorrelationDecision.SAME_ASSET:
        raise AssertionError("Phase 3 proposal engine cannot resolve SAME_ASSET")
    return CorrelationResult(
        left_asset_id=canonical_ids[0],
        right_asset_id=canonical_ids[1],
        decision=decision,
        confidence=confidence,
        supporting_signals=supporting,
        contradictory_signals=contradictory,
        excluded_observation_ids=tuple(sorted(set(excluded), key=str)),
        rationale=rationale,
        evaluated_at=evaluated_at,
    )


_NAME_TYPES = frozenset({IdentifierType.HOSTNAME, IdentifierType.NETBIOS_NAME, IdentifierType.MDNS_NAME, IdentifierType.LLMNR_NAME, IdentifierType.DHCP_HOSTNAME})


def _normalized_value(item: IdentifierObservation):
    if isinstance(item.value, ServiceFingerprint):
        return (item.value.protocol.lower(), item.value.port, _norm(item.value.service_name), _norm(item.value.product), _norm(item.value.version), _norm(item.value.fingerprint))
    return _norm(item.value)


def _norm(value: str | None) -> str | None:
    return value.strip().lower().rstrip(".") if value is not None else None


def _same_service_endpoint(a: ServiceFingerprint, b: ServiceFingerprint) -> bool:
    return a.protocol.lower() == b.protocol.lower() and a.port == b.port


def _fingerprints_incompatible(a: ServiceFingerprint, b: ServiceFingerprint) -> bool:
    """Return true only for a disagreement in comparable populated fields."""
    if not _same_service_endpoint(a, b):
        return False
    comparable = (
        (a.service_name, b.service_name),
        (a.product, b.product),
        (a.version, b.version),
        (a.fingerprint, b.fingerprint),
    )
    return any(
        left is not None
        and right is not None
        and _norm(left) != _norm(right)
        for left, right in comparable
    )


def _credible_vendor(
    item: IdentifierObservation,
    policy: CorrelationPolicy,
    by_id: dict[UUID, IdentifierObservation],
    resolve_roots: Callable[[IdentifierObservation], frozenset[UUID]],
) -> bool:
    if _CONFIDENCE_RANK[item.reliability] < _CONFIDENCE_RANK[policy.minimum_vendor_reliability]:
        return False
    if "random" in item.source.lower() or "mac_prefix" in item.source.lower():
        return False
    for root_id in resolve_roots(item):
        root = by_id.get(root_id)
        if root and root.identifier_type is IdentifierType.MAC_ADDRESS:
            if classify_mac(str(root.value)).classification is MacAddressClass.LOCALLY_ADMINISTERED_RANDOMIZED:
                return False
    return True


def _decisive_location(a: IdentifierObservation, b: IdentifierObservation) -> bool:
    reliable = min(_CONFIDENCE_RANK[a.reliability], _CONFIDENCE_RANK[b.reliability]) >= _CONFIDENCE_RANK[Confidence.HIGH]
    explicit = "impossible_simultaneous_presence" in a.source.lower() or "impossible_simultaneous_presence" in b.source.lower()
    return reliable and explicit and a.timestamp == b.timestamp


def _independent_family_count(signals: tuple[CorrelationSignal, ...], strength: SignalStrength) -> int:
    candidates = []
    for family in CorrelationSignalFamily:
        family_signals = [s for s in signals if s.signal_family is family and _STRENGTH_RANK[s.strength] >= _STRENGTH_RANK[strength]]
        if family_signals:
            chosen = max(family_signals, key=lambda s: (_STRENGTH_RANK[s.strength], _CONFIDENCE_RANK[s.reliability], str(s.signal_id)))
            candidates.append(chosen)
    best = 0
    for size in range(1, len(candidates) + 1):
        for subset in combinations(candidates, size):
            roots: set[UUID] = set()
            if all(not roots.intersection(signal.root_observation_ids) and not roots.update(signal.root_observation_ids) for signal in subset):
                best = max(best, size)
    return best


def _decide(supporting: tuple[CorrelationSignal, ...], contradictory: tuple[CorrelationSignal, ...]):
    strong_supporting_signals = tuple(
        signal
        for signal in supporting
        if signal.strength is SignalStrength.STRONG
    )
    strong_support = bool(strong_supporting_signals)
    strong_contra = any(s.strength is SignalStrength.STRONG for s in contradictory)
    medium_contra = any(s.strength is SignalStrength.MEDIUM for s in contradictory)
    weak_contra = any(s.strength is SignalStrength.WEAK for s in contradictory)
    medium_support_count = _independent_family_count(supporting, SignalStrength.MEDIUM)
    weak_support_count = _independent_family_count(supporting, SignalStrength.WEAK)
    decisive_reliability = max(
        (
            _CONFIDENCE_RANK[signal.reliability]
            for signal in strong_supporting_signals
        ),
        default=0,
    )

    if strong_support:
        if strong_contra:
            return CorrelationDecision.INCONCLUSIVE, Confidence.MEDIUM, "Strong supporting and decisive contradictory evidence coexist"
        confidence = _RANK_CONFIDENCE[min(decisive_reliability, _CONFIDENCE_RANK[Confidence.VERY_HIGH])]
        if medium_contra or weak_contra:
            confidence = _RANK_CONFIDENCE[max(0, _CONFIDENCE_RANK[confidence] - 1)]
        return CorrelationDecision.PROBABLY_SAME, confidence, "Strong stable-identity support; Phase 3 does not finalize identity"
    if medium_support_count >= 2:
        if strong_contra:
            return CorrelationDecision.PROBABLY_DIFFERENT, Confidence.MEDIUM, "Decisive contradiction outweighs non-final supporting evidence"
        if medium_contra:
            return CorrelationDecision.INCONCLUSIVE, Confidence.MEDIUM, "Independent medium support and contradiction coexist"
        return CorrelationDecision.PROBABLY_SAME, Confidence.HIGH, "Two independent medium evidence families support correlation"
    if medium_support_count == 1:
        if strong_contra:
            return CorrelationDecision.PROBABLY_DIFFERENT, Confidence.MEDIUM, "Decisive contradiction with limited supporting evidence"
        if medium_contra:
            return CorrelationDecision.INCONCLUSIVE, Confidence.LOW, "Medium supporting and contradictory evidence coexist"
        return CorrelationDecision.POSSIBLY_SAME, Confidence.MEDIUM, "One medium evidence family supports possible correlation"
    if strong_contra:
        if weak_support_count:
            return CorrelationDecision.PROBABLY_DIFFERENT, Confidence.HIGH, "Decisive contradiction with weak supporting evidence"
        return CorrelationDecision.DIFFERENT, Confidence.HIGH, "High-reliability mutually exclusive evidence"
    if medium_contra:
        return CorrelationDecision.PROBABLY_DIFFERENT, Confidence.MEDIUM, "Medium contradictory evidence without adequate support"
    if weak_support_count >= 3:
        return CorrelationDecision.POSSIBLY_SAME, Confidence.LOW, "Three independent weak evidence families support only a possible link"
    if supporting or contradictory:
        return CorrelationDecision.INCONCLUSIVE, Confidence.LOW, "Available evidence is insufficient for a correlation proposal"
    return CorrelationDecision.INCONCLUSIVE, Confidence.VERY_LOW, "No eligible correlation evidence"


def _signal_sort_key(signal: CorrelationSignal):
    return (signal.direction.value, signal.signal_family.value, signal.signal_type.value, str(signal.signal_id))


def _require_uuid(value, name):
    if not isinstance(value, UUID):
        raise TypeError(f"{name} must be a UUID")


def _require_text(value, name):
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string")


def _require_utc(value, name):
    if not isinstance(value, datetime):
        raise TypeError(f"{name} must be a datetime")
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{name} must be timezone-aware UTC")
    if value.utcoffset() != timedelta(0):
        raise ValueError(f"{name} must use UTC (zero offset)")
