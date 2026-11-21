from datetime import datetime, timedelta, timezone
from uuid import UUID, uuid4

import pytest

from nethound_identity import (
    Asset, AssetStatus, CorrelationDecision, CorrelationPolicy,
    CorrelationSignalFamily, Confidence, IdentifierObservation, IdentifierType,
    InterfaceScope, MacAddressClass, ServiceFingerprint, classify_mac,
    propose_asset_correlation,
)


NOW = datetime(2026, 8, 29, 12, 0, tzinfo=timezone.utc)
POLICY = CorrelationPolicy(timedelta(days=30), timedelta(days=1), timedelta(days=365))


def asset(label):
    return Asset(uuid4(), NOW - timedelta(days=1), AssetStatus.ACTIVE, label)


def identifier(owner, kind, value, *, at=NOW, reliability=Confidence.HIGH,
               source="test", interface=None,
               interface_scope=InterfaceScope.COLLECTION_INTERFACE, derived=()):
    return IdentifierObservation(owner.asset_id, kind, value, source, at, uuid4(),
                                 reliability, interface, interface_scope, derived)


def correlate(a, b, ao, bo, policy=POLICY):
    return propose_asset_correlation(a, b, ao, bo, evaluated_at=NOW, policy=policy)


def test_asset_requires_utc_and_internal_uuid():
    with pytest.raises(TypeError):
        Asset("x", NOW, AssetStatus.ACTIVE)
    with pytest.raises(ValueError, match="UTC"):
        Asset(uuid4(), datetime(2026, 1, 1), AssetStatus.ACTIVE)


@pytest.mark.parametrize("value, expected", [
    ("00:11:22:33:44:55", MacAddressClass.GLOBALLY_ADMINISTERED_UNICAST),
    ("02:11:22:33:44:55", MacAddressClass.LOCALLY_ADMINISTERED_RANDOMIZED),
    ("01:00:5e:00:00:01", MacAddressClass.MULTICAST),
    ("ff:ff:ff:ff:ff:ff", MacAddressClass.BROADCAST),
    ("bad", MacAddressClass.INVALID),
    ("00:00:00:00:00:00", MacAddressClass.INVALID),
])
def test_mac_classification(value, expected):
    assert classify_mac(value).classification is expected


def test_lineage_is_deduplicated_and_sorted():
    a = asset("a")
    first, second = uuid4(), uuid4()
    item = identifier(a, IdentifierType.VENDOR_OUI, "Acme", derived=(second, first, second))
    assert item.derived_from_observation_ids == tuple(sorted((first, second), key=str))


def test_same_stable_mac_is_probably_same_not_final():
    a, b = asset("a"), asset("b")
    result = correlate(a, b,
        [identifier(a, IdentifierType.MAC_ADDRESS, "00:11:22:33:44:55")],
        [identifier(b, IdentifierType.MAC_ADDRESS, "00:11:22:33:44:55")])
    assert result.decision is CorrelationDecision.PROBABLY_SAME
    assert result.confidence is Confidence.HIGH
    assert result.decision is not CorrelationDecision.SAME_ASSET


@pytest.mark.parametrize("kind, value", [
    (IdentifierType.IP_ADDRESS, "192.0.2.4"),
    (IdentifierType.HOSTNAME, "host"),
    (IdentifierType.VENDOR_OUI, "Acme"),
    (IdentifierType.TTL_FAMILY, "64"),
    (IdentifierType.TIMING_PATTERN, "weekday-daytime"),
])
def test_single_weak_family_is_insufficient(kind, value):
    a, b = asset("a"), asset("b")
    assert correlate(a, b, [identifier(a, kind, value)], [identifier(b, kind, value)]).decision is CorrelationDecision.INCONCLUSIVE


def test_randomized_mac_does_not_correlate():
    a, b = asset("a"), asset("b")
    result = correlate(a, b,
        [identifier(a, IdentifierType.MAC_ADDRESS, "02:11:22:33:44:55")],
        [identifier(b, IdentifierType.MAC_ADDRESS, "02:11:22:33:44:55")])
    assert result.decision is CorrelationDecision.INCONCLUSIVE
    assert result.supporting_signals == ()


def test_different_interfaces_and_stable_macs_are_not_automatically_different():
    a, b = asset("a"), asset("b")
    result = correlate(a, b,
        [identifier(a, IdentifierType.MAC_ADDRESS, "00:11:22:33:44:55", interface="ethernet", interface_scope=InterfaceScope.ASSET_INTERFACE)],
        [identifier(b, IdentifierType.MAC_ADDRESS, "10:11:22:33:44:55", interface="wifi", interface_scope=InterfaceScope.ASSET_INTERFACE)])
    assert result.decision is CorrelationDecision.INCONCLUSIVE


def test_same_interface_different_stable_macs_are_at_most_probably_different():
    a, b = asset("a"), asset("b")
    result = correlate(a, b,
        [identifier(a, IdentifierType.MAC_ADDRESS, "00:11:22:33:44:55", interface="wifi0", interface_scope=InterfaceScope.ASSET_INTERFACE)],
        [identifier(b, IdentifierType.MAC_ADDRESS, "10:11:22:33:44:55", interface="wifi0", interface_scope=InterfaceScope.ASSET_INTERFACE)])
    assert result.decision is CorrelationDecision.PROBABLY_DIFFERENT
    assert result.decision is not CorrelationDecision.DIFFERENT


def test_decisive_mutually_exclusive_evidence_can_be_different():
    a, b = asset("a"), asset("b")
    result = correlate(a, b,
        [identifier(a, IdentifierType.NETWORK_LOCATION, "Perth", source="identity.impossible_simultaneous_presence")],
        [identifier(b, IdentifierType.NETWORK_LOCATION, "London", source="identity.impossible_simultaneous_presence")])
    assert result.decision is CorrelationDecision.DIFFERENT


def test_strong_support_plus_medium_contradiction_stays_probably_same_reduced():
    a, b = asset("a"), asset("b")
    ao = [
        identifier(a, IdentifierType.MAC_ADDRESS, "00:11:22:33:44:55"),
        identifier(a, IdentifierType.DEVICE_FAMILY, "linux"),
    ]
    bo = [
        identifier(b, IdentifierType.MAC_ADDRESS, "00:11:22:33:44:55"),
        identifier(b, IdentifierType.DEVICE_FAMILY, "windows"),
    ]
    result = correlate(a, b, ao, bo)
    assert result.decision is CorrelationDecision.PROBABLY_SAME
    assert result.confidence is Confidence.MEDIUM


def test_weak_signal_cannot_raise_low_reliability_strong_support_confidence():
    a, b = asset("a"), asset("b")
    ao = [
        identifier(
            a,
            IdentifierType.MAC_ADDRESS,
            "00:11:22:33:44:55",
            reliability=Confidence.LOW,
        ),
        identifier(
            a,
            IdentifierType.HOSTNAME,
            "host",
            reliability=Confidence.VERY_HIGH,
        ),
    ]
    bo = [
        identifier(
            b,
            IdentifierType.MAC_ADDRESS,
            "00:11:22:33:44:55",
            reliability=Confidence.LOW,
        ),
        identifier(
            b,
            IdentifierType.HOSTNAME,
            "host",
            reliability=Confidence.VERY_HIGH,
        ),
    ]
    result = correlate(a, b, ao, bo)
    assert result.decision is CorrelationDecision.PROBABLY_SAME
    assert result.confidence is Confidence.LOW


def test_very_high_reliability_stable_mac_can_produce_very_high_confidence():
    a, b = asset("a"), asset("b")
    result = correlate(
        a,
        b,
        [
            identifier(
                a,
                IdentifierType.MAC_ADDRESS,
                "00:11:22:33:44:55",
                reliability=Confidence.VERY_HIGH,
            )
        ],
        [
            identifier(
                b,
                IdentifierType.MAC_ADDRESS,
                "00:11:22:33:44:55",
                reliability=Confidence.VERY_HIGH,
            )
        ],
    )
    assert result.decision is CorrelationDecision.PROBABLY_SAME
    assert result.confidence is Confidence.VERY_HIGH


def test_medium_contradiction_reduces_very_high_strong_support_confidence():
    a, b = asset("a"), asset("b")
    ao = [
        identifier(
            a,
            IdentifierType.MAC_ADDRESS,
            "00:11:22:33:44:55",
            reliability=Confidence.VERY_HIGH,
        ),
        identifier(a, IdentifierType.DEVICE_FAMILY, "linux"),
    ]
    bo = [
        identifier(
            b,
            IdentifierType.MAC_ADDRESS,
            "00:11:22:33:44:55",
            reliability=Confidence.VERY_HIGH,
        ),
        identifier(b, IdentifierType.DEVICE_FAMILY, "windows"),
    ]
    result = correlate(a, b, ao, bo)
    assert result.decision is CorrelationDecision.PROBABLY_SAME
    assert result.confidence is Confidence.HIGH


def test_medium_support_plus_medium_contradiction_is_inconclusive():
    a, b = asset("a"), asset("b")
    same = ServiceFingerprint("tcp", 22, fingerprint="key-x")
    result = correlate(a, b,
        [identifier(a, IdentifierType.SERVICE_FINGERPRINT, same), identifier(a, IdentifierType.DEVICE_FAMILY, "linux")],
        [identifier(b, IdentifierType.SERVICE_FINGERPRINT, same), identifier(b, IdentifierType.DEVICE_FAMILY, "windows")])
    assert result.decision is CorrelationDecision.INCONCLUSIVE


def test_vendor_derived_from_mac_is_not_independent_from_mac():
    a, b = asset("a"), asset("b")
    am = identifier(a, IdentifierType.MAC_ADDRESS, "00:11:22:33:44:55")
    bm = identifier(b, IdentifierType.MAC_ADDRESS, "00:11:22:33:44:55")
    av = identifier(a, IdentifierType.VENDOR_OUI, "Acme", derived=(am.observation_id,))
    bv = identifier(b, IdentifierType.VENDOR_OUI, "Acme", derived=(bm.observation_id,))
    result = correlate(a, b, [am, av], [bm, bv])
    assert result.decision is CorrelationDecision.PROBABLY_SAME
    assert {s.signal_family for s in result.supporting_signals} == {CorrelationSignalFamily.MAC_IDENTITY, CorrelationSignalFamily.VENDOR}


def test_product_and_version_from_one_banner_are_one_evidence_base():
    a, b = asset("a"), asset("b")
    ar, br = uuid4(), uuid4()
    af1 = identifier(a, IdentifierType.SERVICE_FINGERPRINT, ServiceFingerprint("tcp", 22, product="OpenSSH"), derived=(ar,))
    af2 = identifier(a, IdentifierType.SERVICE_FINGERPRINT, ServiceFingerprint("tcp", 22, version="9.6"), derived=(ar,))
    bf1 = identifier(b, IdentifierType.SERVICE_FINGERPRINT, ServiceFingerprint("tcp", 22, product="OpenSSH"), derived=(br,))
    bf2 = identifier(b, IdentifierType.SERVICE_FINGERPRINT, ServiceFingerprint("tcp", 22, version="9.6"), derived=(br,))
    result = correlate(a, b, [af1, af2], [bf1, bf2])
    assert result.decision is CorrelationDecision.POSSIBLY_SAME
    assert {s.signal_family for s in result.supporting_signals} == {CorrelationSignalFamily.SERVICE_IDENTITY}


def test_vendor_from_randomized_mac_is_not_correlated():
    a, b = asset("a"), asset("b")
    am = identifier(a, IdentifierType.MAC_ADDRESS, "02:11:22:33:44:55")
    bm = identifier(b, IdentifierType.MAC_ADDRESS, "06:11:22:33:44:55")
    av = identifier(a, IdentifierType.VENDOR_OUI, "Acme", derived=(am.observation_id,))
    bv = identifier(b, IdentifierType.VENDOR_OUI, "Acme", derived=(bm.observation_id,))
    assert correlate(a, b, [am, av], [bm, bv]).supporting_signals == ()


def test_vendor_with_multistep_randomized_mac_lineage_is_not_correlated():
    a, b = asset("a"), asset("b")
    am = identifier(a, IdentifierType.MAC_ADDRESS, "02:11:22:33:44:55")
    bm = identifier(b, IdentifierType.MAC_ADDRESS, "06:11:22:33:44:55")
    ai = identifier(
        a,
        IdentifierType.TIMING_PATTERN,
        "intermediate-a",
        derived=(am.observation_id,),
    )
    bi = identifier(
        b,
        IdentifierType.TIMING_PATTERN,
        "intermediate-b",
        derived=(bm.observation_id,),
    )
    av = identifier(
        a,
        IdentifierType.VENDOR_OUI,
        "Acme",
        derived=(ai.observation_id,),
    )
    bv = identifier(
        b,
        IdentifierType.VENDOR_OUI,
        "Acme",
        derived=(bi.observation_id,),
    )
    result = correlate(a, b, [am, ai, av], [bm, bi, bv])
    assert all(
        signal.signal_family is not CorrelationSignalFamily.VENDOR
        for signal in result.supporting_signals
    )


def test_vendor_with_multistep_stable_mac_lineage_may_be_correlated():
    a, b = asset("a"), asset("b")
    am = identifier(a, IdentifierType.MAC_ADDRESS, "00:11:22:33:44:55")
    bm = identifier(b, IdentifierType.MAC_ADDRESS, "10:11:22:33:44:55")
    ai = identifier(
        a,
        IdentifierType.TIMING_PATTERN,
        "intermediate-a",
        derived=(am.observation_id,),
    )
    bi = identifier(
        b,
        IdentifierType.TIMING_PATTERN,
        "intermediate-b",
        derived=(bm.observation_id,),
    )
    av = identifier(
        a,
        IdentifierType.VENDOR_OUI,
        "Acme",
        derived=(ai.observation_id,),
    )
    bv = identifier(
        b,
        IdentifierType.VENDOR_OUI,
        "Acme",
        derived=(bi.observation_id,),
    )
    result = correlate(a, b, [am, ai, av], [bm, bi, bv])
    assert any(
        signal.signal_family is CorrelationSignalFamily.VENDOR
        for signal in result.supporting_signals
    )


def test_unknown_lineage_uuid_is_retained_and_does_not_crash_vendor_correlation():
    a, b = asset("a"), asset("b")
    unknown_a, unknown_b = uuid4(), uuid4()
    av = identifier(
        a,
        IdentifierType.VENDOR_OUI,
        "Acme",
        derived=(unknown_a,),
    )
    bv = identifier(
        b,
        IdentifierType.VENDOR_OUI,
        "Acme",
        derived=(unknown_b,),
    )
    result = correlate(a, b, [av], [bv])
    vendor_signal = next(
        signal
        for signal in result.supporting_signals
        if signal.signal_family is CorrelationSignalFamily.VENDOR
    )
    assert set(vendor_signal.root_observation_ids) == {unknown_a, unknown_b}


def test_reversed_candidates_produce_equal_canonical_result():
    a, b = asset("a"), asset("b")
    ao = [identifier(a, IdentifierType.MAC_ADDRESS, "00:11:22:33:44:55")]
    bo = [identifier(b, IdentifierType.MAC_ADDRESS, "00:11:22:33:44:55")]
    forward = correlate(a, b, ao, bo)
    reverse = correlate(b, a, bo, ao)
    assert forward == reverse
    assert forward.left_asset_id == min(a.asset_id, b.asset_id, key=str)


def test_signal_timestamp_is_latest_contributing_timestamp_and_ids_are_sorted():
    a, b = asset("a"), asset("b")
    early = identifier(a, IdentifierType.HOSTNAME, "host", at=NOW - timedelta(hours=1))
    late = identifier(b, IdentifierType.HOSTNAME, "host", at=NOW)
    signal = correlate(a, b, [early], [late]).supporting_signals[0]
    assert signal.timestamp == NOW
    assert signal.supporting_observation_ids == tuple(sorted((early.observation_id, late.observation_id), key=str))


def test_stable_identity_gap_is_independent_of_ordinary_gap():
    a, b = asset("a"), asset("b")
    old = identifier(a, IdentifierType.MAC_ADDRESS, "00:11:22:33:44:55", at=NOW - timedelta(days=10))
    new = identifier(b, IdentifierType.MAC_ADDRESS, "00:11:22:33:44:55")
    policy = CorrelationPolicy(timedelta(days=30), timedelta(hours=1), timedelta(days=20))
    assert correlate(a, b, [old], [new], policy).decision is CorrelationDecision.PROBABLY_SAME
    restrictive = CorrelationPolicy(timedelta(days=30), timedelta(days=20), timedelta(hours=1))
    assert correlate(a, b, [old], [new], restrictive).decision is CorrelationDecision.INCONCLUSIVE


def test_expired_evidence_is_excluded_not_mutated():
    a, b = asset("a"), asset("b")
    old_a = identifier(a, IdentifierType.IP_ADDRESS, "192.0.2.1", at=NOW - timedelta(days=10))
    old_b = identifier(b, IdentifierType.IP_ADDRESS, "192.0.2.1", at=NOW - timedelta(days=10))
    result = correlate(a, b, [old_a], [old_b], CorrelationPolicy(timedelta(days=1), None, None))
    assert result.decision is CorrelationDecision.INCONCLUSIVE
    assert result.excluded_observation_ids == tuple(sorted((old_a.observation_id, old_b.observation_id), key=str))


def test_three_independent_weak_families_are_only_possible():
    a, b = asset("a"), asset("b")
    ao = [identifier(a, IdentifierType.IP_ADDRESS, "192.0.2.1"), identifier(a, IdentifierType.HOSTNAME, "host"), identifier(a, IdentifierType.TIMING_PATTERN, "day")]
    bo = [identifier(b, IdentifierType.IP_ADDRESS, "192.0.2.1"), identifier(b, IdentifierType.HOSTNAME, "host"), identifier(b, IdentifierType.TIMING_PATTERN, "day")]
    assert correlate(a, b, ao, bo).decision is CorrelationDecision.POSSIBLY_SAME
