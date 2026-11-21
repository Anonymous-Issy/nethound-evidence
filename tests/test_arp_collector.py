import ipaddress
from datetime import datetime, timezone
from uuid import uuid4

import pytest

from nethound_discovery import (
    ActiveDiscoveryAuthorization, ActiveDiscoveryCapability, ArpCollector,
    ArpCollectionResult, ArpPreflight, ArpReply, ArpTransportError,
    CollectionStatus, DiscoveryError, DiscoveryErrorType, RawArpReply,
)


NOW = datetime(2026, 8, 29, 12, 0, tzinfo=timezone.utc)


class FakeTransport:
    def __init__(self, replies=(), error=None):
        self.replies, self.error, self.calls = replies, error, []

    def exchange(self, target, interface, authorization):
        self.calls.append((target, interface, authorization))
        for reply in self.replies:
            if isinstance(reply, BaseException):
                raise reply
            yield reply
        if self.error:
            raise self.error


def authorization(network="192.168.1.0/24", capabilities=None):
    return ActiveDiscoveryAuthorization(
        uuid4(), NOW,
        frozenset({ActiveDiscoveryCapability.ARP} if capabilities is None else capabilities),
        (ipaddress.ip_network(network),), "authorized test scope",
    )


def collector(transport):
    return ArpCollector(transport, clock=lambda: NOW)


def test_successful_zero_reply_is_success_not_error():
    transport = FakeTransport()
    result = collector(transport).collect("192.168.1.0/24", "eth0", authorization())
    assert result.status is CollectionStatus.SUCCESS
    assert result.replies == result.errors == ()


def test_permission_and_transport_failures_are_explicit_errors():
    for error, expected in (
        (PermissionError("root required"), DiscoveryErrorType.PERMISSION_DENIED),
        (ArpTransportError("socket failed"), DiscoveryErrorType.TRANSPORT_ERROR),
    ):
        result = collector(FakeTransport(error=error)).collect(
            "192.168.1.0/24", None, authorization()
        )
        assert result.status is CollectionStatus.ERROR
        assert result.errors[0].error_type is expected


def test_strict_target_rejects_host_bits_without_calling_transport():
    transport = FakeTransport()
    result = collector(transport).collect("192.168.1.10/24", None, authorization())
    assert result.status is CollectionStatus.ERROR
    assert result.errors[0].error_type is DiscoveryErrorType.INVALID_TARGET
    assert transport.calls == []


def test_host_32_target_is_accepted_inside_authorized_scope():
    transport = FakeTransport()
    result = collector(transport).collect("192.168.1.10/32", None, authorization())
    assert result.status is CollectionStatus.SUCCESS
    assert transport.calls[0][0] == ipaddress.ip_network("192.168.1.10/32")


def test_success_result_preserves_canonical_target_and_normalized_interface():
    transport = FakeTransport([
        RawArpReply("192.168.1.10", "00:11:22:33:44:55")
    ])
    result = collector(transport).collect(
        "192.168.1.10/32", "  eth0  ", authorization()
    )
    assert result.status is CollectionStatus.SUCCESS
    assert result.target == "192.168.1.10/32"
    assert result.interface == "eth0"


def test_ipv6_and_out_of_scope_targets_are_rejected():
    for target, error in (
        ("2001:db8::/64", DiscoveryErrorType.INVALID_TARGET),
        ("192.168.2.0/24", DiscoveryErrorType.AUTHORIZATION_REQUIRED),
    ):
        transport = FakeTransport()
        result = collector(transport).collect(target, None, authorization())
        assert result.errors[0].error_type is error
        assert transport.calls == []


def test_arp_capability_and_nonempty_target_scope_are_required():
    for auth in (
        authorization(capabilities=set()),
        ActiveDiscoveryAuthorization(uuid4(), NOW,
            frozenset({ActiveDiscoveryCapability.ARP}), (), "empty scope"),
    ):
        transport = FakeTransport()
        result = collector(transport).collect("192.168.1.0/24", None, auth)
        assert result.errors[0].error_type is DiscoveryErrorType.AUTHORIZATION_REQUIRED
        assert transport.calls == []


def test_valid_reply_preserves_original_and_canonical_values():
    transport = FakeTransport([RawArpReply("192.168.1.010", "AA-BB-CC-DD-EE-FF")])
    # Leading-zero IPv4 is intentionally invalid under ipaddress semantics.
    result = collector(transport).collect("192.168.1.0/24", None, authorization())
    assert result.status is CollectionStatus.ERROR
    transport = FakeTransport([RawArpReply("192.168.1.10", "AA-BB-CC-DD-EE-FF")])
    result = collector(transport).collect("192.168.1.0/24", None, authorization())
    reply = result.replies[0]
    assert (reply.ip_address, reply.mac_address) == ("192.168.1.10", "aa:bb:cc:dd:ee:ff")
    assert reply.observed_mac_address == "AA-BB-CC-DD-EE-FF"


def test_partial_valid_and_malformed_batch_preserves_valid_facts():
    transport = FakeTransport([
        RawArpReply("192.168.1.10", "00:11:22:33:44:55"),
        RawArpReply("bad-ip", "bad-mac"),
        RawArpReply("192.168.1.11", "00:11:22:33:44:66"),
    ])
    result = collector(transport).collect("192.168.1.0/24", None, authorization())
    assert result.status is CollectionStatus.PARTIAL
    assert len(result.replies) == 2
    assert result.errors[0].reply_index == 1
    assert result.errors[0].error_type is DiscoveryErrorType.MALFORMED_REPLY


def test_valid_reply_followed_by_transport_failure_is_partial():
    transport = FakeTransport(
        [RawArpReply("192.168.1.10", "00:11:22:33:44:55")],
        ArpTransportError("late failure"),
    )
    result = collector(transport).collect("192.168.1.0/24", None, authorization())
    assert result.status is CollectionStatus.PARTIAL
    assert len(result.replies) == len(result.errors) == 1


def test_exact_canonical_facts_are_deduplicated():
    transport = FakeTransport([
        RawArpReply("192.168.1.10", "00:11:22:33:44:55"),
        RawArpReply("192.168.1.10", "00-11-22-33-44-55"),
    ])
    result = collector(transport).collect("192.168.1.0/24", None, authorization())
    assert len(result.replies) == 1


@pytest.mark.parametrize(
    "malformed",
    [RawArpReply(None, "00:11:22:33:44:66"),
     RawArpReply("192.168.1.11", 12345),
     object()],
)
def test_malformed_field_types_remain_per_reply_errors(malformed):
    transport = FakeTransport([
        RawArpReply("192.168.1.10", "00:11:22:33:44:55"),
        malformed,
        RawArpReply("192.168.1.12", "00:11:22:33:44:77"),
    ])
    result = collector(transport).collect("192.168.1.0/24", None, authorization())
    assert result.status is CollectionStatus.PARTIAL
    assert [reply.ip_address for reply in result.replies] == [
        "192.168.1.10", "192.168.1.12"
    ]
    assert result.errors[0].error_type is DiscoveryErrorType.MALFORMED_REPLY
    assert result.errors[0].reply_index == 1


@pytest.mark.parametrize("interface", ["", "   ", 123])
def test_invalid_interface_is_rejected_before_transport(interface):
    transport = FakeTransport()
    result = collector(transport).collect(
        "192.168.1.0/24", interface, authorization()
    )
    assert result.errors[0].error_type is DiscoveryErrorType.INVALID_INTERFACE
    assert transport.calls == []


def test_collect_preflight_rechecks_mismatched_authorization():
    transport = FakeTransport()
    collector_instance = collector(transport)
    auth_a = authorization("192.168.1.0/24")
    accepted = __import__(
        "nethound_discovery.authorization", fromlist=["preflight_arp"]
    ).preflight_arp("192.168.1.0/24", "eth0", auth_a)
    auth_b = authorization("192.168.2.0/24")
    result = collector_instance.collect_preflight(accepted, auth_b)
    assert result.status is CollectionStatus.ERROR
    assert result.errors[0].error_type is DiscoveryErrorType.AUTHORIZATION_REQUIRED
    assert transport.calls == []


def test_manually_constructed_preflight_cannot_bypass_authorization():
    transport = FakeTransport()
    fake = ArpPreflight(
        "10.0.0.0/24", ipaddress.ip_network("10.0.0.0/24"), "eth0", None
    )
    result = collector(transport).collect_preflight(fake, authorization())
    assert result.errors[0].error_type is DiscoveryErrorType.AUTHORIZATION_REQUIRED
    assert transport.calls == []


@pytest.mark.parametrize(
    ("target", "interface", "expected_error"),
    [
        ("bad", "eth0", DiscoveryErrorType.INVALID_TARGET),
        (ipaddress.ip_network("192.168.1.0/24"), 123,
         DiscoveryErrorType.INVALID_INTERFACE),
        (ipaddress.ip_network("192.168.1.0/24"), "   ",
         DiscoveryErrorType.INVALID_INTERFACE),
    ],
)
def test_malformed_manual_preflight_cannot_invoke_transport(
    target, interface, expected_error
):
    transport = FakeTransport()
    preflight = ArpPreflight("192.168.1.0/24", target, interface, None)
    result = collector(transport).collect_preflight(preflight, authorization())
    assert result.status is CollectionStatus.ERROR
    assert result.errors[0].error_type is expected_error
    assert transport.calls == []


def test_valid_manual_preflight_with_matching_authorization_invokes_transport():
    transport = FakeTransport([
        RawArpReply("192.168.1.10", "00:11:22:33:44:55")
    ])
    preflight = ArpPreflight(
        "192.168.1.0/24", ipaddress.ip_network("192.168.1.0/24"), "eth0", None
    )
    result = collector(transport).collect_preflight(preflight, authorization())
    assert result.status is CollectionStatus.SUCCESS
    assert len(transport.calls) == 1


def test_arp_reply_direct_construction_enforces_canonical_contract():
    with pytest.raises(ValueError, match="canonical"):
        ArpReply("192.168.1.10", "AA:BB:CC:DD:EE:FF", "x", "y", NOW)
    with pytest.raises(ValueError, match="nonblank"):
        ArpReply("192.168.1.10", "aa:bb:cc:dd:ee:ff", "", "y", NOW)


def test_authorization_model_rejects_invalid_core_fields():
    with pytest.raises(TypeError, match="UUID"):
        ActiveDiscoveryAuthorization(
            "bad", NOW, frozenset({ActiveDiscoveryCapability.ARP}),
            (ipaddress.ip_network("192.168.1.0/24"),), "reason"
        )
    with pytest.raises(TypeError, match="capabilities"):
        ActiveDiscoveryAuthorization(
            uuid4(), NOW, frozenset({"arp"}),
            (ipaddress.ip_network("192.168.1.0/24"),), "reason"
        )
    with pytest.raises(TypeError, match="IPv4Network"):
        ActiveDiscoveryAuthorization(
            uuid4(), NOW, frozenset({ActiveDiscoveryCapability.ARP}),
            [ipaddress.ip_network("192.168.1.0/24")], "reason"
        )


@pytest.mark.parametrize("invalid_authorization", [None, object(), "authorized"])
def test_invalid_authorization_object_is_rejected_without_transport(invalid_authorization):
    transport = FakeTransport()
    result = collector(transport).collect(
        "192.168.1.0/24", None, invalid_authorization
    )
    assert result.status is CollectionStatus.ERROR
    assert result.errors[0].error_type is DiscoveryErrorType.AUTHORIZATION_REQUIRED
    assert transport.calls == []


@pytest.mark.parametrize(
    "mac",
    ["ff:ff:ff:ff:ff:ff", "01:00:5e:00:00:01"],
)
def test_nonunicast_sender_mac_is_malformed_and_direct_model_rejects_it(mac):
    transport = FakeTransport([RawArpReply("192.168.1.10", mac)])
    result = collector(transport).collect("192.168.1.0/24", None, authorization())
    assert result.status is CollectionStatus.ERROR
    assert result.errors[0].error_type is DiscoveryErrorType.MALFORMED_REPLY
    with pytest.raises(ValueError, match="unicast"):
        ArpReply("192.168.1.10", mac, "192.168.1.10", mac, NOW)


@pytest.mark.parametrize(
    "mac",
    ["00:11:22:33:44:55", "02:11:22:33:44:55"],
)
def test_global_and_local_unicast_sender_macs_are_accepted(mac):
    result = collector(FakeTransport([
        RawArpReply("192.168.1.10", mac)
    ])).collect("192.168.1.0/24", None, authorization())
    assert result.status is CollectionStatus.SUCCESS
    assert result.replies[0].mac_address == mac


def test_multicast_reply_isolated_between_valid_replies():
    result = collector(FakeTransport([
        RawArpReply("192.168.1.10", "00:11:22:33:44:55"),
        RawArpReply("192.168.1.11", "01:00:5e:00:00:01"),
        RawArpReply("192.168.1.12", "02:11:22:33:44:77"),
    ])).collect("192.168.1.0/24", None, authorization())
    assert result.status is CollectionStatus.PARTIAL
    assert [reply.ip_address for reply in result.replies] == [
        "192.168.1.10", "192.168.1.12"
    ]
    assert result.errors[0].reply_index == 1


def test_collection_result_rejects_structurally_invalid_field_types():
    error = DiscoveryError(DiscoveryErrorType.TRANSPORT_ERROR, "failed")
    with pytest.raises(TypeError, match="CollectionStatus"):
        ArpCollectionResult("success", "192.168.1.0/24", None, (), (), NOW, NOW)
    with pytest.raises(TypeError, match="ArpReply"):
        ArpCollectionResult(CollectionStatus.SUCCESS, "192.168.1.0/24", None,
                            (object(),), (), NOW, NOW)
    with pytest.raises(TypeError, match="DiscoveryError"):
        ArpCollectionResult(CollectionStatus.ERROR, "192.168.1.0/24", None,
                            (), (object(),), NOW, NOW)
