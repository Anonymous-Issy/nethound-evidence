import builtins
import importlib
import ipaddress
import math
import sys
from datetime import datetime, timezone
from types import SimpleNamespace
from uuid import uuid4

import pytest

from nethound_discovery import (
    ActiveDiscoveryAuthorization,
    ActiveDiscoveryCapability,
    ArpCollector,
    ArpTransportError,
    CollectionStatus,
    DiscoveryErrorType,
    RawArpReply,
)
from nethound_discovery.scapy_arp_transport import ScapyArpTransport
import nethound_discovery.scapy_arp_transport as adapter_module
from scapy.all import ARP as ScapyARP
from scapy.all import Dot1AD, Dot1Q, Ether as ScapyEther, IP
from scapy.packet import Raw
from scapy.sendrecv import sndrcv
from scapy.sessions import DefaultSession
from scapy.supersocket import IterSocket


NOW = datetime(2026, 8, 29, 12, 0, tzinfo=timezone.utc)
TARGET = ipaddress.ip_network("192.168.50.0/24")


def authorization(scope="192.168.50.0/24"):
    return ActiveDiscoveryAuthorization(
        uuid4(), NOW, frozenset({ActiveDiscoveryCapability.ARP}),
        (ipaddress.ip_network(scope),), "adapter test authorization",
    )


class FakeLayer:
    def __init__(self, kind, fields, calls):
        self.kind, self.fields, self.calls = kind, fields, calls

    def __truediv__(self, other):
        self.calls.append(("layer", self, other))
        return (self, other)


class FakeInterface:
    def __init__(self, name="eth0", ip="192.168.50.2",
                 mac="00:11:22:33:44:55", ips=None):
        self.name = name
        self.network_name = name
        self.description = f"Fake {name}"
        self.ip = ip
        self.ips = {4: list(ips if ips is not None else ([ip] if ip else []))}
        self.mac = mac

    def __str__(self):
        return self.network_name


class FakeRoute:
    def __init__(self, interface, source_ip=None, returned_interface=None):
        self.interface = interface
        self.source_ip = source_ip if source_ip is not None else interface.ip
        self.returned_interface = returned_interface
        self.calls = []

    def route(self, destination, dev=None, verbose=0):
        self.calls.append((destination, dev, verbose))
        return (
            self.returned_interface or dev or self.interface,
            self.source_ip,
            "0.0.0.0",
        )


class FakeConf:
    def __init__(self, interface, **route_kwargs):
        self.route = FakeRoute(interface, **route_kwargs)


class FakeBackend:
    def __init__(self, answers=(), unanswered=(), error=None):
        self.answers = answers
        self.unanswered = unanswered
        self.error = error
        self.calls = []
        self.interface = FakeInterface()
        self.conf = FakeConf(self.interface)

    def Ether(self, **fields):
        self.calls.append(("Ether", fields))
        return FakeLayer("Ether", fields, self.calls)

    def ARP(self, **fields):
        self.calls.append(("ARP", fields))
        return FakeLayer("ARP", fields, self.calls)

    def srp(self, packet, **kwargs):
        self.calls.append(("srp", packet, kwargs))
        if self.error:
            raise self.error
        return self.answers, self.unanswered

    def loader_result(self):
        return (
            self.Ether, self.ARP, Dot1Q, Dot1AD, DefaultSession,
            self.conf, self.resolve_iface, self.srp,
        )

    def resolve_iface(self, interface):
        if interface is self.interface or interface in {
            self.interface.name, self.interface.network_name,
            self.interface.description,
        }:
            return self.interface
        raise ValueError(f"unknown interface {interface}")


def install_backend(monkeypatch, backend, load_calls=None):
    def load():
        if load_calls is not None:
            load_calls.append(True)
        return backend.loader_result()
    monkeypatch.setattr(adapter_module, "_load_scapy", load)


def response(ip="192.168.50.10", mac="AA-BB-CC-DD-EE-FF"):
    return (object(), SimpleNamespace(psrc=ip, hwsrc=mac))


def test_module_import_and_construction_do_not_import_scapy(monkeypatch):
    original_import = builtins.__import__

    def guarded_import(name, *args, **kwargs):
        if name.startswith("scapy"):
            raise AssertionError("Scapy imported eagerly")
        return original_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", guarded_import)
    importlib.reload(adapter_module)
    assert adapter_module.ScapyArpTransport() == adapter_module.ScapyArpTransport()


def test_authorized_exchange_loads_backend_only_when_iteration_begins(monkeypatch):
    backend, loads = FakeBackend(), []
    install_backend(monkeypatch, backend, loads)
    values = ScapyArpTransport().exchange(TARGET, None, authorization())
    assert loads == []
    assert list(values) == []
    assert loads == [True]


@pytest.mark.parametrize(
    ("target", "auth"),
    [
        ("192.168.50.0/24", authorization()),
        (TARGET, None),
        (TARGET, authorization("10.0.0.0/24")),
    ],
)
def test_invalid_authorization_or_target_fails_before_backend_loading(
    monkeypatch, target, auth
):
    loads = []
    install_backend(monkeypatch, FakeBackend(), loads)
    with pytest.raises(ArpTransportError):
        list(ScapyArpTransport().exchange(target, None, auth))
    assert loads == []


@pytest.mark.parametrize("interface", ["", "   ", " eth0", "eth0 ", 123])
def test_invalid_interface_fails_before_backend_loading(monkeypatch, interface):
    loads = []
    install_backend(monkeypatch, FakeBackend(), loads)
    with pytest.raises(ArpTransportError):
        list(ScapyArpTransport().exchange(TARGET, interface, authorization()))
    assert loads == []


@pytest.mark.parametrize("interface", [None, "eth0"])
def test_valid_interface_pins_same_resolved_iface(monkeypatch, interface):
    backend = FakeBackend()
    install_backend(monkeypatch, backend)
    assert list(ScapyArpTransport().exchange(TARGET, interface, authorization())) == []
    kwargs = next(call[2] for call in backend.calls if call[0] == "srp")
    assert kwargs["iface"] is backend.interface
    route_call = backend.conf.route.calls[0]
    assert route_call[1] is (backend.interface if interface else None)


def test_default_and_custom_configuration():
    assert (ScapyArpTransport().timeout, ScapyArpTransport().retry) == (3.0, 1)
    custom = ScapyArpTransport(timeout=0.25, retry=0)
    assert (custom.timeout, custom.retry) == (0.25, 0)


@pytest.mark.parametrize("timeout", [0, -1, math.nan, math.inf, -math.inf, True, "3"])
def test_invalid_timeout_rejected(timeout):
    with pytest.raises((TypeError, ValueError)):
        ScapyArpTransport(timeout=timeout)


@pytest.mark.parametrize("retry", [-1, True, 1.5, "1"])
def test_invalid_retry_rejected(retry):
    with pytest.raises((TypeError, ValueError)):
        ScapyArpTransport(retry=retry)


def test_packet_shape_srp_options_and_raw_translation(monkeypatch):
    backend = FakeBackend([response(), response("192.168.50.11", "00:11:22:33:44:66")])
    install_backend(monkeypatch, backend)
    replies = list(ScapyArpTransport(timeout=1.5, retry=2).exchange(
        TARGET, "eth0", authorization()
    ))
    ether = next(call for call in backend.calls if call[0] == "Ether")
    arp = next(call for call in backend.calls if call[0] == "ARP")
    layers = [call for call in backend.calls if call[0] == "layer"]
    srp_calls = [call for call in backend.calls if call[0] == "srp"]
    assert ether[1] == {
        "src": "00:11:22:33:44:55", "dst": "ff:ff:ff:ff:ff:ff"
    }
    assert arp[1] == {
        "hwsrc": "00:11:22:33:44:55", "psrc": "192.168.50.2",
        "pdst": [f"192.168.50.{value}" for value in range(1, 255)],
    }
    assert len(layers) == len(srp_calls) == 1
    assert srp_calls[0][2]["timeout"] == 1.5
    assert srp_calls[0][2]["retry"] == 2
    assert srp_calls[0][2]["verbose"] == 0
    assert srp_calls[0][2]["multi"] is True
    assert srp_calls[0][2]["iface"] is backend.interface
    assert isinstance(srp_calls[0][2]["session"], DefaultSession)
    assert [(r.ip_address, r.mac_address) for r in replies] == [
        ("192.168.50.10", "AA-BB-CC-DD-EE-FF"),
        ("192.168.50.11", "00:11:22:33:44:66"),
    ]


@pytest.mark.parametrize(
    ("cidr", "expected"),
    [
        ("192.168.20.0/24", [f"192.168.20.{value}" for value in range(1, 255)]),
        ("192.168.20.0/30", ["192.168.20.1", "192.168.20.2"]),
        ("192.168.20.0/31", ["192.168.20.0", "192.168.20.1"]),
        ("192.168.20.1/32", ["192.168.20.1"]),
    ],
)
def test_transport_expands_only_bounded_usable_hosts(monkeypatch, cidr, expected):
    target = ipaddress.ip_network(cidr)
    backend = FakeBackend()
    backend.interface.ip = expected[0]
    backend.interface.ips[4] = [expected[0]]
    backend.conf.route.source_ip = expected[0]
    install_backend(monkeypatch, backend)
    list(ScapyArpTransport().exchange(target, None, authorization(cidr)))
    destinations = next(call[1]["pdst"] for call in backend.calls if call[0] == "ARP")
    assert destinations == expected
    assert all(ipaddress.ip_address(value) in target for value in destinations)


def test_oversized_target_fails_before_backend_loading_or_partial_scan(monkeypatch):
    target = ipaddress.ip_network("192.168.20.0/23")
    loads = []
    backend = FakeBackend()
    install_backend(monkeypatch, backend, loads)
    with pytest.raises(ArpTransportError, match="expansion limit"):
        list(ScapyArpTransport().exchange(target, None, authorization(str(target))))
    assert loads == []
    assert backend.calls == []


@pytest.mark.parametrize(
    "received",
    [SimpleNamespace(hwsrc="00:11:22:33:44:55"),
     SimpleNamespace(psrc="192.168.50.10"), object()],
)
def test_missing_response_fields_become_untrusted_none(monkeypatch, received):
    backend = FakeBackend([(object(), received)])
    install_backend(monkeypatch, backend)
    reply = list(ScapyArpTransport().exchange(TARGET, None, authorization()))[0]
    assert reply.ip_address is getattr(received, "psrc", None)
    assert reply.mac_address is getattr(received, "hwsrc", None)


def test_unanswered_packets_never_become_replies(monkeypatch):
    backend = FakeBackend([], unanswered=[object(), object()])
    install_backend(monkeypatch, backend)
    assert list(ScapyArpTransport().exchange(TARGET, None, authorization())) == []


def test_import_failure_is_transport_error(monkeypatch):
    def unavailable():
        raise ModuleNotFoundError("No module named 'scapy'")
    monkeypatch.setattr(adapter_module, "_load_scapy", unavailable)
    with pytest.raises(ArpTransportError, match="not installed"):
        list(ScapyArpTransport().exchange(TARGET, None, authorization()))


@pytest.mark.parametrize("error", [RuntimeError("backend"), OSError("socket")])
def test_backend_failures_are_not_empty_success(monkeypatch, error):
    backend = FakeBackend(error=error)
    install_backend(monkeypatch, backend)
    with pytest.raises((ArpTransportError, OSError)):
        list(ScapyArpTransport().exchange(TARGET, None, authorization()))


def test_permission_error_is_preserved(monkeypatch):
    backend = FakeBackend(error=PermissionError("administrator required"))
    install_backend(monkeypatch, backend)
    with pytest.raises(PermissionError):
        list(ScapyArpTransport().exchange(TARGET, None, authorization()))


class FailingAnswers:
    def __iter__(self):
        yield response()
        raise RuntimeError("iteration failed")


def test_midstream_failure_occurs_after_prior_reply(monkeypatch):
    backend = FakeBackend(FailingAnswers())
    install_backend(monkeypatch, backend)
    iterator = iter(ScapyArpTransport().exchange(TARGET, None, authorization()))
    assert next(iterator).ip_address == "192.168.50.10"
    with pytest.raises(ArpTransportError):
        next(iterator)


def test_fake_adapter_integrates_with_collector_success(monkeypatch):
    backend = FakeBackend([response()])
    install_backend(monkeypatch, backend)
    result = ArpCollector(
        ScapyArpTransport(), clock=lambda: NOW
    ).collect(str(TARGET), None, authorization())
    assert result.status is CollectionStatus.SUCCESS
    assert result.replies[0].mac_address == "aa:bb:cc:dd:ee:ff"


def test_fake_adapter_integrates_permission_failure(monkeypatch):
    backend = FakeBackend(error=PermissionError("denied"))
    install_backend(monkeypatch, backend)
    result = ArpCollector(
        ScapyArpTransport(), clock=lambda: NOW
    ).collect(str(TARGET), None, authorization())
    assert result.status is CollectionStatus.ERROR
    assert result.errors[0].error_type is DiscoveryErrorType.PERMISSION_DENIED


def test_fake_adapter_malformed_then_valid_is_partial(monkeypatch):
    backend = FakeBackend([
        (object(), SimpleNamespace(hwsrc="00:11:22:33:44:55")),
        response(),
    ])
    install_backend(monkeypatch, backend)
    result = ArpCollector(
        ScapyArpTransport(), clock=lambda: NOW
    ).collect(str(TARGET), None, authorization())
    assert result.status is CollectionStatus.PARTIAL
    assert len(result.replies) == len(result.errors) == 1
    assert result.errors[0].error_type is DiscoveryErrorType.MALFORMED_REPLY


LOCAL_IP = "192.168.50.2"
LOCAL_MAC = "00:11:22:33:44:55"
REMOTE_IP = "192.168.50.10"
REMOTE_MAC = "66:77:88:99:aa:bb"


def scapy_request():
    return (
        ScapyEther(src=LOCAL_MAC, dst="ff:ff:ff:ff:ff:ff")
        / ScapyARP(
            op=1, psrc=LOCAL_IP, hwsrc=LOCAL_MAC,
            pdst=REMOTE_IP, hwdst="00:00:00:00:00:00",
        )
    )


def scapy_reply(*, tags=1, op=2, psrc=REMOTE_IP, pdst=LOCAL_IP,
                hwsrc=REMOTE_MAC, hwdst=LOCAL_MAC, ether_dst=LOCAL_MAC):
    packet = ScapyEther(src=REMOTE_MAC, dst=ether_dst)
    for index in range(tags):
        packet /= Dot1Q(vlan=100 + index)
    packet /= ScapyARP(
        op=op, psrc=psrc, hwsrc=hwsrc, pdst=pdst, hwdst=hwdst,
    )
    return packet / Raw(b"padding")


def matching_session(request, target=TARGET):
    return adapter_module._make_vlan_matching_session(
        Ether=ScapyEther, ARP=ScapyARP, Dot1Q=Dot1Q, Dot1AD=Dot1AD,
        DefaultSession=DefaultSession, target=target, request=request,
    )


def test_normal_untagged_arp_reply_is_not_rewritten():
    request = scapy_request()
    reply = scapy_reply(tags=0)
    assert matching_session(request).process(reply) is reply
    assert reply.answers(request)


@pytest.mark.parametrize("tag_count", [1, 2])
def test_vlan_arp_reply_gets_matching_view_without_mutating_original(tag_count):
    request = scapy_request()
    reply = scapy_reply(tags=tag_count)
    reply.time = 123.5
    reply.sniffed_on = "fake-wifi"
    original_bytes = bytes(reply)
    original_layers = reply.layers()

    normalized = matching_session(request).process(reply)

    assert normalized is not reply
    assert bytes(reply) == original_bytes
    assert reply.layers() == original_layers
    assert normalized.layers()[0:2] == [ScapyEther, ScapyARP]
    assert normalized.hashret() == request.hashret()
    assert normalized.answers(request)
    assert normalized.time == 123.5
    assert normalized.sniffed_on == "fake-wifi"
    for field in ("op", "psrc", "pdst", "hwsrc", "hwdst"):
        assert getattr(normalized[ScapyARP], field) == getattr(reply[ScapyARP], field)


def test_case_c_packet_structure_is_normalized_for_matching():
    request = (
        ScapyEther(src="28:7f:cf:b0:2f:f7", dst="ff:ff:ff:ff:ff:ff")
        / ScapyARP(
            op=1, psrc="10.250.241.206", hwsrc="28:7f:cf:b0:2f:f7",
            pdst="10.250.240.254", hwdst="00:00:00:00:00:00",
        )
    )
    reply = (
        ScapyEther(src="3c:fa:30:b2:a2:30", dst="28:7f:cf:b0:2f:f7")
        / Dot1Q(vlan=1)
        / ScapyARP(
            op=2, psrc="10.250.240.254", hwsrc="3c:fa:30:b2:a2:30",
            pdst="10.250.241.206", hwdst="28:7f:cf:b0:2f:f7",
        )
        / Raw(b"padding")
    )
    target = ipaddress.ip_network("10.250.240.254/32")
    assert not reply.answers(request)
    normalized = matching_session(request, target).process(reply)
    assert normalized.hashret() == request.hashret()
    assert normalized.answers(request)


def test_explicit_dot1ad_vlan_layer_is_supported():
    request = scapy_request()
    reply = (
        ScapyEther(src=REMOTE_MAC, dst=LOCAL_MAC)
        / Dot1AD(vlan=200)
        / ScapyARP(
            op=2, psrc=REMOTE_IP, hwsrc=REMOTE_MAC,
            pdst=LOCAL_IP, hwdst=LOCAL_MAC,
        )
    )
    normalized = matching_session(request).process(reply)
    assert normalized is not reply
    assert normalized.hashret() == request.hashret()
    assert normalized.answers(request)


@pytest.mark.parametrize(
    "reply",
    [
        scapy_reply(op=1),
        scapy_reply(psrc="192.168.51.10"),
        scapy_reply(pdst="192.168.50.99"),
        scapy_reply(hwdst="00:aa:bb:cc:dd:ee"),
        scapy_reply(ether_dst="00:aa:bb:cc:dd:ee"),
        scapy_reply(psrc="not-an-ip"),
    ],
)
def test_noncorresponding_vlan_arp_is_not_normalized(reply):
    assert matching_session(scapy_request()).process(reply) is reply


def test_non_arp_or_unsupported_intermediate_layer_is_not_normalized():
    request = scapy_request()
    vlan_ip = ScapyEther() / Dot1Q(vlan=1) / IP(dst=REMOTE_IP)
    unsupported = ScapyEther() / IP(dst=REMOTE_IP) / ScapyARP(
        op=2, psrc=REMOTE_IP, pdst=LOCAL_IP,
        hwsrc=REMOTE_MAC, hwdst=LOCAL_MAC,
    )
    session = matching_session(request)
    assert session.process(vlan_ip) is vlan_ip
    assert session.process(unsupported) is unsupported


class SemanticFakeBackend:
    def __init__(self, replies=(), error=None):
        self.replies, self.error, self.calls = replies, error, []
        self.interface = FakeInterface()
        self.conf = FakeConf(self.interface)

    def srp(self, packet, **kwargs):
        self.calls.append((packet, kwargs))
        packet[ScapyEther].src = LOCAL_MAC
        packet[ScapyARP].psrc = LOCAL_IP
        packet[ScapyARP].hwsrc = LOCAL_MAC
        packet[ScapyARP].pdst = REMOTE_IP
        if self.error:
            raise self.error
        answered = [
            (packet, kwargs["session"].process(reply)) for reply in self.replies
        ]
        return answered, ()

    def loader_result(self):
        return (
            ScapyEther, ScapyARP, Dot1Q, Dot1AD, DefaultSession,
            self.conf, self.resolve_iface, self.srp,
        )

    def resolve_iface(self, interface):
        return self.interface


def test_transport_preserves_duplicate_backend_order(monkeypatch):
    backend = SemanticFakeBackend([
        scapy_reply(), scapy_reply(hwsrc="66:77:88:99:aa:bc"), scapy_reply(),
    ])
    install_backend(monkeypatch, backend)
    values = list(ScapyArpTransport().exchange(TARGET, None, authorization()))
    assert [value.mac_address for value in values] == [
        REMOTE_MAC, "66:77:88:99:aa:bc", REMOTE_MAC,
    ]
    assert backend.calls[0][1]["timeout"] == 3.0
    assert backend.calls[0][1]["retry"] == 1


def test_post_match_rejects_unrelated_answered_packets(monkeypatch):
    backend = SemanticFakeBackend([
        scapy_reply(psrc="192.168.51.10"),
        scapy_reply(pdst="192.168.50.99"),
        scapy_reply(hwdst="00:aa:bb:cc:dd:ee"),
        scapy_reply(),
    ])
    install_backend(monkeypatch, backend)
    values = list(ScapyArpTransport().exchange(TARGET, None, authorization()))
    assert [(value.ip_address, value.mac_address) for value in values] == [
        (REMOTE_IP, REMOTE_MAC)
    ]


def test_malformed_sender_mac_remains_collector_responsibility(monkeypatch):
    backend = SemanticFakeBackend([scapy_reply(hwsrc="malformed-mac")])
    install_backend(monkeypatch, backend)
    result = ArpCollector(
        ScapyArpTransport(), clock=lambda: NOW
    ).collect(str(TARGET), None, authorization())
    assert result.status is CollectionStatus.ERROR
    assert result.errors[0].error_type is DiscoveryErrorType.MALFORMED_REPLY


@pytest.mark.parametrize(
    "mac",
    [None, "bad-mac", "00:00:00:00:00:00", "01:00:5e:00:00:01",
     "ff:ff:ff:ff:ff:ff"],
)
def test_invalid_selected_interface_mac_fails_before_srp(monkeypatch, mac):
    backend = FakeBackend()
    backend.interface.mac = mac
    install_backend(monkeypatch, backend)
    with pytest.raises(ArpTransportError, match="unicast MAC"):
        list(ScapyArpTransport().exchange(TARGET, "eth0", authorization()))
    assert not any(call[0] == "srp" for call in backend.calls)


@pytest.mark.parametrize("source_ip", [None, "0.0.0.0", "bad-ip", "::1"])
def test_invalid_route_source_ip_fails_before_srp(monkeypatch, source_ip):
    backend = FakeBackend()
    backend.conf.route.source_ip = source_ip
    install_backend(monkeypatch, backend)
    with pytest.raises(ArpTransportError, match="source IPv4"):
        list(ScapyArpTransport().exchange(TARGET, "eth0", authorization()))
    assert not any(call[0] == "srp" for call in backend.calls)


def test_route_interface_mismatch_fails_before_srp(monkeypatch):
    backend = FakeBackend()
    backend.conf.route.returned_interface = FakeInterface("other")
    install_backend(monkeypatch, backend)
    with pytest.raises(ArpTransportError, match="does not match"):
        list(ScapyArpTransport().exchange(TARGET, "eth0", authorization()))
    assert not any(call[0] == "srp" for call in backend.calls)


def test_route_source_must_belong_to_selected_interface_metadata(monkeypatch):
    backend = FakeBackend()
    backend.conf.route.source_ip = "192.168.50.99"
    install_backend(monkeypatch, backend)
    with pytest.raises(ArpTransportError, match="does not belong"):
        list(ScapyArpTransport().exchange(TARGET, "eth0", authorization()))


def test_multiple_ipv4_addresses_use_route_selected_source(monkeypatch):
    backend = FakeBackend()
    backend.interface.ips[4] = ["192.168.50.2", "192.168.50.3"]
    backend.conf.route.source_ip = "192.168.50.3"
    install_backend(monkeypatch, backend)
    list(ScapyArpTransport().exchange(TARGET, "eth0", authorization()))
    arp_fields = next(call[1] for call in backend.calls if call[0] == "ARP")
    assert arp_fields["psrc"] == "192.168.50.3"


def test_multiple_interface_host_uses_only_explicit_selection(monkeypatch):
    backend = FakeBackend()
    other = FakeInterface("other", "10.0.0.2", "02:aa:bb:cc:dd:ee")
    resolved = []

    def resolve(value):
        resolved.append(value)
        return backend.interface if value == "eth0" else other

    backend.resolve_iface = resolve
    install_backend(monkeypatch, backend)
    list(ScapyArpTransport().exchange(TARGET, "eth0", authorization()))
    assert resolved == ["eth0"]
    assert backend.conf.route.calls[0][1] is backend.interface
    srp_kwargs = next(call[2] for call in backend.calls if call[0] == "srp")
    assert srp_kwargs["iface"] is backend.interface


def test_interface_none_uses_one_route_selected_interface(monkeypatch):
    backend = FakeBackend()
    install_backend(monkeypatch, backend)
    list(ScapyArpTransport().exchange(TARGET, None, authorization()))
    assert backend.conf.route.calls == [("192.168.50.0", None, 0)]
    kwargs = next(call[2] for call in backend.calls if call[0] == "srp")
    assert kwargs["iface"] is backend.interface


def test_interface_resolution_failure_prevents_srp(monkeypatch):
    backend = FakeBackend()

    def fail(_value):
        raise ValueError("metadata unavailable")

    backend.resolve_iface = fail
    install_backend(monkeypatch, backend)
    with pytest.raises(ArpTransportError, match="metadata"):
        list(ScapyArpTransport().exchange(TARGET, "eth0", authorization()))
    assert not any(call[0] == "srp" for call in backend.calls)


@pytest.mark.parametrize(
    ("reply", "expected_reason"),
    [
        (scapy_reply(op=1), "wrong_arp_opcode"),
        (scapy_reply(psrc="bad-ip"), "malformed_sender_ip"),
        (scapy_reply(psrc="192.168.51.10"), "sender_ip_outside_target"),
        (scapy_reply(pdst="192.168.50.99"), "protocol_destination_mismatch"),
        (scapy_reply(hwdst="00:aa:bb:cc:dd:ee"),
         "arp_hardware_destination_mismatch"),
        (scapy_reply(ether_dst="00:aa:bb:cc:dd:ee"),
         "ethernet_destination_mismatch"),
    ],
)
def test_session_diagnostics_record_bounded_rejection_reason(reply, expected_reason):
    diagnostics = adapter_module._ExchangeDiagnostics()
    session = adapter_module._make_vlan_matching_session(
        Ether=ScapyEther, ARP=ScapyARP, Dot1Q=Dot1Q, Dot1AD=Dot1AD,
        DefaultSession=DefaultSession, target=TARGET, request=scapy_request(),
        diagnostics=diagnostics,
    )
    assert session.process(reply) is reply
    snapshot = diagnostics.snapshot()
    assert snapshot.counts == ((expected_reason, 1),)
    assert snapshot.exception_type is None


class OfflineSendSocket:
    def __init__(self):
        self.sent = []

    def send(self, packet):
        self.sent.append(packet)
        return len(bytes(packet))


def real_sndrcv(request, reply, *, session=None):
    sender = OfflineSendSocket()
    answered, unanswered = sndrcv(
        sender, request, rcv_pks=IterSocket(iter([reply])),
        timeout=0.01, retry=0, verbose=0, threaded=False,
        session=session,
    )
    return sender, answered, unanswered


def real_sndrcv_many(request, replies, *, session=None, multi=True):
    sender = OfflineSendSocket()
    answered, unanswered = sndrcv(
        sender, request, rcv_pks=IterSocket(iter(replies)),
        timeout=0.01, retry=0, verbose=0, threaded=False,
        session=session, multi=multi,
    )
    return sender, answered, unanswered


def test_real_sndrcv_without_session_cannot_match_tagged_reply():
    request, reply = scapy_request(), scapy_reply()
    sender, answered, unanswered = real_sndrcv(request, reply)
    assert len(sender.sent) == 1
    assert request.hashret() != reply.hashret()
    assert len(answered) == 0
    assert len(unanswered) == 1


@pytest.mark.parametrize("tag_count", [1, 2])
def test_real_sndrcv_uses_production_session_before_matching(tag_count):
    request, reply = scapy_request(), scapy_reply(tags=tag_count)
    original_bytes, original_layers = bytes(reply), tuple(reply.layers())
    diagnostics = adapter_module._ExchangeDiagnostics()
    session = adapter_module._make_vlan_matching_session(
        Ether=ScapyEther, ARP=ScapyARP, Dot1Q=Dot1Q, Dot1AD=Dot1AD,
        DefaultSession=DefaultSession, target=TARGET, request=request,
        diagnostics=diagnostics,
    )
    sender, answered, unanswered = real_sndrcv(request, reply, session=session)
    assert len(sender.sent) == 1
    assert diagnostics.snapshot().counts == (("normalized", 1),)
    assert len(answered) == 1
    assert len(unanswered) == 0
    assert answered[0][1].hashret() == request.hashret()
    assert answered[0][1].answers(request)
    assert bytes(reply) == original_bytes
    assert tuple(reply.layers()) == original_layers
    assert reply.haslayer(Dot1Q)


def test_real_sndrcv_multi_retains_two_macs_for_one_untagged_request():
    request = scapy_request()
    replies = [
        scapy_reply(tags=0, hwsrc=REMOTE_MAC),
        scapy_reply(tags=0, hwsrc="66:77:88:99:aa:bc"),
    ]
    sender, answered, unanswered = real_sndrcv_many(request, replies)
    assert len(sender.sent) == 1
    assert len(answered) == 2
    assert len(unanswered) == 0
    assert [record[1][ScapyARP].hwsrc for record in answered] == [
        REMOTE_MAC, "66:77:88:99:aa:bc",
    ]


def test_real_sndrcv_vlan_multi_retains_both_and_preserves_originals():
    request = scapy_request()
    replies = [
        scapy_reply(hwsrc=REMOTE_MAC),
        scapy_reply(hwsrc="66:77:88:99:aa:bc"),
    ]
    originals = [(bytes(reply), tuple(reply.layers())) for reply in replies]
    diagnostics = adapter_module._ExchangeDiagnostics()
    session = adapter_module._make_vlan_matching_session(
        Ether=ScapyEther, ARP=ScapyARP, Dot1Q=Dot1Q, Dot1AD=Dot1AD,
        DefaultSession=DefaultSession, target=TARGET, request=request,
        diagnostics=diagnostics,
    )
    _sender, answered, unanswered = real_sndrcv_many(
        request, replies, session=session,
    )
    assert len(answered) == 2
    assert len(unanswered) == 0
    assert diagnostics.snapshot().counts == (("normalized", 2),)
    assert [record[1][ScapyARP].hwsrc for record in answered] == [
        REMOTE_MAC, "66:77:88:99:aa:bc",
    ]
    for reply, (original_bytes, original_layers) in zip(replies, originals):
        assert bytes(reply) == original_bytes
        assert tuple(reply.layers()) == original_layers
        assert reply.haslayer(Dot1Q)


class RawReplyTransport:
    def __init__(self, replies):
        self.replies = replies

    def exchange(self, target, interface, authorization):
        return iter(self.replies)


def test_collector_collapses_exact_duplicates_but_preserves_conflicting_macs():
    replies = [
        RawArpReply(REMOTE_IP, REMOTE_MAC),
        RawArpReply(REMOTE_IP, REMOTE_MAC),
        RawArpReply(REMOTE_IP, REMOTE_MAC),
        RawArpReply(REMOTE_IP, "66:77:88:99:aa:bc"),
    ]
    result = ArpCollector(
        RawReplyTransport(replies), clock=lambda: NOW,
    ).collect(str(TARGET), None, authorization())
    assert result.status is CollectionStatus.SUCCESS
    assert [(reply.ip_address, reply.mac_address) for reply in result.replies] == [
        (REMOTE_IP, REMOTE_MAC),
        (REMOTE_IP, "66:77:88:99:aa:bc"),
    ]


class RealSndrcvBackend(SemanticFakeBackend):
    def __init__(self, reply):
        super().__init__([reply])

    def srp(self, packet, **kwargs):
        self.calls.append((packet, kwargs))
        return sndrcv(
            OfflineSendSocket(), packet,
            rcv_pks=IterSocket(iter(self.replies)),
            timeout=0.01, retry=0, verbose=0, threaded=False,
            session=kwargs["session"],
        )


def test_session_processing_failure_becomes_transport_error(monkeypatch):
    backend = RealSndrcvBackend(scapy_reply())
    install_backend(monkeypatch, backend)
    original_usable_ip = adapter_module._usable_ip

    def fail_on_remote(value):
        if value == REMOTE_IP:
            raise RuntimeError("controlled session failure")
        return original_usable_ip(value)

    monkeypatch.setattr(adapter_module, "_usable_ip", fail_on_remote)
    transport = ScapyArpTransport()
    with pytest.raises(ArpTransportError, match="session processing failed") as exc:
        list(transport.exchange(TARGET, None, authorization()))
    assert isinstance(exc.value.__cause__, RuntimeError)
    assert transport._last_diagnostics.exception_type == "RuntimeError"
    assert ("session_processing_exception", 1) in transport._last_diagnostics.counts
