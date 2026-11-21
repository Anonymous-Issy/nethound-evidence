import ast
import inspect
import math
import socket
import struct
from datetime import datetime, timedelta, timezone, tzinfo
from ipaddress import IPv4Address, IPv6Address
from uuid import UUID

import pytest

import nethound_dns_transport.udp as udp
from nethound_dns_transport import (
    DnsUdpSemanticTransport, DnsUdpTransportError, DnsUdpTransportErrorCode,
)
from nethound_name_collection import (
    DnsPtrSemanticRequest, DnsPtrSemanticResponse, DnsQueryType,
    DnsSemanticAnswer, PtrSemanticAnswer, ResolverEndpoint,
    SelectedCollectionInterface, SemanticResponseOutcome,
)


NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
REQUEST_ID = UUID("00000000-0000-0000-0000-000000000001")


@pytest.fixture(autouse=True)
def forbid_real_socket(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("real socket")
    monkeypatch.setattr(socket, "socket", forbidden)


def name(text):
    if text == ".":
        return b"\0"
    return b"".join(bytes((len(x),)) + x for x in text.encode("ascii").split(b".")) + b"\0"


TYPE = {DnsQueryType.A: 1, DnsQueryType.CNAME: 5, DnsQueryType.PTR: 12, DnsQueryType.AAAA: 28}


def response(query_type=DnsQueryType.A, *, ident=123, flags=0x8180,
             qname="host.example", questions=1, qclass=1, qtype=None, answers=()):
    question = name(qname) + struct.pack("!HH", TYPE[query_type] if qtype is None else qtype, qclass)
    return (struct.pack("!HHHHHH", ident, flags, questions, len(answers), 0, 0)
            + (question if questions else b"") + b"".join(answers))


def rr(kind, value, *, owner=b"\xc0\x0c", ttl=60, cls=1):
    return owner + struct.pack("!HHIH", kind, cls, ttl, len(value)) + value


class FakeSocket:
    def __init__(self, receives=(), *, failure=None):
        self.receives = list(receives)
        self.failure = failure
        self.binds = []
        self.sends = []
        self.timeouts = []
        self.recv_sizes = []
        self.closed = 0

    def bind(self, address):
        if self.failure == "bind": raise OSError("secret")
        self.binds.append(address)

    def sendto(self, payload, destination):
        if self.failure == "send": raise OSError("secret")
        self.sends.append((payload, destination))
        return len(payload)

    def settimeout(self, value):
        self.timeouts.append(value)

    def recvfrom(self, size):
        self.recv_sizes.append(size)
        if self.failure == "receive": raise OSError("secret")
        if self.failure == "timeout": raise TimeoutError("secret")
        item = self.receives.pop(0)
        if isinstance(item, BaseException): raise item
        return item

    def close(self):
        self.closed += 1


class Factory:
    def __init__(self, sock=None, *, failure=False):
        self.sock = sock
        self.failure = failure
        self.calls = []

    def __call__(self, family, kind):
        self.calls.append((family, kind))
        if self.failure: raise OSError("secret")
        return self.sock


class Clock:
    def __init__(self, values=(0.0, 0.0)):
        self.values = list(values)
    def __call__(self):
        value = self.values.pop(0) if len(self.values) > 1 else self.values[0]
        if isinstance(value, BaseException):
            raise value
        return value


def request(query_type=DnsQueryType.A, *, query_name="host.example",
            resolver="192.0.2.53", local="192.0.2.10", port=53):
    return DnsPtrSemanticRequest(
        REQUEST_ID, ResolverEndpoint(resolver, port),
        SelectedCollectionInterface("eth0", local), query_name, query_type,
    )


def transport(sock, *, ident=123, clock=None):
    factory = Factory(sock)
    instance = DnsUdpSemanticTransport(
        socket_factory=factory, transaction_id_factory=lambda: ident,
        utc_clock=lambda: NOW, monotonic_clock=clock or Clock(),
    )
    return instance, factory


@pytest.mark.parametrize("query_type,answer,answer_class", [
    (DnsQueryType.A, rr(1, b"\xc0\0\x02\x01"), DnsSemanticAnswer),
    (DnsQueryType.AAAA, rr(28, IPv6Address("2001:db8::1").packed), DnsSemanticAnswer),
    (DnsQueryType.CNAME, rr(5, name("Target.example")), DnsSemanticAnswer),
    (DnsQueryType.PTR, rr(12, name("Ptr.example")), PtrSemanticAnswer),
])
def test_positive_types_and_return_contract(query_type, answer, answer_class):
    sock = FakeSocket(((response(query_type, answers=(answer,)), ("192.0.2.53", 53)),))
    result = transport(sock)[0].exchange(request(query_type), timeout_seconds=2.0)
    assert type(result) is DnsPtrSemanticResponse
    assert result.request_id == REQUEST_ID and result.query_type is query_type
    assert result.responder == ResolverEndpoint("192.0.2.53", 53)
    assert result.selected_interface.interface == "eth0"
    assert result.received_at == NOW and result.outcome is SemanticResponseOutcome.POSITIVE
    assert type(result.answers) is tuple and type(result.answers[0]) is answer_class
    assert result.answers[0].responder_ip == "192.0.2.53"
    assert sock.closed == 1


def test_ipv4_binding_destination_query_id_and_one_send():
    sock = FakeSocket(((response(), ("192.0.2.53", 53)),))
    instance, factory = transport(sock)
    instance.exchange(request(), timeout_seconds=1.0)
    assert factory.calls == [(socket.AF_INET, socket.SOCK_DGRAM)]
    assert sock.binds == [("192.0.2.10", 0)]
    assert sock.sends[0][1] == ("192.0.2.53", 53) and len(sock.sends) == 1
    assert sock.sends[0][0][:2] == b"\0{" and sock.recv_sizes == [4097]


def test_ipv6_binding_and_destination():
    payload = response()
    sock = FakeSocket(((payload, ("2001:db8::53", 53, 7, 0)),))
    instance, factory = transport(sock)
    instance.exchange(request(resolver="2001:db8::53", local="2001:db8::10"), timeout_seconds=1)
    assert factory.calls == [(socket.AF_INET6, socket.SOCK_DGRAM)]
    assert sock.binds == [("2001:db8::10", 0, 0, 0)]
    assert sock.sends[0][1] == ("2001:db8::53", 53, 0, 0)


def test_case_insensitive_question_and_preserved_answer_case():
    answer = rr(5, name("Target.Example"), owner=name("HOST.EXAMPLE"))
    payload = response(DnsQueryType.A, qname="HOST.EXAMPLE", answers=(answer,))
    sock = FakeSocket(((payload, ("192.0.2.53", 53)),))
    result = transport(sock)[0].exchange(request(), timeout_seconds=1)
    assert result.answers[0].name == "Target.Example"
    assert result.answers[0].answer_owner == "HOST.EXAMPLE"


@pytest.mark.parametrize("flags,outcome", [(0x8180, SemanticResponseOutcome.NODATA),
                                              (0x8183, SemanticResponseOutcome.NXDOMAIN)])
def test_negative_outcomes(flags, outcome):
    sock = FakeSocket(((response(flags=flags), ("192.0.2.53", 53)),))
    result = transport(sock)[0].exchange(request(), timeout_seconds=1)
    assert result.outcome is outcome and result.answers == ()


@pytest.mark.parametrize("ttl", [0, 0xFFFFFFFF])
def test_ttl_extremes(ttl):
    sock = FakeSocket(((response(answers=(rr(1, IPv4Address("192.0.2.1").packed, ttl=ttl),)),
                        ("192.0.2.53", 53)),))
    result = transport(sock)[0].exchange(request(), timeout_seconds=1)
    assert result.answers[0].ttl_seconds == ttl


def test_unrelated_and_nonmatching_answers_are_nodata():
    answers = (rr(28, IPv6Address("2001:db8::1").packed),
               rr(1, IPv4Address("192.0.2.1").packed, owner=name("other.example")))
    sock = FakeSocket(((response(answers=answers), ("192.0.2.53", 53)),))
    assert transport(sock)[0].exchange(request(), timeout_seconds=1).outcome is SemanticResponseOutcome.NODATA


def test_exactly_32_answers_are_returned_without_truncation():
    answers = tuple(rr(1, IPv4Address("192.0.2.1").packed, ttl=index) for index in range(32))
    sock = FakeSocket(((response(answers=answers), ("192.0.2.53", 53)),))
    result = transport(sock)[0].exchange(request(), timeout_seconds=1)
    assert len(result.answers) == 32 and result.answers[-1].ttl_seconds == 31


def test_over_32_wire_answers_fail_closed_in_codec():
    question = name("host.example") + struct.pack("!HH", 1, 1)
    answer = rr(1, IPv4Address("192.0.2.1").packed)
    payload = struct.pack("!HHHHHH", 123, 0x8180, 1, 33, 0, 0) + question + answer * 33
    sock = FakeSocket(((payload, ("192.0.2.53", 53)),))
    with pytest.raises(DnsUdpTransportError) as caught:
        transport(sock)[0].exchange(request(), timeout_seconds=1)
    assert caught.value.code is DnsUdpTransportErrorCode.CODEC_FAILURE


@pytest.mark.parametrize("bad", [True, "1", math.nan, math.inf, -math.inf, 0, -1, 2.1])
def test_invalid_timeout_is_preflight(bad):
    factory = Factory(FakeSocket())
    instance = DnsUdpSemanticTransport(socket_factory=factory)
    with pytest.raises(DnsUdpTransportError) as caught:
        instance.exchange(request(), timeout_seconds=bad)
    assert caught.value.code is DnsUdpTransportErrorCode.INVALID_TIMEOUT and factory.calls == []


def test_wrong_request_is_preflight():
    factory = Factory(FakeSocket())
    with pytest.raises(DnsUdpTransportError) as caught:
        DnsUdpSemanticTransport(socket_factory=factory).exchange(object(), timeout_seconds=1)
    assert caught.value.code is DnsUdpTransportErrorCode.INVALID_REQUEST and factory.calls == []


class IntSubclass(int): pass


@pytest.mark.parametrize("ident", [True, IntSubclass(1), -1, 65536, "1"])
def test_invalid_transaction_id_is_preflight(ident):
    factory = Factory(FakeSocket())
    instance = DnsUdpSemanticTransport(socket_factory=factory, transaction_id_factory=lambda: ident)
    with pytest.raises(DnsUdpTransportError) as caught:
        instance.exchange(request(), timeout_seconds=1)
    assert caught.value.code is DnsUdpTransportErrorCode.INVALID_TRANSACTION_ID and factory.calls == []


@pytest.mark.parametrize("resolver,local,code", [
    ("192.0.2.53", "2001:db8::1", DnsUdpTransportErrorCode.FAMILY_MISMATCH),
    ("0.0.0.0", "192.0.2.1", DnsUdpTransportErrorCode.UNSUPPORTED_ADDRESS),
    ("224.0.0.1", "192.0.2.1", DnsUdpTransportErrorCode.UNSUPPORTED_ADDRESS),
    ("255.255.255.255", "192.0.2.1", DnsUdpTransportErrorCode.UNSUPPORTED_ADDRESS),
    ("fe80::1", "2001:db8::1", DnsUdpTransportErrorCode.UNSUPPORTED_ADDRESS),
])
def test_address_preflight(resolver, local, code):
    factory = Factory(FakeSocket())
    instance = DnsUdpSemanticTransport(socket_factory=factory)
    with pytest.raises(DnsUdpTransportError) as caught:
        instance.exchange(request(resolver=resolver, local=local), timeout_seconds=1)
    assert caught.value.code is code and factory.calls == []


def test_request_model_rejects_empty_query_name():
    with pytest.raises(ValueError, match="query_name must be normalized nonblank text"):
        request(query_name="")


@pytest.mark.parametrize("query", [
    ".bad", "bad..name", "bad..", "bücher.example", "bad\0name",
    "bad_name", "-bad.example", "bad-.example", "a" * 64 + ".example",
    ".".join(["a" * 63] * 5),
])
def test_invalid_query_name_is_preflight(query):
    factory = Factory(FakeSocket())
    with pytest.raises(DnsUdpTransportError) as caught:
        DnsUdpSemanticTransport(socket_factory=factory).exchange(
            request(query_name=query), timeout_seconds=1,
        )
    assert caught.value.code is DnsUdpTransportErrorCode.INVALID_QUERY_NAME and factory.calls == []


@pytest.mark.parametrize("query", [".", "host.example."])
def test_root_and_one_trailing_dot_are_accepted(query):
    qwire = "." if query == "." else "host.example"
    sock = FakeSocket(((response(qname=qwire), ("192.0.2.53", 53)),))
    assert transport(sock)[0].exchange(request(query_name=query), timeout_seconds=1)


@pytest.mark.parametrize("failure,code", [
    ("bind", DnsUdpTransportErrorCode.BIND_FAILURE),
    ("send", DnsUdpTransportErrorCode.SEND_FAILURE),
    ("receive", DnsUdpTransportErrorCode.RECEIVE_FAILURE),
])
def test_socket_operation_failures_close(failure, code):
    sock = FakeSocket(failure=failure)
    with pytest.raises(DnsUdpTransportError) as caught:
        transport(sock)[0].exchange(request(), timeout_seconds=1)
    assert caught.value.code is code and sock.closed == 1
    assert "secret" not in str(caught.value)


def test_socket_creation_failure():
    factory = Factory(failure=True)
    instance = DnsUdpSemanticTransport(socket_factory=factory, transaction_id_factory=lambda: 1)
    with pytest.raises(DnsUdpTransportError) as caught:
        instance.exchange(request(), timeout_seconds=1)
    assert caught.value.code is DnsUdpTransportErrorCode.SOCKET_FAILURE


def test_native_timeout_closes():
    sock = FakeSocket(failure="timeout")
    with pytest.raises(TimeoutError):
        transport(sock)[0].exchange(request(), timeout_seconds=1)
    assert sock.closed == 1


@pytest.mark.parametrize("payload,source,code", [
    (b"x" * 4097, ("192.0.2.53", 53), DnsUdpTransportErrorCode.OVERSIZED_DATAGRAM),
    (b"bad", ("192.0.2.53", 53), DnsUdpTransportErrorCode.CODEC_FAILURE),
    (response(flags=0x8380), ("192.0.2.53", 53), DnsUdpTransportErrorCode.TRUNCATED_RESPONSE),
    (response(flags=0x8181), ("192.0.2.53", 53), DnsUdpTransportErrorCode.UNSUPPORTED_RCODE),
    (response(flags=0x8182), ("192.0.2.53", 53), DnsUdpTransportErrorCode.UNSUPPORTED_RCODE),
    (response(flags=0x8184), ("192.0.2.53", 53), DnsUdpTransportErrorCode.UNSUPPORTED_RCODE),
    (response(flags=0x8185), ("192.0.2.53", 53), DnsUdpTransportErrorCode.UNSUPPORTED_RCODE),
    (response(flags=0x818F), ("192.0.2.53", 53), DnsUdpTransportErrorCode.UNSUPPORTED_RCODE),
])
def test_correlated_fail_closed(payload, source, code):
    sock = FakeSocket(((payload, source),))
    with pytest.raises(DnsUdpTransportError) as caught:
        transport(sock)[0].exchange(request(), timeout_seconds=1)
    assert caught.value.code is code and sock.closed == 1


@pytest.mark.parametrize("payload,source", [
    (response(), ("192.0.2.54", 53)), (response(), ("192.0.2.53", 54)),
    (response(ident=124), ("192.0.2.53", 53)),
    (response(flags=0x0180), ("192.0.2.53", 53)),
    (response(questions=0), ("192.0.2.53", 53)),
    (response(qname="other.example"), ("192.0.2.53", 53)),
    (response(qtype=28), ("192.0.2.53", 53)),
    (response(qclass=3), ("192.0.2.53", 53)),
])
def test_four_mismatches_are_bounded(payload, source):
    sock = FakeSocket(((payload, source),) * 4)
    with pytest.raises(DnsUdpTransportError) as caught:
        transport(sock, clock=Clock((0, .1, .2, .3, .4)))[0].exchange(request(), timeout_seconds=1)
    assert caught.value.code is DnsUdpTransportErrorCode.CORRELATION_FAILURE
    assert len(sock.sends) == 1 and len(sock.recv_sizes) == 4
    assert sock.recv_sizes == [4097] * 4 and sock.closed == 1


def test_well_formed_multiple_questions_are_ignored():
    question = name("host.example") + struct.pack("!HH", 1, 1)
    payload = struct.pack("!HHHHHH", 123, 0x8180, 2, 0, 0, 0) + question * 2
    sock = FakeSocket(((payload, ("192.0.2.53", 53)),) * 4)
    with pytest.raises(DnsUdpTransportError) as caught:
        transport(sock)[0].exchange(request(), timeout_seconds=1)
    assert caught.value.code is DnsUdpTransportErrorCode.CORRELATION_FAILURE
    assert len(sock.recv_sizes) == 4


def test_correlated_fourth_succeeds_and_timeouts_decrease():
    mismatch = (response(ident=999), ("192.0.2.53", 53))
    good = (response(), ("192.0.2.53", 53))
    sock = FakeSocket((mismatch, mismatch, mismatch, good, mismatch))
    result = transport(sock, clock=Clock((0, .1, .2, .3, .4)))[0].exchange(request(), timeout_seconds=1)
    assert result.outcome is SemanticResponseOutcome.NODATA
    assert len(sock.recv_sizes) == 4 and sock.timeouts == sorted(sock.timeouts, reverse=True)
    assert len(sock.sends) == 1


def test_deadline_after_mismatch_is_timeout():
    sock = FakeSocket(((response(ident=999), ("192.0.2.53", 53)),))
    with pytest.raises(TimeoutError):
        transport(sock, clock=Clock((0, .1, .2, .5, 1.1)))[0].exchange(request(), timeout_seconds=1)
    assert len(sock.recv_sizes) == 1 and sock.closed == 1


def test_invalid_semantic_wire_name_is_atomic():
    bad_target = b"\x01\xff\0"
    sock = FakeSocket(((response(DnsQueryType.CNAME, answers=(rr(5, bad_target),)),
                        ("192.0.2.53", 53)),))
    with pytest.raises(DnsUdpTransportError) as caught:
        transport(sock)[0].exchange(request(DnsQueryType.CNAME), timeout_seconds=1)
    assert caught.value.code is DnsUdpTransportErrorCode.INVALID_WIRE_NAME
    assert not hasattr(caught.value, "answers") and sock.closed == 1


@pytest.mark.parametrize("tick", [1, 1.1])
def test_deadline_before_send_closes_without_sending(tick):
    sock = FakeSocket()
    with pytest.raises(TimeoutError):
        transport(sock, clock=Clock((0, tick)))[0].exchange(request(), timeout_seconds=1)
    assert sock.binds == [("192.0.2.10", 0)]
    assert sock.sends == [] and sock.recv_sizes == [] and sock.closed == 1


def test_send_consumes_original_budget():
    sock = FakeSocket(((response(), ("192.0.2.53", 53)),))
    result = transport(sock, clock=Clock((0, .1, .6, .7, .8)))[0].exchange(request(), timeout_seconds=1)
    assert sock.timeouts == pytest.approx([.9, .4])
    assert len(sock.sends) == 1 and sock.closed == 1
    assert result.received_at is NOW


@pytest.mark.parametrize("tick", [.999, 1, 1.001])
def test_post_receive_exact_deadline(tick):
    sock = FakeSocket(((response(), ("192.0.2.53", 53)),))
    instance, _ = transport(sock, clock=Clock((0, .1, .2, tick)))
    utc_calls = []
    instance.utc_clock = lambda: utc_calls.append(True) or NOW
    if tick < 1:
        assert type(instance.exchange(request(), timeout_seconds=1)) is DnsPtrSemanticResponse
        assert utc_calls == [True]
    else:
        with pytest.raises(TimeoutError):
            instance.exchange(request(), timeout_seconds=1)
        assert utc_calls == []
    assert len(sock.sends) == len(sock.recv_sizes) == sock.closed == 1


def test_deadline_during_semantic_processing_prevents_return():
    sock = FakeSocket(((response(), ("192.0.2.53", 53)),))
    with pytest.raises(TimeoutError):
        transport(sock, clock=Clock((0, .1, .2, .3, 1)))[0].exchange(request(), timeout_seconds=1)
    assert sock.closed == 1


@pytest.mark.parametrize("last_receive,final_tick", [(.8, .9), (1, 1), (.8, 1)])
def test_four_mismatch_deadline_and_unread_fifth(last_receive, final_tick):
    mismatch = (response(ident=999), ("192.0.2.53", 53))
    fifth = (response(), ("192.0.2.53", 53))
    sock = FakeSocket((mismatch,) * 4 + (fifth,))
    ticks = (0, .1, .2, .3, .4, .5, .6, .7, .75, last_receive, final_tick)
    expected = TimeoutError if max(last_receive, final_tick) >= 1 else DnsUdpTransportError
    with pytest.raises(expected) as caught:
        transport(sock, clock=Clock(ticks))[0].exchange(request(), timeout_seconds=1)
    if expected is DnsUdpTransportError:
        assert caught.value.code is DnsUdpTransportErrorCode.CORRELATION_FAILURE
    assert sock.receives == [fifth] and sock.recv_sizes == [4097] * 4
    assert len(sock.sends) == sock.closed == 1


@pytest.mark.parametrize("bad", [RuntimeError("secret"), True, None, "0", math.nan, math.inf, -math.inf, 10 ** 400])
@pytest.mark.parametrize("phase", [0, 1, 2, 3, 4])
def test_monotonic_failures_are_bounded(bad, phase):
    sock = FakeSocket(((response(), ("192.0.2.53", 53)),))
    instance, factory = transport(sock, clock=Clock((0,) * phase + (bad,)))
    with pytest.raises(DnsUdpTransportError) as caught:
        instance.exchange(request(), timeout_seconds=1)
    assert caught.value.code is DnsUdpTransportErrorCode.RECEIVE_FAILURE
    assert str(caught.value) == "receive failure" and caught.value.__cause__ is None
    assert caught.value.__suppress_context__
    assert len(factory.calls) == (phase > 0)
    assert sock.closed == (phase > 0)
    assert len(sock.sends) == (phase >= 2)
    assert len(sock.recv_sizes) == (phase >= 3)
    assert not hasattr(caught.value, "answers")


@pytest.mark.parametrize("ticks", [(0, -.1), (0, .2, .1), (0, .1, .2, .15)])
def test_backward_clock_fails_closed(ticks):
    sock = FakeSocket(((response(), ("192.0.2.53", 53)),))
    with pytest.raises(DnsUdpTransportError) as caught:
        transport(sock, clock=Clock(ticks))[0].exchange(request(), timeout_seconds=1)
    assert caught.value.code is DnsUdpTransportErrorCode.RECEIVE_FAILURE
    assert sock.closed == 1
    assert len(sock.sends) == (len(ticks) >= 3)
    assert len(sock.recv_sizes) == (len(ticks) >= 4)


def test_equal_monotonic_ticks_are_accepted():
    sock = FakeSocket(((response(), ("192.0.2.53", 53)),))
    assert transport(sock, clock=Clock((0,)))[0].exchange(request(), timeout_seconds=1)
    assert sock.timeouts == [1, 1] and sock.closed == 1


@pytest.mark.parametrize("start", [1e20, 1.7976931348623157e308])
def test_unusable_deadline_arithmetic_is_preflight(start):
    sock = FakeSocket()
    instance, factory = transport(sock, clock=Clock((start,)))
    with pytest.raises(DnsUdpTransportError) as caught:
        instance.exchange(request(), timeout_seconds=1)
    assert caught.value.code is DnsUdpTransportErrorCode.RECEIVE_FAILURE
    assert factory.calls == [] and sock.sends == []


class BrokenTimezone(tzinfo):
    def utcoffset(self, dt):
        raise ValueError("secret timezone")


@pytest.mark.parametrize("value", [
    RuntimeError("secret"), None, "timestamp", datetime(2026, 1, 1),
    datetime(2026, 1, 1, tzinfo=timezone(timedelta(hours=1))),
    datetime(2026, 1, 1, tzinfo=BrokenTimezone()),
])
def test_invalid_utc_clock_is_bounded_and_atomic(value):
    sock = FakeSocket(((response(), ("192.0.2.53", 53)),))
    instance, _ = transport(sock)
    instance.utc_clock = Clock((value,))
    with pytest.raises(DnsUdpTransportError) as caught:
        instance.exchange(request(), timeout_seconds=1)
    assert caught.value.code is DnsUdpTransportErrorCode.RECEIVE_FAILURE
    assert str(caught.value) == "receive failure" and caught.value.__cause__ is None
    assert caught.value.__suppress_context__ and not hasattr(caught.value, "answers")
    assert len(sock.sends) == len(sock.recv_sizes) == sock.closed == 1


@pytest.mark.parametrize("field", ["resolver", "local"])
@pytest.mark.parametrize("zone", ["3", "eth0"])
def test_scoped_ipv6_addresses_rejected_before_socket(field, zone):
    addresses = dict(resolver="2001:db8::53", local="2001:db8::10")
    addresses[field] += "%" + zone
    sock = FakeSocket()
    instance, factory = transport(sock)
    with pytest.raises(DnsUdpTransportError) as caught:
        instance.exchange(request(**addresses), timeout_seconds=1)
    assert caught.value.code is DnsUdpTransportErrorCode.UNSUPPORTED_ADDRESS
    assert factory.calls == [] and sock.sends == []


@pytest.mark.parametrize("source", [
    ("2001:db8::53", 53, 0, 1), ("2001:db8::53", 53, 0, True),
    ("2001:db8::53", 53, 0, IntSubclass(0)), ("2001:db8::53", 53, 0, "0"),
    ("2001:db8::53", 53, 0, None), ("2001:db8::53", 53),
    ("2001:db8::53", 53, 0), ("2001:db8::53%3", 53, 0, 0),
    ("2001:db8::53", IntSubclass(53), 0, 0),
    ("2001:db8::53", True, 0, 0), ("2001:db8::53", "53", 0, 0),
])
def test_invalid_ipv6_source_is_bounded_mismatch(source):
    fifth = (response(), ("2001:db8::53", 53, 7, 0))
    sock = FakeSocket(((b"malformed", source),) * 4 + (fifth,))
    with pytest.raises(DnsUdpTransportError) as caught:
        transport(sock)[0].exchange(request(resolver="2001:db8::53", local="2001:db8::10"), timeout_seconds=1)
    assert caught.value.code is DnsUdpTransportErrorCode.CORRELATION_FAILURE
    assert sock.receives == [fifth] and sock.recv_sizes == [4097] * 4
    assert len(sock.sends) == sock.closed == 1


def test_send_timeout_configuration_failure_is_bounded():
    sock = FakeSocket()
    def fail(value):
        raise OSError("secret")
    sock.settimeout = fail
    with pytest.raises(DnsUdpTransportError) as caught:
        transport(sock)[0].exchange(request(), timeout_seconds=1)
    assert caught.value.code is DnsUdpTransportErrorCode.SEND_FAILURE
    assert str(caught.value) == "send failure" and caught.value.__cause__ is None
    assert sock.sends == [] and sock.recv_sizes == [] and sock.closed == 1


def test_native_send_timeout_remains_timeout():
    sock = FakeSocket()
    def fail(payload, destination):
        raise TimeoutError("secret")
    sock.sendto = fail
    with pytest.raises(TimeoutError) as caught:
        transport(sock)[0].exchange(request(), timeout_seconds=1)
    assert "secret" not in str(caught.value)
    assert sock.recv_sizes == [] and sock.closed == 1


@pytest.mark.parametrize("final_tick", [.9, 1, 1.1])
@pytest.mark.parametrize("close_failure", [False, True])
def test_success_deadline_is_decided_after_close(monkeypatch, final_tick, close_failure):
    payload = response(answers=(rr(1, IPv4Address("192.0.2.1").packed),))
    sock = FakeSocket(((payload, ("192.0.2.53", 53)),))
    clock = Clock((0, .1, .2, .3, .4))
    instance, factory = transport(sock, clock=clock)
    prepared = []
    build_response = instance._response

    def prepare(*args):
        result = build_response(*args)
        assert type(result) is DnsPtrSemanticResponse
        prepared.append(result)
        return result

    def close():
        assert len(prepared) == 1 and sock.closed == 0
        sock.closed += 1
        clock.values[:] = [final_tick]
        if close_failure:
            raise OSError("secret close")

    monkeypatch.setattr(instance, "_response", prepare)
    monkeypatch.setattr(sock, "close", close)
    if final_tick < 1:
        result = instance.exchange(request(), timeout_seconds=1)
        assert result is prepared[0] and result.received_at is NOW
    else:
        with pytest.raises(TimeoutError):
            instance.exchange(request(), timeout_seconds=1)
    assert len(prepared) == len(factory.calls) == len(sock.sends) == sock.closed == 1
    assert sock.recv_sizes == [4097]


@pytest.mark.parametrize("final_tick", [.9, 1, 1.1])
@pytest.mark.parametrize("close_failure", [False, True])
def test_four_mismatch_deadline_is_decided_after_close(monkeypatch, final_tick, close_failure):
    mismatch = (response(ident=999), ("192.0.2.53", 53))
    fifth = (response(), ("192.0.2.53", 53))
    sock = FakeSocket((mismatch,) * 4 + (fifth,))
    clock = Clock((0, .1, .2, .3, .4, .5, .6, .7, .75, .8, .9))
    instance, factory = transport(sock, clock=clock)

    def close():
        assert sock.recv_sizes == [4097] * 4 and sock.receives == [fifth]
        assert sock.closed == 0
        sock.closed += 1
        clock.values[:] = [final_tick]
        if close_failure:
            raise OSError("secret close")

    monkeypatch.setattr(sock, "close", close)
    expected = DnsUdpTransportError if final_tick < 1 else TimeoutError
    with pytest.raises(expected) as caught:
        instance.exchange(request(), timeout_seconds=1)
    if final_tick < 1:
        assert caught.value.code is DnsUdpTransportErrorCode.CORRELATION_FAILURE
    assert len(factory.calls) == len(sock.sends) == sock.closed == 1
    assert sock.recv_sizes == [4097] * 4 and sock.receives == [fifth]


@pytest.mark.parametrize("failure,payload,code", [
    ("bind", None, DnsUdpTransportErrorCode.BIND_FAILURE),
    ("send", None, DnsUdpTransportErrorCode.SEND_FAILURE),
    ("receive", None, DnsUdpTransportErrorCode.RECEIVE_FAILURE),
    (None, b"bad", DnsUdpTransportErrorCode.CODEC_FAILURE),
    (None, response(flags=0x8380), DnsUdpTransportErrorCode.TRUNCATED_RESPONSE),
    (None, response(flags=0x8182), DnsUdpTransportErrorCode.UNSUPPORTED_RCODE),
    (None, response(answers=(rr(5, b"\x01\xff\0"),)), DnsUdpTransportErrorCode.INVALID_WIRE_NAME),
])
def test_primary_failure_survives_late_failing_close(monkeypatch, failure, payload, code):
    receives = () if payload is None else ((payload, ("192.0.2.53", 53)),)
    sock = FakeSocket(receives, failure=failure)
    clock = Clock((0, .1, .2, .3, .4))
    instance, _ = transport(sock, clock=clock)

    def close():
        sock.closed += 1
        clock.values[:] = [1.1]
        raise OSError("secret close")

    monkeypatch.setattr(sock, "close", close)
    with pytest.raises(DnsUdpTransportError) as caught:
        instance.exchange(request(), timeout_seconds=1)
    assert caught.value.code is code and sock.closed == 1
    assert "secret" not in str(caught.value)


@pytest.mark.parametrize("timeout", [10 ** 400, -(10 ** 400)])
def test_huge_integer_timeout_is_bounded_preflight(timeout):
    sock = FakeSocket()
    instance, factory = transport(sock)
    with pytest.raises(DnsUdpTransportError) as caught:
        instance.exchange(request(), timeout_seconds=timeout)
    assert caught.value.code is DnsUdpTransportErrorCode.INVALID_TIMEOUT
    assert factory.calls == [] and sock.sends == [] and sock.closed == 0


class FloatSubclass(float): pass


@pytest.mark.parametrize("timeout", [IntSubclass(1), FloatSubclass(1)])
def test_timeout_requires_exact_builtin_numeric_type(timeout):
    sock = FakeSocket()
    instance, factory = transport(sock)
    with pytest.raises(DnsUdpTransportError) as caught:
        instance.exchange(request(), timeout_seconds=timeout)
    assert caught.value.code is DnsUdpTransportErrorCode.INVALID_TIMEOUT
    assert factory.calls == [] and sock.sends == []


class StatefulTimezone(tzinfo):
    def __init__(self, error_type):
        self.error_type = error_type
        self.calls = 0

    def utcoffset(self, dt):
        self.calls += 1
        if self.calls > 1:
            raise self.error_type("secret stateful timezone")
        return timedelta(0)


@pytest.mark.parametrize("error_type", [TypeError, ValueError])
def test_stateful_utc_timezone_rejected_without_running_timezone_code(error_type):
    zone = StatefulTimezone(error_type)
    value = datetime(2026, 1, 1, tzinfo=zone)
    sock = FakeSocket(((response(), ("192.0.2.53", 53)),))
    instance, _ = transport(sock)
    instance.utc_clock = lambda: value
    with pytest.raises(DnsUdpTransportError) as caught:
        instance.exchange(request(), timeout_seconds=1)
    assert caught.value.code is DnsUdpTransportErrorCode.RECEIVE_FAILURE
    assert caught.value.__cause__ is None and caught.value.__suppress_context__
    assert str(caught.value) == "receive failure" and not hasattr(caught.value, "answers")
    assert zone.calls == 0
    assert len(sock.sends) == len(sock.recv_sizes) == sock.closed == 1


class ZeroOffsetTimezone(tzinfo):
    def utcoffset(self, dt):
        return timedelta(0)


class DatetimeSubclass(datetime):
    def utcoffset(self):
        raise ValueError("secret datetime subclass")


@pytest.mark.parametrize("value", [
    datetime(2026, 1, 1, tzinfo=ZeroOffsetTimezone()),
    DatetimeSubclass(2026, 1, 1, tzinfo=timezone.utc),
])
def test_receipt_time_requires_exact_datetime_and_builtin_utc(value):
    sock = FakeSocket(((response(), ("192.0.2.53", 53)),))
    instance, _ = transport(sock)
    instance.utc_clock = lambda: value
    with pytest.raises(DnsUdpTransportError) as caught:
        instance.exchange(request(), timeout_seconds=1)
    assert caught.value.code is DnsUdpTransportErrorCode.RECEIVE_FAILURE
    assert caught.value.__cause__ is None and caught.value.__suppress_context__
    assert len(sock.sends) == len(sock.recv_sizes) == sock.closed == 1


@pytest.mark.parametrize("field", ["resolver", "local"])
@pytest.mark.parametrize("peer_family", [4, 6])
@pytest.mark.parametrize("mapped", [
    "::ffff:224.0.0.1", "::ffff:255.255.255.255",
    "::ffff:0.0.0.0", "::ffff:192.0.2.53",
])
def test_mapped_ipv6_addresses_are_unsupported_preflight(field, peer_family, mapped):
    addresses = (dict(resolver="192.0.2.53", local="192.0.2.10") if peer_family == 4
                 else dict(resolver="2001:db8::53", local="2001:db8::10"))
    addresses[field] = str(IPv6Address(mapped))
    sock = FakeSocket()
    instance, factory = transport(sock)
    with pytest.raises(DnsUdpTransportError) as caught:
        instance.exchange(request(**addresses), timeout_seconds=1)
    assert caught.value.code is DnsUdpTransportErrorCode.UNSUPPORTED_ADDRESS
    assert factory.calls == [] and sock.sends == [] and sock.closed == 0


def test_source_and_import_boundary_and_no_real_socket(monkeypatch):
    tree = ast.parse(inspect.getsource(udp))
    imports = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import): imports.update(x.name for x in node.names)
        if isinstance(node, ast.ImportFrom) and node.module: imports.add(node.module)
    assert imports <= {
        "__future__", "math", "secrets", "socket", "time", "datetime", "enum",
        "ipaddress", "nethound_dns_codec", "nethound_name_collection",
    }
    forbidden = ("persistence", "repository", "pipeline", "ingestion", "scapy",
                 "pcap", "requests", "urllib", "subprocess", "getaddrinfo",
                 "gethostbyname", "gethostbyaddr", "SO_BINDTODEVICE")
    source = inspect.getsource(udp).casefold()
    assert not any(term.casefold() in source for term in forbidden)
    monkeypatch.setattr(socket, "socket", lambda *_: (_ for _ in ()).throw(AssertionError("real socket")))
    sock = FakeSocket(((response(), ("192.0.2.53", 53)),))
    assert transport(sock)[0].exchange(request(), timeout_seconds=1)
