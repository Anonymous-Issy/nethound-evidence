"""Bounded authorized unicast UDP bridge from DNS wire data to semantics."""

from __future__ import annotations

import math
import secrets
import socket
import time
from datetime import datetime, timezone
from enum import StrEnum
from ipaddress import IPv4Address, IPv6Address, ip_address

from nethound_dns_codec import (
    DnsCodecError, DnsRcode, DnsWireName, DnsWireType,
    decode_dns_message, encode_dns_query,
)
from nethound_name_collection import (
    DnsPtrSemanticRequest, DnsPtrSemanticResponse, DnsQueryType,
    DnsSemanticAnswer, PtrSemanticAnswer, SemanticResponseOutcome,
)


class DnsUdpTransportErrorCode(StrEnum):
    INVALID_REQUEST = "invalid_request"
    INVALID_TIMEOUT = "invalid_timeout"
    FAMILY_MISMATCH = "family_mismatch"
    UNSUPPORTED_ADDRESS = "unsupported_address"
    INVALID_TRANSACTION_ID = "invalid_transaction_id"
    INVALID_QUERY_NAME = "invalid_query_name"
    SOCKET_FAILURE = "socket_failure"
    BIND_FAILURE = "bind_failure"
    SEND_FAILURE = "send_failure"
    RECEIVE_FAILURE = "receive_failure"
    OVERSIZED_DATAGRAM = "oversized_datagram"
    CODEC_FAILURE = "codec_failure"
    CORRELATION_FAILURE = "correlation_failure"
    TRUNCATED_RESPONSE = "truncated_response"
    UNSUPPORTED_RCODE = "unsupported_rcode"
    INVALID_WIRE_NAME = "invalid_wire_name"


class DnsUdpTransportError(OSError):
    """A bounded transport failure without endpoint or packet content."""

    def __init__(self, code: DnsUdpTransportErrorCode):
        if type(code) is not DnsUdpTransportErrorCode:
            raise TypeError("code must be DnsUdpTransportErrorCode")
        self.code = code
        super().__init__(code.value.replace("_", " "))


def _default_socket_factory(family, kind):
    return socket.socket(family, kind)


def _default_transaction_id():
    return secrets.randbelow(65536)


def _default_utc_clock():
    return datetime.now(timezone.utc)


_TYPE_MAP = {
    DnsQueryType.A: DnsWireType.A,
    DnsQueryType.AAAA: DnsWireType.AAAA,
    DnsQueryType.CNAME: DnsWireType.CNAME,
    DnsQueryType.PTR: DnsWireType.PTR,
}
_RELEVANT = {
    DnsQueryType.A: frozenset({DnsWireType.A, DnsWireType.CNAME}),
    DnsQueryType.AAAA: frozenset({DnsWireType.AAAA, DnsWireType.CNAME}),
    DnsQueryType.CNAME: frozenset({DnsWireType.CNAME}),
    DnsQueryType.PTR: frozenset({DnsWireType.PTR}),
}


def _valid_label(label: bytes) -> bool:
    return bool(label) and label[0] != 45 and label[-1] != 45 and all(
        48 <= byte <= 57 or 65 <= byte <= 90 or 97 <= byte <= 122 or byte == 45
        for byte in label
    )


def _query_wire_name(value) -> DnsWireName:
    if type(value) is not str:
        raise DnsUdpTransportError(DnsUdpTransportErrorCode.INVALID_QUERY_NAME)
    if value == ".":
        return DnsWireName(())
    if not value or value.startswith(".") or value.endswith(".."):
        raise DnsUdpTransportError(DnsUdpTransportErrorCode.INVALID_QUERY_NAME)
    body = value[:-1] if value.endswith(".") else value
    if not body or ".." in body:
        raise DnsUdpTransportError(DnsUdpTransportErrorCode.INVALID_QUERY_NAME)
    try:
        labels = tuple(label.encode("ascii") for label in body.split("."))
    except UnicodeEncodeError:
        raise DnsUdpTransportError(DnsUdpTransportErrorCode.INVALID_QUERY_NAME) from None
    if any(len(label) > 63 or not _valid_label(label) for label in labels):
        raise DnsUdpTransportError(DnsUdpTransportErrorCode.INVALID_QUERY_NAME)
    try:
        return DnsWireName(labels)
    except (TypeError, ValueError):
        raise DnsUdpTransportError(DnsUdpTransportErrorCode.INVALID_QUERY_NAME) from None


def _semantic_text(name: DnsWireName) -> str:
    if not name.labels:
        return "."
    if any(not _valid_label(label) for label in name.labels):
        raise DnsUdpTransportError(DnsUdpTransportErrorCode.INVALID_WIRE_NAME)
    try:
        return ".".join(label.decode("ascii") for label in name.labels)
    except UnicodeDecodeError:
        raise DnsUdpTransportError(DnsUdpTransportErrorCode.INVALID_WIRE_NAME) from None


def _same_name(left: DnsWireName, right: DnsWireName) -> bool:
    return len(left.labels) == len(right.labels) and all(
        a.lower() == b.lower() for a, b in zip(left.labels, right.labels)
    )


def _monotonic_tick(clock, previous=None):
    try:
        now = clock()
        if type(now) not in (int, float) or not math.isfinite(now):
            raise ValueError
        if previous is not None and now < previous:
            raise ValueError
        return now
    except Exception:
        raise DnsUdpTransportError(DnsUdpTransportErrorCode.RECEIVE_FAILURE) from None


def _remaining(clock, deadline, previous):
    now = _monotonic_tick(clock, previous)
    try:
        remaining = deadline - now
        if not math.isfinite(remaining):
            raise ValueError
    except Exception:
        raise DnsUdpTransportError(DnsUdpTransportErrorCode.RECEIVE_FAILURE) from None
    if remaining <= 0:
        raise TimeoutError("DNS UDP exchange timed out") from None
    return remaining, now


def _receipt_time(clock):
    try:
        value = clock()
        if type(value) is not datetime or value.tzinfo is not timezone.utc:
            raise ValueError
        return value
    except Exception:
        raise DnsUdpTransportError(DnsUdpTransportErrorCode.RECEIVE_FAILURE) from None


def _source_matches(source, expected_ip, expected_port, family) -> tuple[bool, str | None]:
    if type(source) is not tuple or len(source) != (4 if family == socket.AF_INET6 else 2):
        return False, None
    source_ip, source_port = source[0], source[1]
    if type(source_ip) is not str or type(source_port) is not int:
        return False, None
    if family == socket.AF_INET6 and (type(source[3]) is not int or source[3] != 0):
        return False, None
    try:
        canonical = str(ip_address(source_ip))
    except ValueError:
        return False, None
    return canonical == expected_ip and source_port == expected_port, canonical


class DnsUdpSemanticTransport:
    """One-socket, one-send authorized unicast DNS/PTR exchange."""

    def __init__(
        self,
        *,
        socket_factory=_default_socket_factory,
        transaction_id_factory=_default_transaction_id,
        utc_clock=_default_utc_clock,
        monotonic_clock=time.monotonic,
    ):
        self.socket_factory = socket_factory
        self.transaction_id_factory = transaction_id_factory
        self.utc_clock = utc_clock
        self.monotonic_clock = monotonic_clock

    def exchange(self, request: DnsPtrSemanticRequest, *, timeout_seconds: float) -> DnsPtrSemanticResponse:
        if type(request) is not DnsPtrSemanticRequest:
            raise DnsUdpTransportError(DnsUdpTransportErrorCode.INVALID_REQUEST)
        if type(timeout_seconds) is int:
            valid_timeout = 0 < timeout_seconds <= 2
        elif type(timeout_seconds) is float:
            valid_timeout = math.isfinite(timeout_seconds) and 0 < timeout_seconds <= 2.0
        else:
            valid_timeout = False
        if not valid_timeout:
            raise DnsUdpTransportError(DnsUdpTransportErrorCode.INVALID_TIMEOUT)

        try:
            resolver_ip = ip_address(request.resolver.ip_address)
            local_ip = ip_address(request.selected_interface.local_address)
        except ValueError:
            raise DnsUdpTransportError(DnsUdpTransportErrorCode.INVALID_REQUEST) from None
        if self._unsupported_address(resolver_ip) or self._unsupported_address(local_ip):
            raise DnsUdpTransportError(DnsUdpTransportErrorCode.UNSUPPORTED_ADDRESS)
        if resolver_ip.version != local_ip.version:
            raise DnsUdpTransportError(DnsUdpTransportErrorCode.FAMILY_MISMATCH)
        wire_name = _query_wire_name(request.query_name)
        wire_type = _TYPE_MAP.get(request.query_type)
        if wire_type is None:
            raise DnsUdpTransportError(DnsUdpTransportErrorCode.INVALID_REQUEST)
        try:
            transaction_id = self.transaction_id_factory()
        except Exception:
            raise DnsUdpTransportError(DnsUdpTransportErrorCode.INVALID_TRANSACTION_ID) from None
        if type(transaction_id) is not int or not 0 <= transaction_id <= 65535:
            raise DnsUdpTransportError(DnsUdpTransportErrorCode.INVALID_TRANSACTION_ID)
        try:
            query = encode_dns_query(transaction_id, wire_name, wire_type)
        except DnsCodecError:
            raise DnsUdpTransportError(DnsUdpTransportErrorCode.CODEC_FAILURE) from None

        start = _monotonic_tick(self.monotonic_clock)
        try:
            deadline = start + timeout_seconds
            if not math.isfinite(deadline) or deadline <= start:
                raise ValueError
        except Exception:
            raise DnsUdpTransportError(DnsUdpTransportErrorCode.RECEIVE_FAILURE) from None
        previous_tick = start

        family = socket.AF_INET if resolver_ip.version == 4 else socket.AF_INET6
        bind_address = (str(local_ip), 0) if family == socket.AF_INET else (str(local_ip), 0, 0, 0)
        destination = ((str(resolver_ip), request.resolver.port) if family == socket.AF_INET
                       else (str(resolver_ip), request.resolver.port, 0, 0))
        sock = None
        pending_result = None
        try:
            try:
                sock = self.socket_factory(family, socket.SOCK_DGRAM)
            except Exception:
                raise DnsUdpTransportError(DnsUdpTransportErrorCode.SOCKET_FAILURE) from None
            try:
                sock.bind(bind_address)
            except Exception:
                raise DnsUdpTransportError(DnsUdpTransportErrorCode.BIND_FAILURE) from None
            remaining, previous_tick = _remaining(self.monotonic_clock, deadline, previous_tick)
            try:
                sock.settimeout(remaining)
            except Exception:
                raise DnsUdpTransportError(DnsUdpTransportErrorCode.SEND_FAILURE) from None
            try:
                sent = sock.sendto(query, destination)
            except TimeoutError:
                raise TimeoutError("DNS UDP exchange timed out") from None
            except Exception:
                raise DnsUdpTransportError(DnsUdpTransportErrorCode.SEND_FAILURE) from None
            if sent != len(query):
                raise DnsUdpTransportError(DnsUdpTransportErrorCode.SEND_FAILURE)
            for _ in range(4):
                remaining, previous_tick = _remaining(self.monotonic_clock, deadline, previous_tick)
                try:
                    sock.settimeout(remaining)
                    payload, source = sock.recvfrom(4097)
                except TimeoutError:
                    raise TimeoutError("DNS UDP receive timed out") from None
                except Exception:
                    raise DnsUdpTransportError(DnsUdpTransportErrorCode.RECEIVE_FAILURE) from None
                _, previous_tick = _remaining(self.monotonic_clock, deadline, previous_tick)
                received_at = _receipt_time(self.utc_clock)
                if type(payload) is not bytes:
                    raise DnsUdpTransportError(DnsUdpTransportErrorCode.RECEIVE_FAILURE)
                if len(payload) > 4096:
                    raise DnsUdpTransportError(DnsUdpTransportErrorCode.OVERSIZED_DATAGRAM)
                source_ok, source_ip = _source_matches(
                    source, request.resolver.ip_address, request.resolver.port, family,
                )
                if not source_ok:
                    continue
                try:
                    message = decode_dns_message(payload)
                except DnsCodecError:
                    raise DnsUdpTransportError(DnsUdpTransportErrorCode.CODEC_FAILURE) from None
                if not self._correlated(message, transaction_id, wire_name, wire_type):
                    continue
                if message.truncated:
                    raise DnsUdpTransportError(DnsUdpTransportErrorCode.TRUNCATED_RESPONSE)
                pending_result = self._response(request, message, wire_name, source_ip, received_at)
                break
        finally:
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass

        # Only delivery and mismatch exhaustion are decided after cleanup.
        _remaining(self.monotonic_clock, deadline, previous_tick)
        if pending_result is None:
            raise DnsUdpTransportError(DnsUdpTransportErrorCode.CORRELATION_FAILURE)
        return pending_result

    @staticmethod
    def _unsupported_address(address) -> bool:
        return (
            address.is_unspecified or address.is_multicast
            or isinstance(address, IPv6Address) and (
                address.is_link_local or address.scope_id is not None
                or address.ipv4_mapped is not None
            )
            or isinstance(address, IPv4Address) and int(address) == 0xFFFFFFFF
        )

    @staticmethod
    def _correlated(message, transaction_id, wire_name, wire_type) -> bool:
        if not message.is_response or message.transaction_id != transaction_id:
            return False
        if len(message.questions) != 1:
            return False
        question = message.questions[0]
        return (
            question.record_class == 1
            and question.record_type == int(wire_type)
            and _same_name(question.name, wire_name)
        )

    @staticmethod
    def _response(request, message, wire_name, responder_ip, received_at):
        if message.rcode == int(DnsRcode.NXDOMAIN):
            return DnsPtrSemanticResponse(
                request.request_id, request.query_name, request.query_type,
                request.resolver, request.selected_interface, received_at,
                SemanticResponseOutcome.NXDOMAIN,
            )
        if message.rcode != int(DnsRcode.NOERROR):
            raise DnsUdpTransportError(DnsUdpTransportErrorCode.UNSUPPORTED_RCODE)
        answers = []
        for record in message.answers:
            if record.record_type not in _RELEVANT[request.query_type]:
                continue
            if not _same_name(record.owner, wire_name):
                continue
            owner = _semantic_text(record.owner)
            if request.query_type is DnsQueryType.PTR:
                target = _semantic_text(record.value)
                answers.append(PtrSemanticAnswer(target, owner, responder_ip, record.ttl))
            elif record.record_type is DnsWireType.CNAME:
                target = _semantic_text(record.value)
                answers.append(DnsSemanticAnswer(
                    target, owner, DnsQueryType.CNAME, responder_ip, record.ttl,
                ))
            else:
                answers.append(DnsSemanticAnswer(
                    owner, owner, request.query_type, responder_ip, record.ttl,
                ))
            if len(answers) > 32:
                raise DnsUdpTransportError(DnsUdpTransportErrorCode.CORRELATION_FAILURE)
        outcome = SemanticResponseOutcome.POSITIVE if answers else SemanticResponseOutcome.NODATA
        return DnsPtrSemanticResponse(
            request.request_id, request.query_name, request.query_type,
            request.resolver, request.selected_interface, received_at,
            outcome, tuple(answers),
        )
