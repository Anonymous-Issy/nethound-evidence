"""Pure, bounded DNS wire encoding and decoding.

This module performs no I/O.  It intentionally keeps DNS names as raw labels
and exposes only wire facts; correlation and semantic interpretation belong to
the transport layer.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from enum import IntEnum, StrEnum
from ipaddress import IPv4Address, IPv6Address


class DnsWireType(IntEnum):
    A = 1
    CNAME = 5
    PTR = 12
    AAAA = 28


class DnsRcode(IntEnum):
    NOERROR = 0
    FORMERR = 1
    SERVFAIL = 2
    NXDOMAIN = 3
    NOTIMP = 4
    REFUSED = 5


class DnsCodecErrorCode(StrEnum):
    INVALID_INPUT_TYPE = "invalid_input_type"
    INVALID_LIMIT = "invalid_limit"
    MESSAGE_TOO_LARGE = "message_too_large"
    INVALID_TRANSACTION_ID = "invalid_transaction_id"
    UNSUPPORTED_QUERY_TYPE = "unsupported_query_type"
    INVALID_QUERY_FLAGS = "invalid_query_flags"
    INVALID_NAME = "invalid_name"
    INVALID_LABEL = "invalid_label"
    NAME_TOO_LONG = "name_too_long"
    LABEL_LIMIT = "label_limit"
    ENCODED_MESSAGE_TOO_LARGE = "encoded_message_too_large"
    TRUNCATED_HEADER = "truncated_header"
    UNSUPPORTED_OPCODE = "unsupported_opcode"
    RESERVED_HEADER_BITS = "reserved_header_bits"
    COUNT_LIMIT = "count_limit"
    TRUNCATED_QUESTION = "truncated_question"
    TRUNCATED_RECORD = "truncated_record"
    TRUNCATED_NAME = "truncated_name"
    TRUNCATED_POINTER = "truncated_pointer"
    INVALID_POINTER_OFFSET = "invalid_pointer_offset"
    FORWARD_POINTER = "forward_pointer"
    SELF_POINTER = "self_pointer"
    POINTER_CYCLE = "pointer_cycle"
    POINTER_LIMIT = "pointer_limit"
    NAME_WORK_LIMIT = "name_work_limit"
    RESERVED_LABEL_PREFIX = "reserved_label_prefix"
    INVALID_RDLENGTH = "invalid_rdlength"
    INVALID_ADDRESS_RDATA = "invalid_address_rdata"
    MALFORMED_NAME_RDATA = "malformed_name_rdata"
    TRAILING_DATA = "trailing_data"


_ERROR_MESSAGES = {code: code.value.replace("_", " ") for code in DnsCodecErrorCode}


class DnsCodecError(ValueError):
    """A bounded DNS codec failure with no attacker-controlled text."""

    def __init__(self, code: DnsCodecErrorCode, offset: int | None = None):
        if offset is not None and (type(offset) is not int or offset < 0):
            raise TypeError("offset must be a non-negative integer or None")
        self.code = code
        self.offset = offset
        suffix = "" if offset is None else f" at offset {offset}"
        super().__init__(_ERROR_MESSAGES[code] + suffix)


class DnsEncodeError(DnsCodecError):
    pass


class DnsDecodeError(DnsCodecError):
    pass


@dataclass(frozen=True, slots=True)
class DnsWireName:
    labels: tuple[bytes, ...]

    def __post_init__(self):
        if not isinstance(self.labels, tuple):
            raise TypeError("labels must be a tuple")
        if not all(type(label) is bytes for label in self.labels):
            raise TypeError("labels must contain exact bytes values")
        if any(not label or len(label) > 63 for label in self.labels):
            raise ValueError("labels must contain 1..63 octets")
        if len(self.labels) > 127:
            raise ValueError("name has too many labels")
        if 1 + sum(1 + len(label) for label in self.labels) > 255:
            raise ValueError("expanded name exceeds 255 octets")


@dataclass(frozen=True, slots=True)
class DnsWireQuestion:
    name: DnsWireName
    record_type: int
    record_class: int

    def __post_init__(self):
        if type(self.name) is not DnsWireName:
            raise TypeError("name must be DnsWireName")
        for value in (self.record_type, self.record_class):
            if isinstance(value, bool) or not isinstance(value, int):
                raise TypeError("question codes must be integers")
            if not 0 <= value <= 0xFFFF:
                raise ValueError("question code is outside bounds")


@dataclass(frozen=True, slots=True)
class DnsWireRecord:
    owner: DnsWireName
    record_type: DnsWireType
    record_class: int
    ttl: int
    value: IPv4Address | IPv6Address | DnsWireName

    def __post_init__(self):
        if type(self.owner) is not DnsWireName or type(self.record_type) is not DnsWireType:
            raise TypeError("invalid record name or type")
        if isinstance(self.record_class, bool) or not isinstance(self.record_class, int):
            raise TypeError("record_class must be an integer")
        if not 0 <= self.record_class <= 0xFFFF:
            raise ValueError("record_class is outside bounds")
        if isinstance(self.ttl, bool) or not isinstance(self.ttl, int):
            raise TypeError("ttl must be an integer")
        if not 0 <= self.ttl <= 0xFFFFFFFF:
            raise ValueError("ttl is outside bounds")
        expected = {
            DnsWireType.A: IPv4Address,
            DnsWireType.AAAA: IPv6Address,
            DnsWireType.CNAME: DnsWireName,
            DnsWireType.PTR: DnsWireName,
        }[self.record_type]
        if type(self.value) is not expected:
            raise TypeError("record value does not match record type")


@dataclass(frozen=True, slots=True)
class DnsWireMessage:
    transaction_id: int
    is_response: bool
    authoritative: bool
    truncated: bool
    recursion_desired: bool
    recursion_available: bool
    rcode: int
    questions: tuple[DnsWireQuestion, ...]
    answers: tuple[DnsWireRecord, ...]
    authority_count: int
    additional_count: int

    def __post_init__(self):
        for field in ("transaction_id", "rcode", "authority_count", "additional_count"):
            value = getattr(self, field)
            if isinstance(value, bool) or not isinstance(value, int):
                raise TypeError(f"{field} must be an integer")
        if not 0 <= self.transaction_id <= 0xFFFF or not 0 <= self.rcode <= 15:
            raise ValueError("message code is outside bounds")
        if not 0 <= self.authority_count <= 0xFFFF or not 0 <= self.additional_count <= 0xFFFF:
            raise ValueError("section count is outside bounds")
        for field in (
            "is_response", "authoritative", "truncated",
            "recursion_desired", "recursion_available",
        ):
            if type(getattr(self, field)) is not bool:
                raise TypeError(f"{field} must be bool")
        if not isinstance(self.questions, tuple) or not all(
            type(item) is DnsWireQuestion for item in self.questions
        ):
            raise TypeError("questions must be a typed tuple")
        if not isinstance(self.answers, tuple) or not all(
            type(item) is DnsWireRecord for item in self.answers
        ):
            raise TypeError("answers must be a typed tuple")


_LIMIT_CEILINGS = {
    "max_message_size": 4096,
    "max_questions": 4,
    "max_answers": 32,
    "max_authority_records": 16,
    "max_additional_records": 16,
    "max_total_records": 64,
    "max_labels_per_name": 127,
    "max_label_length": 63,
    "max_expanded_name_length": 255,
    "max_pointer_hops": 32,
    "max_offsets_per_name": 256,
    "max_name_work_per_message": 8192,
    "max_rdata_size": 2048,
}


@dataclass(frozen=True, slots=True)
class DnsCodecLimits:
    max_message_size: int = 4096
    max_questions: int = 4
    max_answers: int = 32
    max_authority_records: int = 16
    max_additional_records: int = 16
    max_total_records: int = 64
    max_labels_per_name: int = 127
    max_label_length: int = 63
    max_expanded_name_length: int = 255
    max_pointer_hops: int = 32
    max_offsets_per_name: int = 256
    max_name_work_per_message: int = 8192
    max_rdata_size: int = 2048

    def __post_init__(self):
        for field, ceiling in _LIMIT_CEILINGS.items():
            value = getattr(self, field)
            if isinstance(value, bool) or not isinstance(value, int):
                raise DnsCodecError(DnsCodecErrorCode.INVALID_LIMIT)
            if value <= 0 or value > ceiling:
                raise DnsCodecError(DnsCodecErrorCode.INVALID_LIMIT)


_DEFAULT_LIMITS = DnsCodecLimits()
_SUPPORTED_TYPES = frozenset(DnsWireType)
_IN_CLASS = 1


def _validate_wire_name(name: object, limits: DnsCodecLimits) -> bytes:
    if type(name) is not DnsWireName:
        raise DnsEncodeError(DnsCodecErrorCode.INVALID_NAME)
    if len(name.labels) > limits.max_labels_per_name:
        raise DnsEncodeError(DnsCodecErrorCode.LABEL_LIMIT)
    encoded = bytearray()
    for label in name.labels:
        if type(label) is not bytes or not label:
            raise DnsEncodeError(DnsCodecErrorCode.INVALID_LABEL)
        if len(label) > limits.max_label_length:
            raise DnsEncodeError(DnsCodecErrorCode.INVALID_LABEL)
        encoded.append(len(label))
        encoded.extend(label)
    encoded.append(0)
    if len(encoded) > limits.max_expanded_name_length:
        raise DnsEncodeError(DnsCodecErrorCode.NAME_TOO_LONG)
    return bytes(encoded)


def encode_dns_query(
    transaction_id,
    name,
    record_type,
    *,
    recursion_desired=True,
    limits=_DEFAULT_LIMITS,
) -> bytes:
    if type(limits) is not DnsCodecLimits:
        raise DnsEncodeError(DnsCodecErrorCode.INVALID_LIMIT)
    if isinstance(transaction_id, bool) or not isinstance(transaction_id, int):
        raise DnsEncodeError(DnsCodecErrorCode.INVALID_TRANSACTION_ID)
    if not 0 <= transaction_id <= 0xFFFF:
        raise DnsEncodeError(DnsCodecErrorCode.INVALID_TRANSACTION_ID)
    if type(record_type) is not DnsWireType or record_type not in _SUPPORTED_TYPES:
        raise DnsEncodeError(DnsCodecErrorCode.UNSUPPORTED_QUERY_TYPE)
    if not isinstance(recursion_desired, bool):
        raise DnsEncodeError(DnsCodecErrorCode.INVALID_QUERY_FLAGS)
    qname = _validate_wire_name(name, limits)
    flags = 0x0100 if recursion_desired else 0
    result = (
        struct.pack("!HHHHHH", transaction_id, flags, 1, 0, 0, 0)
        + qname
        + struct.pack("!HH", int(record_type), _IN_CLASS)
    )
    if len(result) > limits.max_message_size:
        raise DnsEncodeError(DnsCodecErrorCode.ENCODED_MESSAGE_TOO_LARGE)
    return result


@dataclass(slots=True)
class _DecodeState:
    data: bytes
    limits: DnsCodecLimits
    name_work: int = 0

    def work(self, offset: int):
        self.name_work += 1
        if self.name_work > self.limits.max_name_work_per_message:
            raise DnsDecodeError(DnsCodecErrorCode.NAME_WORK_LIMIT, offset)


def _forward_path_closes_cycle(
    state: _DecodeState,
    target: int,
    active_offsets: set[int],
    pointer_hops: int,
) -> bool:
    """Boundedly classify a forbidden forward path without accepting it."""
    cursor = target
    visited = set(active_offsets)
    hops = pointer_hops
    if hops > state.limits.max_pointer_hops:
        raise DnsDecodeError(DnsCodecErrorCode.POINTER_LIMIT, target)
    while True:
        if cursor in visited:
            return True
        visited.add(cursor)
        if len(visited) > state.limits.max_offsets_per_name:
            raise DnsDecodeError(DnsCodecErrorCode.NAME_WORK_LIMIT, cursor)
        state.work(cursor)
        if cursor >= len(state.data):
            return False
        length = state.data[cursor]
        prefix = length & 0xC0
        if length == 0:
            return False
        if prefix == 0:
            cursor += 1 + length
            if cursor > len(state.data):
                return False
            continue
        if prefix != 0xC0 or cursor + 2 > len(state.data):
            return False
        next_target = ((length & 0x3F) << 8) | state.data[cursor + 1]
        if next_target >= len(state.data):
            return False
        hops += 1
        if hops > state.limits.max_pointer_hops:
            raise DnsDecodeError(DnsCodecErrorCode.POINTER_LIMIT, cursor)
        if next_target == cursor or next_target in visited:
            return True
        cursor = next_target


def _decode_name(
    state: _DecodeState,
    start: int,
    *,
    original_end: int | None = None,
) -> tuple[DnsWireName, int]:
    data = state.data
    cursor = start
    continuation: int | None = None
    labels: list[bytes] = []
    visited: set[int] = set()
    hops = 0
    expanded_length = 1
    following_pointer = False

    while True:
        if cursor in visited:
            raise DnsDecodeError(DnsCodecErrorCode.POINTER_CYCLE, cursor)
        visited.add(cursor)
        if len(visited) > state.limits.max_offsets_per_name:
            raise DnsDecodeError(DnsCodecErrorCode.NAME_WORK_LIMIT, cursor)
        state.work(cursor)
        if cursor >= len(data):
            raise DnsDecodeError(DnsCodecErrorCode.TRUNCATED_NAME, cursor)
        if not following_pointer and original_end is not None and cursor >= original_end:
            raise DnsDecodeError(DnsCodecErrorCode.TRUNCATED_NAME, cursor)

        length = data[cursor]
        prefix = length & 0xC0
        if length == 0:
            if not following_pointer and original_end is not None and cursor + 1 > original_end:
                raise DnsDecodeError(DnsCodecErrorCode.TRUNCATED_NAME, cursor)
            if continuation is None:
                continuation = cursor + 1
            return DnsWireName(tuple(labels)), continuation

        if prefix == 0:
            if length > state.limits.max_label_length:
                raise DnsDecodeError(DnsCodecErrorCode.INVALID_LABEL, cursor)
            label_end = cursor + 1 + length
            traversal_end = len(data) if following_pointer or original_end is None else original_end
            if label_end > traversal_end:
                raise DnsDecodeError(DnsCodecErrorCode.TRUNCATED_NAME, cursor)
            labels.append(data[cursor + 1:label_end])
            if len(labels) > state.limits.max_labels_per_name:
                raise DnsDecodeError(DnsCodecErrorCode.LABEL_LIMIT, cursor)
            expanded_length += 1 + length
            if expanded_length > state.limits.max_expanded_name_length:
                raise DnsDecodeError(DnsCodecErrorCode.NAME_TOO_LONG, cursor)
            cursor = label_end
            continue

        if prefix == 0xC0:
            pointer_end = cursor + 2
            traversal_end = len(data) if following_pointer or original_end is None else original_end
            if pointer_end > traversal_end:
                raise DnsDecodeError(DnsCodecErrorCode.TRUNCATED_POINTER, cursor)
            target = ((length & 0x3F) << 8) | data[cursor + 1]
            if target >= len(data):
                raise DnsDecodeError(DnsCodecErrorCode.INVALID_POINTER_OFFSET, cursor)
            if target == cursor:
                raise DnsDecodeError(DnsCodecErrorCode.SELF_POINTER, cursor)
            if target in visited:
                raise DnsDecodeError(DnsCodecErrorCode.POINTER_CYCLE, cursor)
            if target > cursor:
                if _forward_path_closes_cycle(state, target, visited, hops + 1):
                    raise DnsDecodeError(DnsCodecErrorCode.POINTER_CYCLE, cursor)
                raise DnsDecodeError(DnsCodecErrorCode.FORWARD_POINTER, cursor)
            hops += 1
            if hops > state.limits.max_pointer_hops:
                raise DnsDecodeError(DnsCodecErrorCode.POINTER_LIMIT, cursor)
            if continuation is None:
                continuation = pointer_end
            following_pointer = True
            cursor = target
            continue

        raise DnsDecodeError(DnsCodecErrorCode.RESERVED_LABEL_PREFIX, cursor)


def _unpack_question(state: _DecodeState, offset: int) -> tuple[DnsWireQuestion, int]:
    try:
        name, offset = _decode_name(state, offset)
    except DnsDecodeError as exc:
        if exc.code in {DnsCodecErrorCode.TRUNCATED_NAME, DnsCodecErrorCode.TRUNCATED_POINTER}:
            raise DnsDecodeError(DnsCodecErrorCode.TRUNCATED_QUESTION, exc.offset) from None
        raise
    if offset + 4 > len(state.data):
        raise DnsDecodeError(DnsCodecErrorCode.TRUNCATED_QUESTION, offset)
    record_type, record_class = struct.unpack_from("!HH", state.data, offset)
    return DnsWireQuestion(name, record_type, record_class), offset + 4


def _unpack_record(
    state: _DecodeState,
    offset: int,
    *,
    expose: bool,
) -> tuple[DnsWireRecord | None, int]:
    try:
        owner, offset = _decode_name(state, offset)
    except DnsDecodeError as exc:
        if exc.code in {DnsCodecErrorCode.TRUNCATED_NAME, DnsCodecErrorCode.TRUNCATED_POINTER}:
            raise DnsDecodeError(DnsCodecErrorCode.TRUNCATED_RECORD, exc.offset) from None
        raise
    if offset + 10 > len(state.data):
        raise DnsDecodeError(DnsCodecErrorCode.TRUNCATED_RECORD, offset)
    record_type, record_class, ttl, rdlength = struct.unpack_from("!HHIH", state.data, offset)
    rdata_start = offset + 10
    rdata_end = rdata_start + rdlength
    if rdlength > state.limits.max_rdata_size or rdata_end > len(state.data):
        raise DnsDecodeError(DnsCodecErrorCode.INVALID_RDLENGTH, rdata_start)
    next_offset = rdata_end
    if not expose or record_class != _IN_CLASS or record_type not in _SUPPORTED_TYPES:
        return None, next_offset

    wire_type = DnsWireType(record_type)
    if wire_type is DnsWireType.A:
        if rdlength != 4:
            raise DnsDecodeError(DnsCodecErrorCode.INVALID_ADDRESS_RDATA, rdata_start)
        value = IPv4Address(state.data[rdata_start:rdata_end])
    elif wire_type is DnsWireType.AAAA:
        if rdlength != 16:
            raise DnsDecodeError(DnsCodecErrorCode.INVALID_ADDRESS_RDATA, rdata_start)
        value = IPv6Address(state.data[rdata_start:rdata_end])
    else:
        try:
            value, continuation = _decode_name(state, rdata_start, original_end=rdata_end)
        except DnsDecodeError as exc:
            raise DnsDecodeError(DnsCodecErrorCode.MALFORMED_NAME_RDATA, exc.offset) from None
        if continuation != rdata_end:
            raise DnsDecodeError(DnsCodecErrorCode.MALFORMED_NAME_RDATA, continuation)
    return DnsWireRecord(owner, wire_type, record_class, ttl, value), next_offset


def decode_dns_message(data, *, limits=_DEFAULT_LIMITS) -> DnsWireMessage:
    if type(limits) is not DnsCodecLimits:
        raise DnsDecodeError(DnsCodecErrorCode.INVALID_LIMIT)
    if type(data) is not bytes:
        raise DnsDecodeError(DnsCodecErrorCode.INVALID_INPUT_TYPE)
    if len(data) > limits.max_message_size:
        raise DnsDecodeError(DnsCodecErrorCode.MESSAGE_TOO_LARGE)
    if len(data) < 12:
        raise DnsDecodeError(DnsCodecErrorCode.TRUNCATED_HEADER, len(data))

    transaction_id, flags, qdcount, ancount, nscount, arcount = struct.unpack_from(
        "!HHHHHH", data,
    )
    opcode = (flags >> 11) & 0xF
    if opcode != 0:
        raise DnsDecodeError(DnsCodecErrorCode.UNSUPPORTED_OPCODE, 2)
    if flags & 0x0070:
        raise DnsDecodeError(DnsCodecErrorCode.RESERVED_HEADER_BITS, 2)
    if (
        qdcount > limits.max_questions
        or ancount > limits.max_answers
        or nscount > limits.max_authority_records
        or arcount > limits.max_additional_records
        or ancount + nscount + arcount > limits.max_total_records
    ):
        raise DnsDecodeError(DnsCodecErrorCode.COUNT_LIMIT, 4)

    state = _DecodeState(data, limits)
    offset = 12
    questions: list[DnsWireQuestion] = []
    answers: list[DnsWireRecord] = []
    for _ in range(qdcount):
        question, offset = _unpack_question(state, offset)
        questions.append(question)
    for _ in range(ancount):
        record, offset = _unpack_record(state, offset, expose=True)
        if record is not None:
            answers.append(record)
    for _ in range(nscount):
        _, offset = _unpack_record(state, offset, expose=False)
    for _ in range(arcount):
        _, offset = _unpack_record(state, offset, expose=False)
    if offset != len(data):
        raise DnsDecodeError(DnsCodecErrorCode.TRAILING_DATA, offset)

    return DnsWireMessage(
        transaction_id=transaction_id,
        is_response=bool(flags & 0x8000),
        authoritative=bool(flags & 0x0400),
        truncated=bool(flags & 0x0200),
        recursion_desired=bool(flags & 0x0100),
        recursion_available=bool(flags & 0x0080),
        rcode=flags & 0xF,
        questions=tuple(questions),
        answers=tuple(answers),
        authority_count=nscount,
        additional_count=arcount,
    )
