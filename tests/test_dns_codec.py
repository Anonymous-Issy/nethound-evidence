import ast
import inspect
import struct
from dataclasses import FrozenInstanceError, fields
from ipaddress import IPv4Address, IPv6Address

import pytest

import nethound_dns_codec as codec_package
import nethound_dns_codec.codec as codec
from nethound_dns_codec.codec import (
    DnsCodecError, DnsCodecErrorCode, DnsCodecLimits, DnsDecodeError,
    DnsEncodeError, DnsRcode, DnsWireMessage, DnsWireName, DnsWireQuestion,
    DnsWireRecord, DnsWireType, decode_dns_message, encode_dns_query,
)


def wire_name(*labels):
    return b"".join(bytes((len(label),)) + label for label in labels) + b"\0"


def header(*, ident=0x1234, flags=0x8180, qd=1, an=0, ns=0, ar=0):
    return struct.pack("!HHHHHH", ident, flags, qd, an, ns, ar)


QUESTION = wire_name(b"Host", b"example") + struct.pack("!HH", 1, 1)


def rr(owner, kind, value, *, cls=1, ttl=60, rdlength=None):
    size = len(value) if rdlength is None else rdlength
    return owner + struct.pack("!HHIH", kind, cls, ttl, size) + value


def message(*, flags=0x8180, question=QUESTION, answers=(), authority=(), additional=()):
    return (header(flags=flags, qd=1 if question else 0, an=len(answers),
                   ns=len(authority), ar=len(additional)) + question
            + b"".join(answers) + b"".join(authority) + b"".join(additional))


def assert_error(code, data, **kwargs):
    with pytest.raises(DnsDecodeError) as caught:
        decode_dns_message(data, **kwargs)
    assert caught.value.code is code
    assert not hasattr(caught.value, "message")


@pytest.mark.parametrize("kind,number", [
    (DnsWireType.A, 1), (DnsWireType.AAAA, 28),
    (DnsWireType.CNAME, 5), (DnsWireType.PTR, 12),
])
def test_encode_supported_queries_exactly(kind, number):
    result = encode_dns_query(0x1234, DnsWireName((b"Host", b"example")), kind)
    assert result == header(flags=0x0100) + wire_name(b"Host", b"example") + struct.pack("!HH", number, 1)
    assert encode_dns_query(0x1234, DnsWireName((b"Host", b"example")), kind) == result


@pytest.mark.parametrize("ident", [0, 65535])
@pytest.mark.parametrize("rd", [True, False])
def test_encode_transaction_extremes_and_rd(ident, rd):
    result = encode_dns_query(ident, DnsWireName(()), DnsWireType.A, recursion_desired=rd)
    assert result == header(ident=ident, flags=0x0100 if rd else 0) + b"\0\0\1\0\1"


def test_encode_maximum_valid_name():
    name = DnsWireName((b"a" * 63, b"b" * 63, b"c" * 63, b"d" * 61))
    assert len(encode_dns_query(1, name, DnsWireType.PTR)) == 12 + 255 + 4


@pytest.mark.parametrize("ident", [-1, 65536, True, "1"])
def test_invalid_transaction_id(ident):
    with pytest.raises(DnsEncodeError) as caught:
        encode_dns_query(ident, DnsWireName(()), DnsWireType.A)
    assert caught.value.code is DnsCodecErrorCode.INVALID_TRANSACTION_ID


def test_invalid_query_inputs_and_size():
    with pytest.raises(DnsEncodeError) as caught:
        encode_dns_query(1, DnsWireName(()), 1)
    assert caught.value.code is DnsCodecErrorCode.UNSUPPORTED_QUERY_TYPE
    with pytest.raises(DnsEncodeError) as caught:
        encode_dns_query(1, DnsWireName(()), DnsWireType.A, recursion_desired=1)
    assert caught.value.code is DnsCodecErrorCode.INVALID_QUERY_FLAGS
    with pytest.raises(DnsEncodeError) as caught:
        encode_dns_query(1, DnsWireName((b"a" * 20,)), DnsWireType.A,
                         limits=DnsCodecLimits(max_message_size=20))
    assert caught.value.code is DnsCodecErrorCode.ENCODED_MESSAGE_TOO_LARGE


def test_root_question_and_qr_zero_decode():
    decoded = decode_dns_message(header(flags=0, qd=1) + b"\0\0\1\0\1")
    assert decoded.questions == (DnsWireQuestion(DnsWireName(()), 1, 1),)
    assert decoded.is_response is False and decoded.rcode == 0


@pytest.mark.parametrize("kind,value,expected", [
    (1, b"\xc0\x00\x02\x01", IPv4Address("192.0.2.1")),
    (28, bytes.fromhex("20010db8000000000000000000000001"), IPv6Address("2001:db8::1")),
    (5, wire_name(b"Target", b"example"), DnsWireName((b"Target", b"example"))),
    (12, wire_name(b"Ptr", b"example"), DnsWireName((b"Ptr", b"example"))),
])
@pytest.mark.parametrize("ttl", [0, 0xFFFFFFFF])
def test_supported_answers_and_ttl(kind, value, expected, ttl):
    decoded = decode_dns_message(message(answers=(rr(b"\xc0\x0c", kind, value, ttl=ttl),)))
    assert decoded.answers[0].owner.labels == (b"Host", b"example")
    assert decoded.answers[0].value == expected
    assert decoded.answers[0].ttl == ttl


@pytest.mark.parametrize("kind", [5, 12])
def test_compressed_name_rdata_targets_question(kind):
    decoded = decode_dns_message(message(answers=(rr(b"\xc0\x0c", kind, b"\xc0\x0c"),)))
    assert decoded.answers[0].value == DnsWireName((b"Host", b"example"))


def test_pointer_to_pointer_chain_and_name_ending_pointer():
    # First question stores a pointer at offset 18; the second name points to it.
    first = wire_name(b"base") + struct.pack("!HH", 1, 1)
    second_start = 12 + len(first)
    second = b"\xc0\x0c" + struct.pack("!HH", 1, 1)
    data = header(qd=2, an=1) + first + second
    answer = rr(struct.pack("!H", 0xC000 | second_start), 1, b"\x7f\0\0\1")
    decoded = decode_dns_message(data + answer)
    assert decoded.answers[0].owner == DnsWireName((b"base",))


def test_raw_case_is_preserved():
    decoded = decode_dns_message(message(answers=(rr(b"\xc0\x0c", 5, wire_name(b"MiXeD")),)))
    assert decoded.questions[0].name.labels == (b"Host", b"example")
    assert decoded.answers[0].value.labels == (b"MiXeD",)


def test_header_wire_facts():
    decoded = decode_dns_message(header(flags=0x8783, qd=0))
    assert decoded.is_response and decoded.authoritative and decoded.truncated
    assert decoded.recursion_desired and decoded.recursion_available
    assert decoded.rcode == DnsRcode.NXDOMAIN
    assert decoded.questions == () and decoded.answers == ()
    assert decode_dns_message(header(flags=0x818F, qd=0)).rcode == 15


def test_noerror_zero_answer():
    decoded = decode_dns_message(message())
    assert decoded.rcode == 0 and decoded.answers == ()


def test_unknown_unsupported_class_and_skipped_sections():
    unknown = rr(b"\xc0\x0c", 16, b"abc")
    unsupported_class = rr(b"\xc0\x0c", 1, b"\x7f\0\0\1", cls=3)
    authority = rr(b"\xc0\x0c", 2, b"\xc0\x0c")
    opt = rr(b"\0", 41, b"")
    decoded = decode_dns_message(message(
        answers=(unknown, unsupported_class), authority=(authority,), additional=(opt,),
    ))
    assert decoded.answers == ()
    assert decoded.authority_count == decoded.additional_count == 1


@pytest.mark.parametrize("size,code", [(0, DnsCodecErrorCode.TRUNCATED_HEADER),
                                         (11, DnsCodecErrorCode.TRUNCATED_HEADER),
                                         (4097, DnsCodecErrorCode.MESSAGE_TOO_LARGE)])
def test_message_size_failures(size, code):
    assert_error(code, b"\0" * size)


@pytest.mark.parametrize("counts", [
    dict(qd=5), dict(an=33), dict(ns=17), dict(ar=17), dict(an=32, ns=16, ar=17),
])
def test_count_limits(counts):
    assert_error(DnsCodecErrorCode.COUNT_LIMIT, header(**counts))


def test_total_record_limit_can_be_tightened():
    assert_error(DnsCodecErrorCode.COUNT_LIMIT, header(an=1, ns=1),
                 limits=DnsCodecLimits(max_total_records=1))


@pytest.mark.parametrize("data,code", [
    (header(qd=1) + b"\0\0", DnsCodecErrorCode.TRUNCATED_QUESTION),
    (header(qd=0, an=1) + b"\xc0", DnsCodecErrorCode.TRUNCATED_RECORD),
    (header(qd=0, an=1) + b"\0\0\1", DnsCodecErrorCode.TRUNCATED_RECORD),
])
def test_truncated_structures(data, code):
    assert_error(code, data)


def test_rdlength_bounds_and_supported_address_lengths():
    assert_error(DnsCodecErrorCode.INVALID_RDLENGTH,
                 message(answers=(rr(b"\xc0\x0c", 16, b"x", rdlength=2),)))
    assert_error(DnsCodecErrorCode.INVALID_RDLENGTH,
                 message(answers=(rr(b"\xc0\x0c", 16, b"xx"),)),
                 limits=DnsCodecLimits(max_rdata_size=1))
    for kind, value in ((1, b"abc"), (28, b"abc")):
        assert_error(DnsCodecErrorCode.INVALID_ADDRESS_RDATA,
                     message(answers=(rr(b"\xc0\x0c", kind, value),)))


@pytest.mark.parametrize("name,code", [
    (b"\xc0", DnsCodecErrorCode.TRUNCATED_QUESTION),
    (b"\xc0\xff", DnsCodecErrorCode.INVALID_POINTER_OFFSET),
    (b"\x40", DnsCodecErrorCode.RESERVED_LABEL_PREFIX),
    (b"\x80", DnsCodecErrorCode.RESERVED_LABEL_PREFIX),
    (b"\x01", DnsCodecErrorCode.TRUNCATED_QUESTION),
])
def test_malformed_question_names(name, code):
    assert_error(code, header(qd=1) + name)


def test_self_forward_and_two_node_cycles():
    assert_error(DnsCodecErrorCode.SELF_POINTER, header(qd=1) + b"\xc0\x0c\0\1\0\1")
    assert_error(DnsCodecErrorCode.FORWARD_POINTER,
                 header(qd=1) + b"\xc0\x0e\0\0\0\0")
    assert_error(DnsCodecErrorCode.POINTER_CYCLE,
                 header(qd=1) + b"\xc0\x0e\xc0\x0c\0\1\0\1")


def test_forward_probe_counts_closing_pointer_before_cycle_result():
    assert_error(
        DnsCodecErrorCode.POINTER_LIMIT,
        header(qd=1) + b"\xc0\x0e\xc0\x0c\0\1\0\1",
        limits=DnsCodecLimits(max_pointer_hops=1),
    )


def backward_pointer_chain(count):
    question = b"\xc0\0" + struct.pack("!HH", 1, 1)
    parts = [header(ident=1, qd=1, an=count), question]
    previous_owner = 12
    offset = 12 + len(question)
    for _ in range(count):
        owner = struct.pack("!H", 0xC000 | previous_owner)
        record = rr(owner, 1, b"\x7f\0\0\1")
        parts.append(record)
        previous_owner = offset
        offset += len(record)
    return b"".join(parts)


def test_pointer_hop_boundary_exact_and_plus_one():
    assert len(decode_dns_message(
        backward_pointer_chain(31), limits=DnsCodecLimits(max_pointer_hops=32),
    ).answers) == 31
    assert_error(
        DnsCodecErrorCode.POINTER_LIMIT, backward_pointer_chain(32),
        limits=DnsCodecLimits(max_pointer_hops=32),
    )


def test_pointer_and_name_work_limits():
    # Question pointer -> offset 0 root; answer owner -> question pointer.
    question = b"\xc0\0" + struct.pack("!HH", 1, 1)
    data = (header(ident=1, qd=1, an=1) + question
            + rr(b"\xc0\x0c", 1, b"\x7f\0\0\1"))
    assert_error(DnsCodecErrorCode.POINTER_LIMIT, data,
                 limits=DnsCodecLimits(max_pointer_hops=1))
    assert_error(DnsCodecErrorCode.NAME_WORK_LIMIT,
                 header(qd=1) + wire_name(b"a") + struct.pack("!HH", 1, 1),
                 limits=DnsCodecLimits(max_offsets_per_name=1))
    assert_error(DnsCodecErrorCode.NAME_WORK_LIMIT, message(),
                 limits=DnsCodecLimits(max_name_work_per_message=1))


def test_offset_and_aggregate_work_exact_boundaries():
    one_label = header(qd=1) + wire_name(b"a") + struct.pack("!HH", 1, 1)
    assert decode_dns_message(one_label, limits=DnsCodecLimits(max_offsets_per_name=2))
    assert_error(DnsCodecErrorCode.NAME_WORK_LIMIT, one_label,
                 limits=DnsCodecLimits(max_offsets_per_name=1))
    two_roots = header(qd=2) + b"\0\0\1\0\1" * 2
    assert len(decode_dns_message(
        two_roots, limits=DnsCodecLimits(max_name_work_per_message=2),
    ).questions) == 2
    assert_error(DnsCodecErrorCode.NAME_WORK_LIMIT, two_roots,
                 limits=DnsCodecLimits(max_name_work_per_message=1))


def test_label_and_expanded_name_limits_on_decode():
    data = header(qd=1) + wire_name(b"a", b"b") + b"\0\1\0\1"
    assert_error(DnsCodecErrorCode.LABEL_LIMIT, data,
                 limits=DnsCodecLimits(max_labels_per_name=1))
    assert_error(DnsCodecErrorCode.NAME_TOO_LONG, data,
                 limits=DnsCodecLimits(max_expanded_name_length=3))
    overlong = wire_name(*(b"a" * 63 for _ in range(4)))
    assert_error(DnsCodecErrorCode.NAME_TOO_LONG,
                 header(qd=1) + overlong + struct.pack("!HH", 1, 1))
    too_many = wire_name(*(b"a" for _ in range(128)))
    assert_error(DnsCodecErrorCode.LABEL_LIMIT,
                 header(qd=1) + too_many + struct.pack("!HH", 1, 1))


@pytest.mark.parametrize("kind", [5, 12])
def test_name_rdata_malformed_and_boundary_escape(kind):
    for value, declared in ((b"\x03ab", 3), (b"\0x", 2), (b"\xc0", 1)):
        assert_error(DnsCodecErrorCode.MALFORMED_NAME_RDATA,
                     message(answers=(rr(b"\xc0\x0c", kind, value, rdlength=declared),)))


def test_legal_rdata_pointer_can_target_whole_message():
    decoded = decode_dns_message(message(answers=(rr(b"\xc0\x0c", 5, b"\xc0\x0c"),)))
    assert decoded.answers[0].value == decoded.questions[0].name


@pytest.mark.parametrize("kind", [5, 12])
def test_name_rdata_pointer_straddling_end_is_atomic(kind):
    with pytest.raises(DnsDecodeError) as caught:
        decode_dns_message(message(answers=(rr(b"\xc0\x0c", kind, b"\xc0", rdlength=1),)))
    assert caught.value.code is DnsCodecErrorCode.MALFORMED_NAME_RDATA
    assert not hasattr(caught.value, "answers")


@pytest.mark.parametrize("section", ["authority", "additional"])
def test_skipped_section_invalid_rdlength_is_rejected(section):
    malformed = rr(b"\xc0\x0c", 16, b"x", rdlength=2)
    args = {"authority": (), "additional": ()}
    args[section] = (malformed,)
    assert_error(DnsCodecErrorCode.INVALID_RDLENGTH, message(**args))


def test_non_in_supported_type_is_structural_only_but_still_bounded():
    decoded = decode_dns_message(message(answers=(rr(b"\xc0\x0c", 1, b"x", cls=3),)))
    assert decoded.answers == ()
    assert_error(DnsCodecErrorCode.INVALID_RDLENGTH,
                 message(answers=(rr(b"\xc0\x0c", 1, b"x", cls=3, rdlength=2),)))
    assert_error(DnsCodecErrorCode.INVALID_RDLENGTH,
                 message(answers=(rr(b"\xc0\x0c", 1, b"xx", cls=3),)),
                 limits=DnsCodecLimits(max_rdata_size=1))


def test_tightened_label_and_message_size_boundaries():
    exact_label = header(qd=1) + wire_name(b"abc") + struct.pack("!HH", 1, 1)
    assert decode_dns_message(exact_label, limits=DnsCodecLimits(max_label_length=3))
    over_label = header(qd=1) + wire_name(b"abcd") + struct.pack("!HH", 1, 1)
    assert_error(DnsCodecErrorCode.INVALID_LABEL, over_label,
                 limits=DnsCodecLimits(max_label_length=3))
    exact_message = header(qd=0)
    assert decode_dns_message(exact_message, limits=DnsCodecLimits(max_message_size=12))
    assert_error(DnsCodecErrorCode.MESSAGE_TOO_LARGE, exact_message + b"x",
                 limits=DnsCodecLimits(max_message_size=12))


def test_malformed_decode_error_is_deterministic():
    data = header(qd=1) + b"\xc0\xff"
    outcomes = []
    for _ in range(3):
        with pytest.raises(DnsDecodeError) as caught:
            decode_dns_message(data)
        outcomes.append((type(caught.value), caught.value.code, caught.value.offset))
    assert outcomes == [outcomes[0]] * 3


@pytest.mark.parametrize("flags,code", [
    (0x8800, DnsCodecErrorCode.UNSUPPORTED_OPCODE),
    (0x8040, DnsCodecErrorCode.RESERVED_HEADER_BITS),
])
def test_invalid_header_flags(flags, code):
    assert_error(code, header(flags=flags))


def test_trailing_data_is_rejected():
    assert_error(DnsCodecErrorCode.TRAILING_DATA, header(qd=0) + b"x")


@pytest.mark.parametrize("section", ["answer", "authority", "additional"])
def test_late_malformed_record_is_atomic(section):
    valid = rr(b"\xc0\x0c", 1, b"\x7f\0\0\1")
    malformed = b"\0\0\1"
    args = {"answers": (valid,), "authority": (), "additional": ()}
    args[{"answer": "answers", "authority": "authority", "additional": "additional"}[section]] += (malformed,)
    with pytest.raises(DnsDecodeError) as caught:
        decode_dns_message(message(**args))
    assert not hasattr(caught.value, "message")
    assert not hasattr(caught.value, "answers")


def test_models_are_frozen_slotted_and_validate_integer_bools():
    name = DnsWireName((b"a",))
    question = DnsWireQuestion(name, 1, 1)
    record = DnsWireRecord(name, DnsWireType.A, 1, 0, IPv4Address("127.0.0.1"))
    model = DnsWireMessage(1, True, False, False, True, True, 0,
                           (question,), (record,), 0, 0)
    with pytest.raises(FrozenInstanceError):
        model.rcode = 1
    assert all(hasattr(kind, "__slots__") for kind in
               (DnsWireName, DnsWireQuestion, DnsWireRecord, DnsWireMessage, DnsCodecLimits))
    with pytest.raises(TypeError):
        DnsWireName([b"a"])
    with pytest.raises(TypeError):
        DnsWireQuestion(name, True, 1)
    with pytest.raises(TypeError):
        DnsWireRecord(name, DnsWireType.A, 1, True, IPv4Address("127.0.0.1"))


def test_public_message_count_and_error_offset_contracts():
    args = (1, True, False, False, True, True, 0, (), ())
    assert DnsWireMessage(*args, 65535, 65535).authority_count == 65535
    for authority, additional in ((65536, 0), (0, 65536), (-1, 0), (0, -1),
                                  (True, 0), (0, True)):
        with pytest.raises((TypeError, ValueError)):
            DnsWireMessage(*args, authority, additional)
    assert DnsCodecError(DnsCodecErrorCode.INVALID_NAME).offset is None
    assert DnsCodecError(DnsCodecErrorCode.INVALID_NAME, 0).offset == 0
    assert DnsCodecError(DnsCodecErrorCode.INVALID_NAME, 123).offset == 123
    class IntSubclass(int):
        pass

    for offset in (True, IntSubclass(1), -1, 1.5, "1", object()):
        with pytest.raises(TypeError):
            DnsCodecError(DnsCodecErrorCode.INVALID_NAME, offset)


def test_limit_defaults_and_validation_and_immutable_default():
    expected = (4096, 4, 32, 16, 16, 64, 127, 63, 255, 32, 256, 8192, 2048)
    assert tuple(getattr(DnsCodecLimits(), item.name) for item in fields(DnsCodecLimits)) == expected
    for field in fields(DnsCodecLimits):
        for value in (0, -1, True, getattr(DnsCodecLimits(), field.name) + 1):
            with pytest.raises(DnsCodecError) as caught:
                DnsCodecLimits(**{field.name: value})
            assert caught.value.code is DnsCodecErrorCode.INVALID_LIMIT
    assert inspect.signature(decode_dns_message).parameters["limits"].default is codec._DEFAULT_LIMITS
    with pytest.raises(FrozenInstanceError):
        codec._DEFAULT_LIMITS.max_answers = 1


def test_source_import_boundary():
    tree = ast.parse(inspect.getsource(codec))
    imports = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imports.update(alias.name.casefold() for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imports.add(node.module.casefold())
    forbidden = {
        "socket", "asyncio", "selectors", "scapy", "pcap", "requests", "urllib",
        "subprocess", "time", "uuid", "random", "os", "nethound_discovery",
        "nethound_persistence", "nethound_name_pipeline", "nethound_name_ingestion",
        "nethound_name_adapters", "nethound_name_collection.collector",
        "nethound_name_collection.models",
    }
    assert imports.isdisjoint(forbidden)
    assert imports <= {"__future__", "struct", "dataclasses", "enum", "ipaddress"}
    package_tree = ast.parse(inspect.getsource(codec_package))
    package_imports = {
        node.module.casefold()
        for node in ast.walk(package_tree)
        if isinstance(node, ast.ImportFrom) and node.module
    }
    assert package_imports == {"codec"}
    assert not any(isinstance(node, ast.Call) for node in ast.walk(package_tree))
