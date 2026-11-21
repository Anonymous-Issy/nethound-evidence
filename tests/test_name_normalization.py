import pytest

from nethound_names import IDNA_POLICY, NameType, normalize_name


def test_idna_policy_is_explicit_pinned_nontransitional_uts46():
    assert IDNA_POLICY == "idna-3.19:uts46-nontransitional-std3"


@pytest.mark.parametrize(
    ("kind", "original", "expected"),
    [
        (NameType.HOSTNAME, "Host.Example", "host.example"),
        (NameType.FQDN, "Host.Example.", "host.example"),
        (NameType.LLMNR_NAME, "WORKSTATION", "workstation"),
        (NameType.PTR_NAME, "Pointer.Example.", "pointer.example"),
        (NameType.HOSTNAME, "bücher.example", "xn--bcher-kva.example"),
        (NameType.HOSTNAME, "faß.de", "xn--fa-hia.de"),
    ],
)
def test_dns_like_normalization(kind, original, expected):
    assert normalize_name(kind, original) == expected


@pytest.mark.parametrize(
    "value",
    ["", " ", " host", "host ", "host..example", "host.example..", "bad_name", "host\x00name", "host\nname"],
)
def test_dns_names_reject_malformed_input(value):
    with pytest.raises((TypeError, ValueError)):
        normalize_name(NameType.HOSTNAME, value)


def test_dns_label_octet_boundaries():
    assert normalize_name(NameType.HOSTNAME, "a" * 63) == "a" * 63
    with pytest.raises(ValueError):
        normalize_name(NameType.HOSTNAME, "a" * 64)


def test_dns_total_wire_length_boundary():
    valid = ".".join(("a" * 63, "b" * 63, "c" * 63, "d" * 61))
    assert normalize_name(NameType.FQDN, valid) == valid
    invalid = ".".join(("a" * 63,) * 4)
    with pytest.raises(ValueError, match="255"):
        normalize_name(NameType.FQDN, invalid)


def test_mdns_host_requires_nonempty_local_domain():
    assert normalize_name(NameType.MDNS_HOST, "Printer.LOCAL.") == "printer.local"
    for value in ("local", "printer.example"):
        with pytest.raises(ValueError):
            normalize_name(NameType.MDNS_HOST, value)


def test_mdns_instance_has_separate_escaped_component_normalization():
    value = r"My\.Printer._IPP._TCP.local."
    assert normalize_name(NameType.MDNS_INSTANCE, value) == r"my\.printer._ipp._tcp.local"


def test_mdns_decimal_escape_is_canonicalized_without_hostname_inference():
    assert normalize_name(
        NameType.MDNS_INSTANCE, r"Lab\032Printer._ipp._tcp.local"
    ) == "lab printer._ipp._tcp.local"


@pytest.mark.parametrize(
    "value",
    [
        "Printer.local", "Printer.ipp.tcp.local", "Printer._ipp._sctp.local",
        "Printer._bad!. _tcp.local", "Printer._ipp._tcp.local\\",
    ],
)
def test_malformed_mdns_instances_are_rejected(value):
    with pytest.raises((TypeError, ValueError)):
        normalize_name(NameType.MDNS_INSTANCE, value)


def test_netbios_removes_only_protocol_padding_from_normalized_form():
    assert normalize_name(NameType.NETBIOS_NAME, "WORKSTATION   ") == "workstation"


def test_netbios_decoded_byte_limit_and_controls():
    assert normalize_name(NameType.NETBIOS_NAME, "A" * 15) == "a" * 15
    for value in ("A" * 16, "BAD\x00NAME", "   "):
        with pytest.raises((TypeError, ValueError)):
            normalize_name(NameType.NETBIOS_NAME, value)


def test_dhcp_hostname_shaped_and_arbitrary_text_are_distinctly_supported():
    assert normalize_name(NameType.DHCP_CLIENT_NAME, "Client.Example.") == "client.example"
    assert normalize_name(NameType.DHCP_CLIENT_NAME, "Lab Device") == "lab device"


def test_dhcp_rejects_outer_whitespace_and_controls():
    for value in (" client", "client ", "bad\nclient"):
        with pytest.raises(ValueError):
            normalize_name(NameType.DHCP_CLIENT_NAME, value)


def test_user_label_preserves_non_dns_semantics_in_normalized_form():
    assert normalize_name(NameType.USER_LABEL, "  Lab Device #1  ") == "lab device #1"
    assert normalize_name(NameType.USER_LABEL, "Cafe\u0301") == "café"


def test_user_label_limits_and_controls():
    for value in (" ", "label\x00value", "x" * 257):
        with pytest.raises((TypeError, ValueError)):
            normalize_name(NameType.USER_LABEL, value)


def test_name_types_do_not_collapse_even_when_normalized_text_matches():
    assert normalize_name(NameType.HOSTNAME, "HOST") == normalize_name(NameType.LLMNR_NAME, "host")
    assert NameType.HOSTNAME is not NameType.LLMNR_NAME
