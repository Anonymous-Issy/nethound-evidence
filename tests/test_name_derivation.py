from datetime import datetime, timezone
from uuid import uuid4

import pytest

from nethound_identity import IdentifierType, InterfaceScope
from nethound_models import AssetRef, Confidence
from nethound_names import (
    NameObservation, NameProtocolContext, NameType,
    derive_name_identifier, normalize_name,
)


NOW = datetime(2026, 9, 3, 7, 0, tzinfo=timezone.utc)


def observed(kind, name, *, success=True):
    context = None
    if kind is NameType.NETBIOS_NAME:
        context = NameProtocolContext(netbios_suffix=0)
    elif kind is NameType.DHCP_CLIENT_NAME:
        context = NameProtocolContext(record_type="dhcp_option_12")
    elif kind is NameType.PTR_NAME:
        context = NameProtocolContext(
            query_name="2.0.192.in-addr.arpa", answer_owner="2.0.192.in-addr.arpa",
            record_type="PTR",
        )
    return NameObservation(
        session_id=uuid4(), asset_id=uuid4(), asset=AssetRef(ip_address="192.0.2.2"),
        name_type=kind, name=name if success else None,
        normalized_name=normalize_name(kind, name) if success else None,
        source="synthetic.name", interface="Ethernet",
        interface_scope=InterfaceScope.COLLECTION_INTERFACE,
        observed_at=NOW, reliability=Confidence.LOW, success=success,
        error_type=None if success else "timeout",
        error_message=None if success else "no response", protocol_context=context,
    )


@pytest.mark.parametrize(
    ("kind", "name", "identifier_type"),
    [
        (NameType.HOSTNAME, "host", IdentifierType.HOSTNAME),
        (NameType.FQDN, "host.example.", IdentifierType.HOSTNAME),
        (NameType.MDNS_HOST, "host.local", IdentifierType.MDNS_NAME),
        (NameType.LLMNR_NAME, "host", IdentifierType.LLMNR_NAME),
        (NameType.NETBIOS_NAME, "WORKSTATION", IdentifierType.NETBIOS_NAME),
        (NameType.DHCP_CLIENT_NAME, "client", IdentifierType.DHCP_HOSTNAME),
    ],
)
def test_supported_name_types_derive_expected_identifier(kind, name, identifier_type):
    source = observed(kind, name)
    result = derive_name_identifier(source)
    assert result.identifier_type is identifier_type
    assert result.value == source.name
    assert result.asset_id == source.asset_id
    assert result.session_id == source.session_id
    assert result.source == source.source
    assert result.reliability is source.reliability
    assert result.interface == source.interface
    assert result.derived_from_observation_ids == (source.observation_id,)


@pytest.mark.parametrize(
    ("kind", "name"),
    [
        (NameType.PTR_NAME, "host.example"),
        (NameType.MDNS_INSTANCE, "Printer._ipp._tcp.local"),
        (NameType.USER_LABEL, "Lab device"),
    ],
)
def test_nonidentity_name_categories_do_not_derive_identifier(kind, name):
    assert derive_name_identifier(observed(kind, name)) is None


def test_failed_observation_cannot_derive_identifier():
    assert derive_name_identifier(observed(NameType.HOSTNAME, "host", success=False)) is None


def test_derivation_is_deterministic_and_does_not_mutate_parent():
    source = observed(NameType.FQDN, "Host.Example.")
    first, second = derive_name_identifier(source), derive_name_identifier(source)
    assert first == second
    assert source.name_type is NameType.FQDN
    assert source.name == "Host.Example."


def test_personalized_looking_text_does_not_boost_reliability_or_create_claims():
    source = observed(NameType.MDNS_HOST, "synthetic-phone.local")
    result = derive_name_identifier(source)
    assert result.reliability is Confidence.LOW
    assert not hasattr(result, "owner")
    assert not hasattr(result, "device_type")
    assert not hasattr(result, "os")


def test_derivation_requires_name_observation():
    with pytest.raises(TypeError):
        derive_name_identifier("host")
