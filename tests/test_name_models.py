from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest

from nethound_identity import InterfaceScope
from nethound_models import AssetRef, Confidence
from nethound_names import NameObservation, NameProtocolContext, NameType, normalize_name


NOW = datetime(2026, 9, 3, 5, 0, tzinfo=timezone.utc)


def observation(name_type=NameType.HOSTNAME, name="host.example", **changes):
    context = None
    if name_type is NameType.PTR_NAME:
        context = NameProtocolContext(
            query_name="2.0.192.in-addr.arpa", answer_owner="2.0.192.in-addr.arpa",
            responder_ip="192.0.2.53", record_type="PTR", ttl_seconds=60,
        )
    elif name_type is NameType.NETBIOS_NAME:
        context = NameProtocolContext(record_type="NB", netbios_suffix=0)
    elif name_type is NameType.DHCP_CLIENT_NAME:
        context = NameProtocolContext(record_type="dhcp_option_12")
    values = dict(
        session_id=uuid4(), asset_id=uuid4(), asset=AssetRef(ip_address="192.0.2.2"),
        name_type=name_type, name=name,
        normalized_name=normalize_name(name_type, name) if name is not None else None,
        source="synthetic.test", interface="Ethernet",
        interface_scope=InterfaceScope.COLLECTION_INTERFACE,
        observed_at=NOW, reliability=Confidence.MEDIUM, success=True,
        protocol_context=context,
        expires_at=NOW + timedelta(seconds=60) if context and context.ttl_seconds == 60 else None,
    )
    values.update(changes)
    return NameObservation(**values)


def test_name_type_has_exact_semantic_categories():
    assert [item.value for item in NameType] == [
        "hostname", "fqdn", "mdns_host", "mdns_instance", "llmnr_name",
        "netbios_name", "dhcp_client_name", "ptr_name", "user_label",
    ]


def test_models_are_frozen():
    item = observation()
    with pytest.raises(FrozenInstanceError):
        item.name = "changed"
    with pytest.raises(FrozenInstanceError):
        NameProtocolContext().record_type = "PTR"


@pytest.mark.parametrize("field", ["observation_id", "session_id", "asset_id"])
def test_uuid_fields_require_uuid(field):
    with pytest.raises(TypeError):
        observation(**{field: "not-a-uuid"})


@pytest.mark.parametrize(
    "when",
    [datetime(2026, 9, 3), datetime(2026, 9, 3, tzinfo=timezone(timedelta(hours=1)))],
)
def test_observed_at_requires_strict_utc(when):
    with pytest.raises(ValueError):
        observation(observed_at=when)


def test_expires_at_requires_utc_and_cannot_precede_observation():
    with pytest.raises(ValueError):
        observation(expires_at=NOW - timedelta(seconds=1))
    with pytest.raises(ValueError):
        observation(expires_at=datetime(2026, 9, 3))


@pytest.mark.parametrize(("field", "value"), [("source", " "), ("interface", " Ethernet ")])
def test_source_and_interface_require_normalized_nonblank_text(field, value):
    with pytest.raises((TypeError, ValueError)):
        observation(**{field: value})


def test_interface_may_be_unspecified():
    assert observation(interface=None).interface is None


def test_assetref_snapshot_is_preserved_independently_of_canonical_asset():
    canonical = uuid4()
    ref = AssetRef(asset_id="historical-id", ip_address="192.0.2.9")
    item = observation(asset_id=canonical, asset=ref)
    assert item.asset_id == canonical
    assert item.asset == ref


def test_empty_historical_assetref_cannot_reach_name_observation():
    with pytest.raises(ValueError, match="at least one asset identifier"):
        observation(asset=AssetRef())


def test_success_requires_name_and_exact_normalized_value():
    with pytest.raises(ValueError):
        observation(name=None, normalized_name=None)
    with pytest.raises(ValueError, match="deterministic"):
        observation(normalized_name="wrong")


def test_success_rejects_error_information():
    with pytest.raises(ValueError):
        observation(error_type="protocol_error", error_message="bad response")


def test_failed_observation_requires_no_name_and_both_error_fields():
    failed = observation(
        name=None, normalized_name=None, success=False,
        error_type="timeout", error_message="no response before deadline",
    )
    assert not failed.success
    with pytest.raises((TypeError, ValueError)):
        replace(failed, error_message=None)
    with pytest.raises(ValueError):
        replace(failed, name="host", normalized_name="host")


def test_lineage_is_deduplicated_and_deterministically_sorted():
    left, right = uuid4(), uuid4()
    item = observation(derived_from_observation_ids=(right, left, right))
    assert item.derived_from_observation_ids == tuple(sorted((left, right), key=str))


def test_lineage_rejects_non_uuid_values():
    with pytest.raises(TypeError):
        observation(derived_from_observation_ids=("bad",))


def test_raw_reference_is_bounded_nonblank_text():
    assert observation(raw_reference="capture:record-1").raw_reference == "capture:record-1"
    for value in ("", " ", "x" * 2049):
        with pytest.raises((TypeError, ValueError)):
            observation(raw_reference=value)


@pytest.mark.parametrize("field", ["ttl_seconds", "netbios_suffix"])
def test_protocol_integer_fields_reject_bool(field):
    with pytest.raises(TypeError):
        NameProtocolContext(**{field: True})


@pytest.mark.parametrize(
    ("field", "value"),
    [("ttl_seconds", -1), ("ttl_seconds", 2**32), ("netbios_suffix", -1), ("netbios_suffix", 256)],
)
def test_protocol_integer_ranges(field, value):
    with pytest.raises(ValueError):
        NameProtocolContext(**{field: value})


def test_responder_ip_requires_canonical_valid_text():
    assert NameProtocolContext(responder_ip="2001:db8::1").responder_ip == "2001:db8::1"
    for value in ("bad", "2001:0db8::1", 123):
        with pytest.raises((TypeError, ValueError)):
            NameProtocolContext(responder_ip=value)


def test_ttl_requires_exact_expiry_and_zero_is_valid():
    context = NameProtocolContext(ttl_seconds=0)
    item = observation(protocol_context=context, expires_at=NOW)
    assert item.expires_at == item.observed_at
    with pytest.raises(ValueError, match="ttl_seconds"):
        observation(protocol_context=NameProtocolContext(ttl_seconds=5), expires_at=NOW)


def test_ptr_requires_typed_query_and_answer_context():
    assert observation(NameType.PTR_NAME, "host.example.").protocol_context.record_type == "PTR"
    with pytest.raises(ValueError):
        observation(NameType.PTR_NAME, "host.example.", protocol_context=None, expires_at=None)


def test_netbios_requires_suffix_context():
    assert observation(NameType.NETBIOS_NAME, "WORKSTATION").protocol_context.netbios_suffix == 0
    with pytest.raises(ValueError):
        observation(NameType.NETBIOS_NAME, "WORKSTATION", protocol_context=None)


@pytest.mark.parametrize("record_type", ["dhcp_option_12", "dhcp_option_81"])
def test_dhcp_context_distinguishes_option_12_and_81(record_type):
    item = observation(
        NameType.DHCP_CLIENT_NAME, "client-name",
        protocol_context=NameProtocolContext(record_type=record_type),
    )
    assert item.protocol_context.record_type == record_type


def test_user_label_rejects_network_protocol_context():
    with pytest.raises(ValueError):
        observation(
            NameType.USER_LABEL, "Lab device",
            protocol_context=NameProtocolContext(record_type="PTR"),
        )
