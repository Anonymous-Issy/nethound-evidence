from dataclasses import FrozenInstanceError, fields, replace
from datetime import datetime, timedelta, timezone
import inspect
from pathlib import Path
from uuid import uuid4

import pytest

from nethound_identity import InterfaceScope
from nethound_models import AssetRef, Confidence
from nethound_name_adapters import (
    DhcpClientNameRecord, DhcpNameOption, DnsNameRecord, LlmnrNameRecord,
    MdnsHostRecord, MdnsInstanceRecord, NetbiosNameRecord,
    OfflineNameAdapterError, OfflineNameAttribution, PtrNameRecord,
    UnsupportedNameRecordError, adapt_dhcp_client_name, adapt_dns_name,
    adapt_llmnr_name, adapt_mdns_host, adapt_mdns_instance,
    adapt_netbios_name, adapt_ptr_name,
)
from nethound_name_ingestion import OfflineNameEvidence, ingest_offline_name
from nethound_names import NameType


NOW = datetime(2026, 9, 6, 3, 0, tzinfo=timezone.utc)


def attribution(**changes):
    values = dict(
        session_id=uuid4(), asset_id=uuid4(),
        asset=AssetRef(asset_id="historical", ip_address="192.0.2.8"),
        source="offline.protocol", observed_at=NOW, reliability=Confidence.HIGH,
        interface="Ethernet", interface_scope=InterfaceScope.COLLECTION_INTERFACE,
        raw_reference="fixture:record:1",
        derived_from_observation_ids=(uuid4(),), observation_id=uuid4(),
    )
    values.update(changes)
    return OfflineNameAttribution(**values)


def dns(**changes):
    values = dict(
        attribution=attribution(), name_type=NameType.HOSTNAME,
        name="Host.Example", query_name="Host.Example",
        answer_owner="Host.Example", record_type="A",
        responder_ip="192.0.2.53", ttl_seconds=60, success=True,
    )
    values.update(changes)
    return DnsNameRecord(**values)


def ptr(**changes):
    values = dict(
        attribution=attribution(), name="Host.Example.",
        query_name="8.2.0.192.in-addr.arpa.",
        answer_owner="8.2.0.192.in-addr.arpa.", responder_ip="192.0.2.53",
        ttl_seconds=120, success=True,
    )
    values.update(changes)
    return PtrNameRecord(**values)


def mdns_host(**changes):
    values = dict(
        attribution=attribution(), name="Printer.local.",
        query_name="Printer.local.", answer_owner="Printer.local.",
        record_type="A", responder_ip="192.0.2.20", ttl_seconds=120,
        success=True,
    )
    values.update(changes)
    return MdnsHostRecord(**values)


def mdns_instance(**changes):
    values = dict(
        attribution=attribution(), name=r"My\.Printer._ipp._tcp.local.",
        query_name="_ipp._tcp.local.", answer_owner="_ipp._tcp.local.",
        responder_ip="192.0.2.20", ttl_seconds=4500, success=True,
    )
    values.update(changes)
    return MdnsInstanceRecord(**values)


def llmnr(**changes):
    values = dict(
        attribution=attribution(), name="WORKSTATION", query_name="WORKSTATION",
        answer_owner="WORKSTATION", record_type="AAAA",
        responder_ip="2001:db8::2", ttl_seconds=30, success=True,
    )
    values.update(changes)
    return LlmnrNameRecord(**values)


def netbios(**changes):
    values = dict(
        attribution=attribution(), name="WORKSTATION", suffix=0,
        responder_ip="192.0.2.9", success=True,
    )
    values.update(changes)
    return NetbiosNameRecord(**values)


def dhcp(**changes):
    values = dict(
        attribution=attribution(), name="client.example",
        option=DhcpNameOption.OPTION_12, success=True,
    )
    values.update(changes)
    return DhcpClientNameRecord(**values)


@pytest.mark.parametrize(("kind", "record_type"), [
    (NameType.HOSTNAME, "A"), (NameType.FQDN, "AAAA"),
    (NameType.FQDN, "CNAME"),
])
def test_dns_supported_types_map_and_preserve_context(kind, record_type):
    record = dns(name_type=kind, record_type=record_type, name="bücher.example")
    result = adapt_dns_name(record)
    assert result.name_type is kind
    assert result.name == "bücher.example"
    assert result.protocol_context.query_name == record.query_name
    assert result.protocol_context.answer_owner == record.answer_owner
    assert result.protocol_context.record_type == record_type
    assert result.protocol_context.responder_ip == record.responder_ip
    assert result.protocol_context.ttl_seconds == 60
    assert result.expires_at is None
    assert ingest_offline_name(result).normalized_name == "xn--bcher-kva.example"


def test_dns_cname_does_not_infer_or_expand_assertions():
    result = adapt_dns_name(dns(
        name_type=NameType.FQDN, record_type="CNAME",
        name="target.example", answer_owner="alias.example",
    ))
    assert isinstance(result, OfflineNameEvidence)
    assert result.name == "target.example"
    assert result.protocol_context.answer_owner == "alias.example"


def test_dns_rejects_wrong_name_type_unsupported_type_and_malformed_success():
    with pytest.raises(OfflineNameAdapterError) as wrong:
        adapt_dns_name(dns(name_type=NameType.LLMNR_NAME))
    assert wrong.value.field_category == "name_type"
    with pytest.raises(UnsupportedNameRecordError):
        adapt_dns_name(dns(record_type="MX"))
    with pytest.raises(OfflineNameAdapterError):
        adapt_dns_name(dns(answer_owner=None))
    with pytest.raises(OfflineNameAdapterError):
        adapt_dns_name(dns(name=None))


def test_ptr_mapping_fixed_context_and_downstream_compatibility():
    record = ptr()
    result = adapt_ptr_name(record)
    assert result.name_type is NameType.PTR_NAME
    assert result.protocol_context.record_type == "PTR"
    assert result.protocol_context.query_name == record.query_name
    assert result.protocol_context.answer_owner == record.answer_owner
    assert result.protocol_context.responder_ip == record.responder_ip
    assert result.protocol_context.ttl_seconds == 120
    assert ingest_offline_name(result).expires_at == NOW + timedelta(seconds=120)


@pytest.mark.parametrize("missing", ["query_name", "answer_owner"])
def test_ptr_requires_query_and_owner_for_success(missing):
    with pytest.raises(OfflineNameAdapterError):
        adapt_ptr_name(ptr(**{missing: None}))


def test_explicit_protocol_failure_is_preserved_without_fabrication():
    result = adapt_ptr_name(ptr(
        name=None, query_name=None, answer_owner=None, responder_ip=None,
        ttl_seconds=None, success=False, error_type="timeout",
        error_message="offline record reports no answer",
    ))
    assert not result.success and result.name is None
    assert result.error_type == "timeout"
    assert result.protocol_context.query_name is None
    assert result.protocol_context.record_type == "PTR"
    assert ingest_offline_name(result).normalized_name is None


@pytest.mark.parametrize("record_type", ["A", "AAAA"])
def test_mdns_host_maps_supported_address_records(record_type):
    record = mdns_host(record_type=record_type)
    result = adapt_mdns_host(record)
    assert result.name_type is NameType.MDNS_HOST
    assert result.name == "Printer.local."
    assert result.protocol_context.record_type == record_type
    assert ingest_offline_name(result).normalized_name == "printer.local"


def test_mdns_host_rejects_unsupported_type_and_downstream_invalid_name():
    with pytest.raises(UnsupportedNameRecordError):
        adapt_mdns_host(mdns_host(record_type="PTR"))
    evidence = adapt_mdns_host(mdns_host(name="printer.example"))
    with pytest.raises(ValueError):
        ingest_offline_name(evidence)


def test_mdns_instance_is_ptr_only_and_distinct_from_host():
    instance = adapt_mdns_instance(mdns_instance())
    host = adapt_mdns_host(mdns_host())
    assert instance.name_type is NameType.MDNS_INSTANCE
    assert host.name_type is NameType.MDNS_HOST
    assert instance.protocol_context.record_type == "PTR"
    assert instance.name == r"My\.Printer._ipp._tcp.local."
    assert ingest_offline_name(instance).normalized_name == r"my\.printer._ipp._tcp.local"
    assert "record_type" not in {field.name for field in fields(MdnsInstanceRecord)}


def test_invalid_mdns_instance_is_rejected_only_by_frozen_downstream_rules():
    result = adapt_mdns_instance(mdns_instance(name="Printer.local"))
    with pytest.raises(ValueError):
        ingest_offline_name(result)


@pytest.mark.parametrize("record_type", ["A", "AAAA"])
def test_llmnr_mapping_and_context(record_type):
    record = llmnr(record_type=record_type)
    result = adapt_llmnr_name(record)
    assert result.name_type is NameType.LLMNR_NAME
    assert result.protocol_context.record_type == record_type
    assert result.protocol_context.query_name == record.query_name
    assert result.protocol_context.answer_owner == record.answer_owner
    assert ingest_offline_name(result).normalized_name == "workstation"


def test_llmnr_rejects_unsupported_type_without_dns_or_mdns_inference():
    with pytest.raises(UnsupportedNameRecordError):
        adapt_llmnr_name(llmnr(record_type="CNAME"))
    assert adapt_llmnr_name(llmnr()).name_type is NameType.LLMNR_NAME


@pytest.mark.parametrize("suffix", [0, 255])
def test_netbios_mapping_suffix_and_no_record_type(suffix):
    record = netbios(suffix=suffix)
    result = adapt_netbios_name(record)
    assert result.name_type is NameType.NETBIOS_NAME
    assert result.protocol_context.netbios_suffix == suffix
    assert result.protocol_context.responder_ip == record.responder_ip
    assert result.protocol_context.record_type is None
    assert ingest_offline_name(result).normalized_name == "workstation"


@pytest.mark.parametrize("suffix", [-1, 256, True, "0"])
def test_netbios_invalid_suffix_is_chained_adapter_error(suffix):
    with pytest.raises(OfflineNameAdapterError) as caught:
        adapt_netbios_name(netbios(suffix=suffix))
    assert isinstance(caught.value.__cause__, (TypeError, ValueError))


def test_netbios_requires_suffix_and_does_not_parse_encoded_or_invalid_names():
    with pytest.raises(OfflineNameAdapterError):
        adapt_netbios_name(netbios(suffix=None))
    for name in ("A" * 16, "BAD\x00NAME"):
        result = adapt_netbios_name(netbios(name=name))
        with pytest.raises(ValueError):
            ingest_offline_name(result)


@pytest.mark.parametrize(("option", "expected"), [
    (DhcpNameOption.OPTION_12, "dhcp_option_12"),
    (DhcpNameOption.OPTION_81, "dhcp_option_81"),
])
def test_dhcp_options_map_without_invented_context(option, expected):
    result = adapt_dhcp_client_name(dhcp(option=option))
    assert result.name_type is NameType.DHCP_CLIENT_NAME
    assert result.protocol_context.record_type == expected
    assert result.protocol_context.ttl_seconds is None
    assert result.protocol_context.query_name is None
    assert result.protocol_context.answer_owner is None
    assert result.protocol_context.responder_ip is None
    assert ingest_offline_name(result).normalized_name == "client.example"


def test_dhcp_missing_or_unsupported_option_and_bad_name_fail_closed():
    with pytest.raises(OfflineNameAdapterError):
        adapt_dhcp_client_name(dhcp(option=None))
    with pytest.raises(UnsupportedNameRecordError):
        adapt_dhcp_client_name(dhcp(option=15))
    result = adapt_dhcp_client_name(dhcp(name=" client"))
    with pytest.raises(ValueError):
        ingest_offline_name(result)


def test_common_attribution_is_copied_exactly_without_identity_inference():
    metadata = attribution(observation_id=None)
    record = dns(attribution=metadata)
    before = replace(record)
    result = adapt_dns_name(record)
    assert result.session_id == metadata.session_id
    assert result.asset_id == metadata.asset_id
    assert result.asset is metadata.asset
    assert result.asset.asset_id != str(result.asset_id)
    assert result.source == metadata.source
    assert result.observed_at == metadata.observed_at
    assert result.reliability is metadata.reliability
    assert result.interface == metadata.interface
    assert result.interface_scope is metadata.interface_scope
    assert result.raw_reference == metadata.raw_reference
    assert result.derived_from_observation_ids == metadata.derived_from_observation_ids
    assert result.observation_id is None
    assert record == before


def test_models_are_immutable():
    with pytest.raises(FrozenInstanceError):
        attribution().source = "changed"
    with pytest.raises(FrozenInstanceError):
        dns().name = "changed"


@pytest.mark.parametrize(("adapter", "wrong"), [
    (adapt_dns_name, {}), (adapt_ptr_name, object()),
    (adapt_mdns_host, mdns_instance()), (adapt_mdns_instance, mdns_host()),
    (adapt_llmnr_name, {"name": "host"}),
    (adapt_netbios_name, object()), (adapt_dhcp_client_name, {}),
])
def test_wrong_typed_raw_and_packet_like_inputs_are_rejected(adapter, wrong):
    with pytest.raises(TypeError):
        adapter(wrong)


def test_malformed_outcomes_fail_closed():
    with pytest.raises(OfflineNameAdapterError):
        adapt_dns_name(dns(error_type="bad", error_message="bad"))
    with pytest.raises(OfflineNameAdapterError):
        adapt_dns_name(dns(
            name="host", success=False, error_type="timeout", error_message="failed",
        ))
    with pytest.raises(OfflineNameAdapterError):
        adapt_dns_name(dns(
            name=None, success=False, error_type="timeout", error_message=None,
        ))


def test_all_adapters_are_explicitly_compatible_with_phase_6b3():
    evidence = (
        adapt_dns_name(dns()), adapt_ptr_name(ptr()),
        adapt_mdns_host(mdns_host()), adapt_mdns_instance(mdns_instance()),
        adapt_llmnr_name(llmnr()), adapt_netbios_name(netbios()),
        adapt_dhcp_client_name(dhcp()),
    )
    observations = tuple(ingest_offline_name(item) for item in evidence)
    assert tuple(item.name_type for item in observations) == tuple(
        item.name_type for item in evidence
    )


def test_adapter_package_has_no_live_ingestion_or_persistence_dependencies():
    import nethound_name_adapters.adapters as adapters_module
    import nethound_name_adapters.models as models_module

    source = (inspect.getsource(adapters_module) + inspect.getsource(models_module)).casefold()
    forbidden = (
        "socket", "requests", "urllib", "scapy", "nethound_discovery",
        "transport", "collector", "capture", "pcap", "namerepository",
        "v4database", "nethound_persistence", "external api", "authorization",
        "elevation", "ingest_offline_name", "persist_offline_names",
    )
    assert not any(term in source for term in forbidden)
    package = Path(adapters_module.__file__).parent
    assert {path.name for path in package.glob("*.py")} == {
        "__init__.py", "adapters.py", "models.py",
    }
