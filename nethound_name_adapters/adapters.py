"""One-to-one adapters from decoded protocol records to offline name evidence."""

from __future__ import annotations

from nethound_name_ingestion import OfflineNameEvidence
from nethound_names import NameProtocolContext, NameType

from .models import (
    DhcpClientNameRecord, DhcpNameOption, DnsNameRecord, LlmnrNameRecord,
    MdnsHostRecord, MdnsInstanceRecord, NetbiosNameRecord,
    OfflineNameAdapterError, OfflineNameAttribution, PtrNameRecord,
    UnsupportedNameRecordError,
)


def _require_record(record, expected, protocol):
    if not isinstance(record, expected):
        raise TypeError(f"{protocol} adapter requires {expected.__name__}")
    if not isinstance(record.attribution, OfflineNameAttribution):
        raise TypeError("attribution must be OfflineNameAttribution")


def _require_outcome(record, protocol):
    if not isinstance(record.success, bool):
        raise OfflineNameAdapterError(
            protocol, "success must be bool", field_category="outcome",
        )
    if record.success:
        if record.name is None:
            raise OfflineNameAdapterError(
                protocol, "successful record requires name", field_category="name",
            )
        if record.error_type is not None or record.error_message is not None:
            raise OfflineNameAdapterError(
                protocol, "successful record cannot contain errors",
                field_category="outcome",
            )
    else:
        if record.name is not None:
            raise OfflineNameAdapterError(
                protocol, "failed record cannot contain name", field_category="name",
            )
        for field_name in ("error_type", "error_message"):
            value = getattr(record, field_name)
            if not isinstance(value, str) or not value.strip() or value != value.strip():
                raise OfflineNameAdapterError(
                    protocol, f"failed record requires normalized {field_name}",
                    field_category="outcome",
                )


def _context(protocol, **values):
    try:
        return NameProtocolContext(**values)
    except Exception as exc:
        raise OfflineNameAdapterError(
            protocol, "invalid protocol context", field_category="context",
        ) from exc


def _evidence(record, name_type, context):
    attribution = record.attribution
    return OfflineNameEvidence(
        session_id=attribution.session_id,
        asset_id=attribution.asset_id,
        asset=attribution.asset,
        name_type=name_type,
        name=record.name,
        source=attribution.source,
        observed_at=attribution.observed_at,
        reliability=attribution.reliability,
        success=record.success,
        interface=attribution.interface,
        interface_scope=attribution.interface_scope,
        error_type=record.error_type,
        error_message=record.error_message,
        protocol_context=context,
        expires_at=None,
        raw_reference=attribution.raw_reference,
        derived_from_observation_ids=attribution.derived_from_observation_ids,
        observation_id=attribution.observation_id,
    )


def _require_record_type(record_type, allowed, protocol, *, required):
    if record_type is None:
        if required:
            raise OfflineNameAdapterError(
                protocol, "successful record requires record_type",
                field_category="record_type",
            )
        return
    if not isinstance(record_type, str) or record_type not in allowed:
        raise UnsupportedNameRecordError(
            protocol, "record type is outside the Phase 6B.4 allowlist",
            field_category="record_type",
        )


def adapt_dns_name(record: DnsNameRecord) -> OfflineNameEvidence:
    protocol = "dns"
    _require_record(record, DnsNameRecord, protocol)
    _require_outcome(record, protocol)
    if record.name_type not in {NameType.HOSTNAME, NameType.FQDN}:
        raise OfflineNameAdapterError(
            protocol, "DNS name_type must be HOSTNAME or FQDN",
            field_category="name_type",
        )
    _require_record_type(
        record.record_type, {"A", "AAAA", "CNAME"}, protocol,
        required=record.success,
    )
    if record.success and record.answer_owner is None:
        raise OfflineNameAdapterError(
            protocol, "successful DNS record requires answer_owner",
            field_category="answer_owner",
        )
    context = _context(
        protocol, query_name=record.query_name, answer_owner=record.answer_owner,
        responder_ip=record.responder_ip, record_type=record.record_type,
        ttl_seconds=record.ttl_seconds,
    )
    return _evidence(record, record.name_type, context)


def adapt_ptr_name(record: PtrNameRecord) -> OfflineNameEvidence:
    protocol = "ptr"
    _require_record(record, PtrNameRecord, protocol)
    _require_outcome(record, protocol)
    if record.success and (record.query_name is None or record.answer_owner is None):
        raise OfflineNameAdapterError(
            protocol, "successful PTR record requires query and answer owner",
            field_category="context",
        )
    context = _context(
        protocol, query_name=record.query_name, answer_owner=record.answer_owner,
        responder_ip=record.responder_ip, record_type="PTR",
        ttl_seconds=record.ttl_seconds,
    )
    return _evidence(record, NameType.PTR_NAME, context)


def adapt_mdns_host(record: MdnsHostRecord) -> OfflineNameEvidence:
    protocol = "mdns_host"
    _require_record(record, MdnsHostRecord, protocol)
    _require_outcome(record, protocol)
    _require_record_type(
        record.record_type, {"A", "AAAA"}, protocol, required=record.success,
    )
    if record.success and record.answer_owner is None:
        raise OfflineNameAdapterError(
            protocol, "successful mDNS host record requires answer_owner",
            field_category="answer_owner",
        )
    context = _context(
        protocol, query_name=record.query_name, answer_owner=record.answer_owner,
        responder_ip=record.responder_ip, record_type=record.record_type,
        ttl_seconds=record.ttl_seconds,
    )
    return _evidence(record, NameType.MDNS_HOST, context)


def adapt_mdns_instance(record: MdnsInstanceRecord) -> OfflineNameEvidence:
    protocol = "mdns_instance"
    _require_record(record, MdnsInstanceRecord, protocol)
    _require_outcome(record, protocol)
    if record.success and record.answer_owner is None:
        raise OfflineNameAdapterError(
            protocol, "successful mDNS instance record requires answer_owner",
            field_category="answer_owner",
        )
    context = _context(
        protocol, query_name=record.query_name, answer_owner=record.answer_owner,
        responder_ip=record.responder_ip, record_type="PTR",
        ttl_seconds=record.ttl_seconds,
    )
    return _evidence(record, NameType.MDNS_INSTANCE, context)


def adapt_llmnr_name(record: LlmnrNameRecord) -> OfflineNameEvidence:
    protocol = "llmnr"
    _require_record(record, LlmnrNameRecord, protocol)
    _require_outcome(record, protocol)
    _require_record_type(
        record.record_type, {"A", "AAAA"}, protocol, required=record.success,
    )
    context = _context(
        protocol, query_name=record.query_name, answer_owner=record.answer_owner,
        responder_ip=record.responder_ip, record_type=record.record_type,
        ttl_seconds=record.ttl_seconds,
    )
    return _evidence(record, NameType.LLMNR_NAME, context)


def adapt_netbios_name(record: NetbiosNameRecord) -> OfflineNameEvidence:
    protocol = "netbios"
    _require_record(record, NetbiosNameRecord, protocol)
    _require_outcome(record, protocol)
    if record.success and record.suffix is None:
        raise OfflineNameAdapterError(
            protocol, "successful NetBIOS record requires suffix",
            field_category="suffix",
        )
    context = _context(
        protocol, responder_ip=record.responder_ip,
        netbios_suffix=record.suffix,
    )
    return _evidence(record, NameType.NETBIOS_NAME, context)


def adapt_dhcp_client_name(record: DhcpClientNameRecord) -> OfflineNameEvidence:
    protocol = "dhcp"
    _require_record(record, DhcpClientNameRecord, protocol)
    _require_outcome(record, protocol)
    if record.option is None:
        if record.success:
            raise OfflineNameAdapterError(
                protocol, "successful DHCP record requires option",
                field_category="option",
            )
        context = None
    elif not isinstance(record.option, DhcpNameOption):
        raise UnsupportedNameRecordError(
            protocol, "DHCP option is outside the Phase 6B.4 allowlist",
            field_category="option",
        )
    else:
        context = _context(
            protocol,
            record_type={
                DhcpNameOption.OPTION_12: "dhcp_option_12",
                DhcpNameOption.OPTION_81: "dhcp_option_81",
            }[record.option],
        )
    return _evidence(record, NameType.DHCP_CLIENT_NAME, context)
