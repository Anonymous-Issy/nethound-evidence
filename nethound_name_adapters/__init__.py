"""Public API for typed offline protocol-to-name adapters."""

from .adapters import (
    adapt_dhcp_client_name, adapt_dns_name, adapt_llmnr_name,
    adapt_mdns_host, adapt_mdns_instance, adapt_netbios_name, adapt_ptr_name,
)
from .models import (
    DhcpClientNameRecord, DhcpNameOption, DnsNameRecord, LlmnrNameRecord,
    MdnsHostRecord, MdnsInstanceRecord, NetbiosNameRecord,
    OfflineNameAdapterError, OfflineNameAttribution, PtrNameRecord,
    UnsupportedNameRecordError,
)

__all__ = [
    "OfflineNameAttribution",
    "DnsNameRecord",
    "PtrNameRecord",
    "MdnsHostRecord",
    "MdnsInstanceRecord",
    "LlmnrNameRecord",
    "NetbiosNameRecord",
    "DhcpClientNameRecord",
    "DhcpNameOption",
    "OfflineNameAdapterError",
    "UnsupportedNameRecordError",
    "adapt_dns_name",
    "adapt_ptr_name",
    "adapt_mdns_host",
    "adapt_mdns_instance",
    "adapt_llmnr_name",
    "adapt_netbios_name",
    "adapt_dhcp_client_name",
]
