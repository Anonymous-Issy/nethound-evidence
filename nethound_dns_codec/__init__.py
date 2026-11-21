"""Public API for the pure offline bounded DNS wire codec."""

from .codec import (
    DnsCodecError,
    DnsCodecErrorCode,
    DnsCodecLimits,
    DnsDecodeError,
    DnsEncodeError,
    DnsRcode,
    DnsWireMessage,
    DnsWireName,
    DnsWireQuestion,
    DnsWireRecord,
    DnsWireType,
    decode_dns_message,
    encode_dns_query,
)

__all__ = [
    "DnsCodecError",
    "DnsCodecErrorCode",
    "DnsCodecLimits",
    "DnsDecodeError",
    "DnsEncodeError",
    "DnsRcode",
    "DnsWireMessage",
    "DnsWireName",
    "DnsWireQuestion",
    "DnsWireRecord",
    "DnsWireType",
    "decode_dns_message",
    "encode_dns_query",
]
