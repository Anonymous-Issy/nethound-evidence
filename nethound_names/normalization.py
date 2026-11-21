"""Deterministic name normalization using pinned modern IDNA behavior."""

from __future__ import annotations

import re
import unicodedata

import idna


_REQUIRED_IDNA_VERSION = "3.19"
if idna.__version__ != _REQUIRED_IDNA_VERSION:
    raise RuntimeError(
        f"nethound_names requires idna=={_REQUIRED_IDNA_VERSION}; "
        f"found {idna.__version__}"
    )

IDNA_POLICY = "idna-3.19:uts46-nontransitional-std3"
_SERVICE_RE = re.compile(r"^_[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")


def _require_text(value: object, *, allow_outer_space: bool = False) -> str:
    if not isinstance(value, str):
        raise TypeError("name must be text")
    if not value or not value.strip():
        raise ValueError("name must be nonblank")
    if not allow_outer_space and value != value.strip():
        raise ValueError("name must not contain outer whitespace")
    if any(unicodedata.category(char) == "Cc" for char in value):
        raise ValueError("name must not contain NUL or control characters")
    return value


def _dns_name(value: object) -> str:
    text = unicodedata.normalize("NFC", _require_text(value))
    if text.endswith(".."):
        raise ValueError("DNS name may contain at most one trailing root dot")
    body = text[:-1] if text.endswith(".") else text
    labels = body.split(".")
    if not labels or any(not label for label in labels):
        raise ValueError("DNS name contains an empty label")
    encoded: list[str] = []
    for label in labels:
        try:
            alabel = idna.encode(
                label, uts46=True, transitional=False, std3_rules=True,
            )
        except idna.IDNAError as exc:
            raise ValueError(f"invalid IDNA hostname label: {label!r}") from exc
        if not 1 <= len(alabel) <= 63:
            raise ValueError("DNS label must encode to 1..63 octets")
        encoded.append(alabel.decode("ascii").lower())
    wire_length = 1 + sum(1 + len(label.encode("ascii")) for label in encoded)
    if wire_length > 255:
        raise ValueError("DNS wire name exceeds 255 octets")
    return ".".join(encoded)


def _split_escaped_labels(value: str) -> list[str]:
    labels, current = [], []
    index = 0
    while index < len(value):
        char = value[index]
        if char == ".":
            labels.append("".join(current))
            current = []
            index += 1
            continue
        if char != "\\":
            current.append(char)
            index += 1
            continue
        index += 1
        if index >= len(value):
            raise ValueError("unterminated DNS escape")
        if index + 2 < len(value) and value[index:index + 3].isdigit():
            number = int(value[index:index + 3])
            if number > 255:
                raise ValueError("DNS decimal escape must be 000..255")
            current.append(chr(number))
            index += 3
        else:
            current.append(value[index])
            index += 1
    labels.append("".join(current))
    return labels


def _escape_instance(value: str) -> str:
    output = []
    for char in value:
        code = ord(char)
        if char in {".", "\\"}:
            output.append("\\" + char)
        elif code < 32 or code == 127:
            output.append(f"\\{code:03d}")
        else:
            output.append(char)
    return "".join(output)


def _mdns_instance(value: object) -> str:
    text = unicodedata.normalize("NFC", _require_text(value))
    if text.endswith(".."):
        raise ValueError("mDNS instance may contain at most one root dot")
    body = text[:-1] if text.endswith(".") else text
    labels = _split_escaped_labels(body)
    if len(labels) < 4 or any(not label for label in labels):
        raise ValueError("mDNS instance must contain instance, service, transport, domain")
    instance, service, transport = labels[:3]
    domain = ".".join(labels[3:])
    if not _SERVICE_RE.fullmatch(service):
        raise ValueError("invalid DNS-SD service label")
    if transport.casefold() not in {"_tcp", "_udp"}:
        raise ValueError("DNS-SD transport must be _tcp or _udp")
    normalized_instance = unicodedata.normalize("NFC", instance).casefold()
    if not 1 <= len(normalized_instance.encode("utf-8")) <= 63:
        raise ValueError("mDNS instance label must encode to 1..63 octets")
    normalized_domain = _dns_name(domain)
    normalized = ".".join((
        _escape_instance(normalized_instance), service.casefold(),
        transport.casefold(), normalized_domain,
    ))
    if 1 + sum(1 + len(label.encode("utf-8")) for label in _split_escaped_labels(normalized)) > 255:
        raise ValueError("mDNS service name exceeds DNS wire length")
    return normalized


def _netbios(value: object) -> str:
    original = _require_text(value, allow_outer_space=True)
    text = unicodedata.normalize("NFC", original.rstrip(" "))
    if not text:
        raise ValueError("NetBIOS name is empty after protocol padding")
    if len(text.encode("utf-8")) > 15:
        raise ValueError("decoded NetBIOS base name exceeds 15 bytes")
    return text.casefold()


def _dhcp(value: object) -> str:
    text = unicodedata.normalize("NFC", _require_text(value))
    try:
        return _dns_name(text)
    except ValueError:
        return text.casefold()


def _user_label(value: object) -> str:
    text = unicodedata.normalize("NFC", _require_text(value, allow_outer_space=True))
    normalized = text.strip().casefold()
    if not normalized:
        raise ValueError("user label must be nonblank")
    if len(normalized) > 256 or len(normalized.encode("utf-8")) > 1024:
        raise ValueError("user label exceeds the storage limit")
    return normalized


def normalize_name(name_type, value: object) -> str:
    """Return the canonical comparison form without altering original text."""
    kind = getattr(name_type, "value", name_type)
    if kind in {"hostname", "fqdn", "llmnr_name", "ptr_name"}:
        return _dns_name(value)
    if kind == "mdns_host":
        normalized = _dns_name(value)
        if not normalized.endswith(".local") or normalized == "local":
            raise ValueError("mDNS host name must have a label before .local")
        return normalized
    if kind == "mdns_instance":
        return _mdns_instance(value)
    if kind == "netbios_name":
        return _netbios(value)
    if kind == "dhcp_client_name":
        return _dhcp(value)
    if kind == "user_label":
        return _user_label(value)
    raise TypeError("name_type must be a supported NameType")
