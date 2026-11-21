"""Injected transport boundary; no live implementation is provided in Phase 5."""

from __future__ import annotations

from typing import Iterable, Protocol

from .arp_models import RawArpReply


class ArpTransportError(OSError):
    pass


class ArpTransport(Protocol):
    def exchange(self, target, interface, authorization) -> Iterable[RawArpReply]: ...
