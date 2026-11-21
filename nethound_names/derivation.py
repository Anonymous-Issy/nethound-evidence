"""Pure, deterministic derivation of name identifiers."""

from __future__ import annotations

from uuid import UUID, uuid5

from nethound_identity import IdentifierObservation, IdentifierType

from .models import NameObservation, NameType


_NAME_IDENTIFIER_NAMESPACE = UUID("6fd2fdd6-d043-5994-8e84-bf02a48cf012")
_IDENTIFIER_TYPES = {
    NameType.HOSTNAME: IdentifierType.HOSTNAME,
    NameType.FQDN: IdentifierType.HOSTNAME,
    NameType.MDNS_HOST: IdentifierType.MDNS_NAME,
    NameType.LLMNR_NAME: IdentifierType.LLMNR_NAME,
    NameType.NETBIOS_NAME: IdentifierType.NETBIOS_NAME,
    NameType.DHCP_CLIENT_NAME: IdentifierType.DHCP_HOSTNAME,
}


def derive_name_identifier(
    observation: NameObservation,
) -> IdentifierObservation | None:
    if not isinstance(observation, NameObservation):
        raise TypeError("observation must be a NameObservation")
    if not observation.success:
        return None
    identifier_type = _IDENTIFIER_TYPES.get(observation.name_type)
    if identifier_type is None:
        return None
    observation_id = uuid5(
        _NAME_IDENTIFIER_NAMESPACE,
        f"{observation.observation_id}|{identifier_type.value}|{observation.normalized_name}",
    )
    return IdentifierObservation(
        asset_id=observation.asset_id,
        identifier_type=identifier_type,
        value=observation.name,
        source=observation.source,
        timestamp=observation.observed_at,
        session_id=observation.session_id,
        reliability=observation.reliability,
        interface=observation.interface,
        interface_scope=observation.interface_scope,
        derived_from_observation_ids=(observation.observation_id,),
        observation_id=observation_id,
    )
