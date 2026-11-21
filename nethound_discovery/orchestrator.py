"""ARP discovery lifecycle, interpretation, and transactional v4 ingestion."""

from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timezone
from uuid import UUID, uuid4, uuid5

from nethound_identity import (
    Asset, AssetStatus, IdentifierObservation, IdentifierType,
    InterfaceScope, MacAddressClass, classify_mac,
)
from nethound_models import AssetRef, Confidence, ScanStatus
from nethound_observations import Observation, ScanSession
from nethound_persistence import (
    AssetRepository, IdentityRepository, ObservationRepository, SessionRepository,
)

from .arp_models import (
    CollectionStatus, DiscoveryError, DiscoveryErrorType, DiscoveryRunResult,
)
from .authorization import ActiveDiscoveryCapability, preflight_arp


_ASSET_NAMESPACE = UUID("fb8d2db5-ff5f-5d04-89fa-ae2e26424e28")


class ArpDiscoveryOrchestrator:
    def __init__(self, db, collector, *, clock=lambda: datetime.now(timezone.utc),
                 uuid_factory=uuid4, asset_repository=None, session_repository=None,
                 observation_repository=None, identity_repository=None):
        self.db, self.collector, self.clock, self.uuid_factory = db, collector, clock, uuid_factory
        self.assets = asset_repository or AssetRepository(db)
        self.sessions = session_repository or SessionRepository(db)
        self.observations = observation_repository or ObservationRepository(db)
        self.identities = identity_repository or IdentityRepository(db)

    def run(self, target, interface, authorization):
        preflight = preflight_arp(target, interface, authorization)
        if not preflight.accepted:
            return DiscoveryRunResult(None, None, (), (), (), (preflight.error,))

        session_id, started = self.uuid_factory(), self.clock()
        configuration = {
            "requested_target": target,
            "canonical_target": str(preflight.target),
            "authorization_id": str(authorization.authorization_id),
            "authorization_granted_at": authorization.granted_at.isoformat(),
            "capability": ActiveDiscoveryCapability.ARP.value,
            "authorization_ipv4_networks": sorted(
                str(network) for network in authorization.allowed_ipv4_networks
            ),
        }
        pending = ScanSession(session_id, started, None, ScanStatus.PENDING,
                              str(preflight.target), preflight.interface, "arp_discovery", configuration)
        try:
            self.sessions.add_scan_session(pending)
        except Exception as exc:
            return DiscoveryRunResult(None, None, (), (), (), (
                DiscoveryError(DiscoveryErrorType.PERSISTENCE_ERROR, str(exc),
                               exception_type=type(exc).__name__),
            ))
        running = replace(pending, status=ScanStatus.RUNNING)
        try:
            self.sessions.update_scan_session(running)
        except Exception as exc:
            errors = [DiscoveryError(
                DiscoveryErrorType.PERSISTENCE_ERROR, str(exc),
                exception_type=type(exc).__name__,
            )]
            final_status = self._finalize_failed(
                pending, errors, "ARP session startup failed"
            )
            return DiscoveryRunResult(
                session_id, final_status, (), (), (), tuple(errors)
            )

        result = self.collector.collect_preflight(preflight, authorization)
        if result.status is CollectionStatus.ERROR:
            errors = list(result.errors)
            final_status = self._finalize_failed(running, errors, "ARP collection failed")
            return DiscoveryRunResult(session_id, final_status, (), (), (), tuple(errors))

        assets, observations, identifiers = self._translate(
            running, result.replies, preflight.interface
        )
        terminal_status = (ScanStatus.PARTIAL if result.status is CollectionStatus.PARTIAL
                           else ScanStatus.COMPLETED)
        terminal = replace(
            running, status=terminal_status, completed_at=result.completed_at,
            error_summary="; ".join(error.message for error in result.errors) or None,
        )
        try:
            with self.db.transaction() as connection:
                for item in assets:
                    self.assets.add(item, connection=connection)
                for asset_id, observation in observations:
                    self.observations.add(observation, asset_id=asset_id,
                                          connection=connection)
                for identifier in identifiers:
                    self.identities.add_identifier(identifier, connection=connection)
                self.sessions.update_scan_session(terminal, connection=connection)
        except Exception as exc:
            errors = list(result.errors)
            errors.append(DiscoveryError(
                DiscoveryErrorType.PERSISTENCE_ERROR, str(exc),
                exception_type=type(exc).__name__,
            ))
            final_status = self._finalize_failed(
                running, errors, "ARP result persistence failed"
            )
            return DiscoveryRunResult(session_id, final_status, (), (), (), tuple(errors))

        return DiscoveryRunResult(
            session_id, terminal_status,
            tuple(item.asset_id for item in assets),
            tuple(observation.observation_id for _, observation in observations),
            tuple(item.observation_id for item in identifiers), tuple(result.errors),
        )

    def _finalize_failed(self, running, errors, summary):
        try:
            failed = replace(running, status=ScanStatus.FAILED,
                             completed_at=self.clock(), error_summary=summary)
            self.sessions.update_scan_session(failed)
            return ScanStatus.FAILED
        except Exception as exc:
            errors.append(DiscoveryError(
                DiscoveryErrorType.SESSION_FINALIZATION_ERROR, str(exc),
                exception_type=type(exc).__name__,
            ))
            return running.status

    def _translate(self, session, replies, interface):
        macs_by_ip = {}
        for reply in replies:
            macs_by_ip.setdefault(reply.ip_address, set()).add(reply.mac_address)
        grouped = {}
        reply_groups = []
        iface = interface or "<unspecified>"
        for reply in replies:
            classification = classify_mac(reply.mac_address)
            if classification.classification is MacAddressClass.GLOBALLY_ADMINISTERED_UNICAST:
                key = f"mac:{reply.mac_address}"
            elif len(macs_by_ip[reply.ip_address]) == 1:
                key = f"path:{iface}:ip:{reply.ip_address}"
            else:
                key = f"path:{iface}:ip:{reply.ip_address}:mac:{reply.mac_address}"
            asset_id = uuid5(_ASSET_NAMESPACE, f"{session.session_id}|{key}")
            grouped.setdefault(asset_id, []).append(reply)
            reply_groups.append((reply, asset_id))
        assets = tuple(sorted((
            Asset(asset_id, min(item.observed_at for item in facts),
                  AssetStatus.PROVISIONAL, None)
            for asset_id, facts in grouped.items()
        ), key=lambda item: str(item.asset_id)))
        observations, identifiers = [], []
        for reply, asset_id in reply_groups:
            arp = Observation(
                session.session_id, reply.observed_at, "discovery.arp", "arp_reply",
                AssetRef(mac_address=reply.mac_address, ip_address=reply.ip_address),
                None,
                {"ip_address": reply.ip_address, "mac_address": reply.mac_address,
                 "observed_ip_address": reply.observed_ip_address,
                 "observed_mac_address": reply.observed_mac_address},
                Confidence.HIGH, True,
            )
            observations.append((asset_id, arp))
            common = dict(
                asset_id=asset_id, source="discovery.arp",
                timestamp=reply.observed_at, session_id=session.session_id,
                reliability=Confidence.HIGH, interface=interface,
                interface_scope=InterfaceScope.COLLECTION_INTERFACE,
                derived_from_observation_ids=(arp.observation_id,),
            )
            identifiers.append(IdentifierObservation(
                identifier_type=IdentifierType.MAC_ADDRESS,
                value=reply.mac_address, **common,
            ))
            identifiers.append(IdentifierObservation(
                identifier_type=IdentifierType.IP_ADDRESS,
                value=reply.ip_address, **common,
            ))
        return assets, tuple(observations), tuple(identifiers)
