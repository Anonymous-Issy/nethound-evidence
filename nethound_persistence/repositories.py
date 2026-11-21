"""Persistence-independent domain repositories for the v4 schema."""

from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import timedelta
from uuid import UUID, uuid5

from nethound_identity import (
    Asset, AssetStatus, CorrelationDecision, CorrelationPolicy,
    CorrelationResult, CorrelationSignal, CorrelationSignalFamily,
    CorrelationSignalType, IdentifierObservation, IdentifierType,
    InterfaceScope, ServiceFingerprint, SignalDirection, SignalStrength,
)
from nethound_models import AssetRef, Confidence, ScanStatus, ServiceRef
from nethound_names import (
    NameObservation, NameProtocolContext, NameType, normalize_name,
)
from nethound_observations import Observation, ScanSession, ServiceObservation, ServiceState

from .database import V4Database
from .serialization import (
    datetime_from_db, datetime_to_db, duration_from_db, duration_to_db,
    json_from_db, json_to_db, normalize_identifier, uuid_from_db, uuid_to_db,
)


IDENTITY_ENGINE_VERSION = "identity-v1"
_CORRELATION_NAMESPACE = UUID("6c4cb854-6c7f-5dac-9a2a-f0ed9f72ea32")
_TERMINAL = {ScanStatus.COMPLETED, ScanStatus.PARTIAL, ScanStatus.FAILED, ScanStatus.CANCELLED}


@dataclass(frozen=True, slots=True)
class StoredCorrelation:
    correlation_id: UUID
    result: CorrelationResult
    policy: CorrelationPolicy
    engine_version: str


class PersistenceIntegrityError(RuntimeError):
    """Persisted deterministic content conflicts with its stable identifier."""


class _Repository:
    def __init__(self, db: V4Database): self.db = db

    @contextmanager
    def _write_connection(self, connection=None):
        if connection is not None:
            yield connection
        else:
            with self.db.transaction() as owned:
                yield owned

    @contextmanager
    def _read_connection(self, connection=None):
        if connection is not None:
            yield connection
            return
        owned = self.db.connect()
        try:
            yield owned
        finally:
            owned.close()


class AssetRepository(_Repository):
    def add(self, asset: Asset, *, connection=None):
        with self._write_connection(connection) as c:
            c.execute("INSERT INTO assets VALUES(?,?,?,?)", (
                uuid_to_db(asset.asset_id), datetime_to_db(asset.created_at),
                asset.status.value, asset.primary_label,
            ))

    def get(self, asset_id: UUID, *, connection=None):
        with self._read_connection(connection) as c:
            r = c.execute("SELECT * FROM assets WHERE asset_id=?", (str(asset_id),)).fetchone()
            return None if r is None else Asset(uuid_from_db(r["asset_id"]), datetime_from_db(r["created_at"]), AssetStatus(r["status"]), r["primary_label"])


class SessionRepository(_Repository):
    def add_scan_session(self, session: ScanSession, *, connection=None):
        with self._write_connection(connection) as c:
            c.execute("INSERT INTO sessions VALUES(?,?)", (str(session.session_id), "scan"))
            c.execute("INSERT INTO scan_sessions VALUES(?,?,?,?,?,?,?,?,?)", self._values(session))

    def _values(self, s):
        return (str(s.session_id), datetime_to_db(s.started_at), datetime_to_db(s.completed_at) if s.completed_at else None, s.status.value, s.target, s.interface, s.scan_type, json_to_db(s.configuration), s.error_summary)

    def get_scan_session(self, session_id: UUID, *, connection=None):
        with self._read_connection(connection) as c:
            r = c.execute("SELECT * FROM scan_sessions WHERE session_id=?", (str(session_id),)).fetchone()
            return None if r is None else self._from(r)

    def _from(self, r):
        return ScanSession(uuid_from_db(r["session_id"]), datetime_from_db(r["started_at"]), datetime_from_db(r["completed_at"]) if r["completed_at"] else None, ScanStatus(r["status"]), r["target"], r["interface"], r["scan_type"], json_from_db(r["configuration_json"]), r["error_summary"])

    def update_scan_session(self, session: ScanSession, *, connection=None):
        with self._write_connection(connection) as c:
            row = c.execute("SELECT * FROM scan_sessions WHERE session_id=?", (str(session.session_id),)).fetchone()
            if row is None: raise KeyError("scan session does not exist")
            old = self._from(row)
            immutable = ("started_at", "target", "interface", "scan_type", "configuration")
            if any(getattr(old, name) != getattr(session, name) for name in immutable):
                raise ValueError("immutable scan-session field changed")
            allowed = (old.status is ScanStatus.PENDING and (session.status is ScanStatus.RUNNING or session.status in _TERMINAL)) or (old.status is ScanStatus.RUNNING and session.status in _TERMINAL)
            if not allowed: raise ValueError("invalid scan-session lifecycle transition")
            c.execute("UPDATE scan_sessions SET status=?,completed_at=?,error_summary=? WHERE session_id=?", (session.status.value, datetime_to_db(session.completed_at) if session.completed_at else None, session.error_summary, str(session.session_id)))

    def list_scan_sessions(self, *, status=None, started_after=None,
                           started_before=None, limit=None, connection=None):
        clauses, values = [], []
        if status is not None:
            clauses.append("status=?"); values.append(status.value)
        if started_after is not None:
            clauses.append("started_at>=?"); values.append(datetime_to_db(started_after))
        if started_before is not None:
            clauses.append("started_at<=?"); values.append(datetime_to_db(started_before))
        sql = "SELECT * FROM scan_sessions"
        if clauses: sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY started_at,session_id"
        if limit is not None:
            if limit < 0: raise ValueError("limit cannot be negative")
            sql += " LIMIT ?"; values.append(limit)
        with self._read_connection(connection) as c:
            return [self._from(row) for row in c.execute(sql, values)]


def _register(c, observation_id):
    key = str(observation_id)
    row = c.execute("SELECT materialized FROM observation_ids WHERE observation_id=?", (key,)).fetchone()
    if row and row[0]: raise sqlite3.IntegrityError("observation already exists")
    if row: c.execute("UPDATE observation_ids SET materialized=1 WHERE observation_id=?", (key,))
    else: c.execute("INSERT INTO observation_ids VALUES(?,1)", (key,))


def _entity(c, oid, kind, session, asset, timestamp, source, reliability, success=None, error_type=None, error_message=None):
    _register(c, oid)
    c.execute("INSERT INTO observation_entities VALUES(?,?,?,?,?,?,?,?,?,?)", (str(oid), kind, str(session), str(asset), datetime_to_db(timestamp), source, reliability.value, None if success is None else int(success), error_type, error_message))


def _asset_ref(c, oid, a):
    c.execute("INSERT INTO observation_asset_refs VALUES(?,?,?,?,?)", (str(oid), a.asset_id, a.mac_address, a.ip_address, a.hostname))


def _load_asset_ref(r):
    return AssetRef(r["observed_asset_id"], r["observed_mac_address"], r["observed_ip_address"], r["observed_hostname"])


class ObservationRepository(_Repository):
    def add(self, observation: Observation, *, asset_id: UUID, connection=None):
        with self._write_connection(connection) as c:
            _entity(c, observation.observation_id, "generic", observation.session_id, asset_id, observation.timestamp, observation.source, observation.reliability, observation.success, observation.error_type, observation.error_message)
            _asset_ref(c, observation.observation_id, observation.asset)
            s = observation.service
            if s and (s.product is not None or s.version is not None): raise ValueError("ServiceRef product/version are not persistence identity fields")
            c.execute("INSERT INTO generic_observations VALUES(?,?,?,?,?,?,?)", (str(observation.observation_id), observation.observation_type, json_to_db(observation.value), s.address if s else None, s.protocol if s else None, s.port if s else None, s.service_name if s else None))

    def add_service(self, observation: ServiceObservation, *, asset_id: UUID, connection=None):
        with self._write_connection(connection) as c:
            _entity(c, observation.observation_id, "service", observation.session_id, asset_id, observation.timestamp, observation.source, observation.reliability, observation.success, observation.error_type, observation.error_message)
            _asset_ref(c, observation.observation_id, observation.asset)
            s = observation.service
            if s.product is not None or s.version is not None: raise ValueError("ServiceRef product/version are not persistence identity fields")
            c.execute("INSERT INTO service_observations VALUES(?,?,?,?,?,?,?,?,?)", (str(observation.observation_id), s.address, s.protocol, s.port, s.service_name, observation.state.value, observation.banner, observation.product, observation.version))

    def get(self, observation_id: UUID, *, connection=None):
        with self._read_connection(connection) as c:
            r = c.execute("SELECT e.*,a.*,g.* FROM observation_entities e JOIN observation_asset_refs a USING(observation_id) JOIN generic_observations g USING(observation_id) WHERE e.observation_id=?", (str(observation_id),)).fetchone()
            if not r: return None
            service = ServiceRef(r["service_protocol"], r["service_port"], r["service_address"], r["service_name"]) if r["service_protocol"] else None
            return Observation(uuid_from_db(r["session_id"]), datetime_from_db(r["timestamp"]), r["source"], r["observation_type"], _load_asset_ref(r), service, json_from_db(r["value_json"]), Confidence(r["reliability"]), bool(r["success"]), r["error_type"], r["error_message"], uuid_from_db(r["observation_id"]))

    def get_service(self, observation_id: UUID, *, connection=None):
        with self._read_connection(connection) as c:
            r = c.execute("SELECT e.*,a.*,s.* FROM observation_entities e JOIN observation_asset_refs a USING(observation_id) JOIN service_observations s USING(observation_id) WHERE e.observation_id=?", (str(observation_id),)).fetchone()
            if not r: return None
            service = ServiceRef(r["protocol"], r["port"], r["address"], r["service_name"])
            return ServiceObservation(uuid_from_db(r["session_id"]), datetime_from_db(r["timestamp"]), r["source"], _load_asset_ref(r), service, ServiceState(r["state"]), Confidence(r["reliability"]), bool(r["success"]), r["banner"], r["product"], r["version"], r["error_type"], r["error_message"], uuid_from_db(r["observation_id"]))

    def list_for_asset(self, asset_id, *, observation_type=None, since=None,
                       connection=None):
        clauses, values = ["e.asset_id=?"], [str(asset_id)]
        if observation_type is not None:
            clauses.append("g.observation_type=?"); values.append(observation_type)
        if since is not None:
            clauses.append("e.timestamp>=?"); values.append(datetime_to_db(since))
        sql = "SELECT e.observation_id FROM observation_entities e JOIN generic_observations g USING(observation_id) WHERE " + " AND ".join(clauses) + " ORDER BY e.timestamp,e.observation_id"
        with self._read_connection(connection) as c:
            return [self.get(uuid_from_db(row[0]), connection=c) for row in c.execute(sql, values)]

    def list_for_session(self, session_id, *, connection=None):
        with self._read_connection(connection) as c:
            ids = [uuid_from_db(row[0]) for row in c.execute(
                "SELECT e.observation_id FROM observation_entities e JOIN generic_observations g USING(observation_id) WHERE e.session_id=? ORDER BY e.timestamp,e.observation_id",
                (str(session_id),),
            )]
            return [self.get(item, connection=c) for item in ids]

    def list_service_for_asset(self, asset_id, *, protocol=None, port=None,
                               since=None, connection=None):
        clauses, values = ["e.asset_id=?"], [str(asset_id)]
        if protocol is not None: clauses.append("s.protocol=?"); values.append(protocol)
        if port is not None: clauses.append("s.port=?"); values.append(port)
        if since is not None: clauses.append("e.timestamp>=?"); values.append(datetime_to_db(since))
        sql = "SELECT e.observation_id FROM observation_entities e JOIN service_observations s USING(observation_id) WHERE " + " AND ".join(clauses) + " ORDER BY e.timestamp,e.observation_id"
        with self._read_connection(connection) as c:
            return [self.get_service(uuid_from_db(row[0]), connection=c) for row in c.execute(sql, values)]


class IdentityRepository(_Repository):
    def add_identifier(self, o: IdentifierObservation, *, connection=None):
        with self._write_connection(connection) as c:
            _entity(c, o.observation_id, "identifier", o.session_id, o.asset_id, o.timestamp, o.source, o.reliability)
            if isinstance(o.value, ServiceFingerprint):
                c.execute("INSERT INTO identifier_observations VALUES(?,?,?,?,?,?,?)", (str(o.observation_id), o.identifier_type.value, o.interface, o.interface_scope.value, "service_fingerprint", None, None))
                c.execute("INSERT INTO identifier_service_fingerprints VALUES(?,?,?,?,?,?,?)", (str(o.observation_id), o.value.protocol, o.value.port, o.value.service_name, o.value.product, o.value.version, o.value.fingerprint))
            else:
                normalized = normalize_identifier(o.identifier_type, o.value)
                c.execute("INSERT INTO identifier_observations VALUES(?,?,?,?,?,?,?)", (str(o.observation_id), o.identifier_type.value, o.interface, o.interface_scope.value, "text", o.value, normalized))
            for i, parent in enumerate(o.derived_from_observation_ids):
                c.execute("INSERT OR IGNORE INTO observation_ids VALUES(?,0)", (str(parent),))
                c.execute("INSERT INTO identifier_observation_lineage VALUES(?,?,?)", (str(o.observation_id), str(parent), i))

    def get_identifier(self, observation_id: UUID, *, connection=None):
        with self._read_connection(connection) as c:
            r = c.execute("SELECT e.*,i.* FROM observation_entities e JOIN identifier_observations i USING(observation_id) WHERE e.observation_id=?", (str(observation_id),)).fetchone()
            if not r: return None
            if r["value_kind"] == "service_fingerprint":
                f = c.execute("SELECT * FROM identifier_service_fingerprints WHERE observation_id=?", (str(observation_id),)).fetchone()
                value = ServiceFingerprint(f["protocol"], f["port"], f["service_name"], f["product"], f["version"], f["fingerprint"])
            else: value = r["value_text"]
            lineage = tuple(uuid_from_db(x[0]) for x in c.execute("SELECT parent_observation_id FROM identifier_observation_lineage WHERE identifier_observation_id=? ORDER BY ordinal", (str(observation_id),)))
            return IdentifierObservation(uuid_from_db(r["asset_id"]), IdentifierType(r["identifier_type"]), value, r["source"], datetime_from_db(r["timestamp"]), uuid_from_db(r["session_id"]), Confidence(r["reliability"]), r["interface"], InterfaceScope(r["interface_scope"]), lineage, uuid_from_db(r["observation_id"]))

    def find_identifiers_by_normalized_value(self, identifier_type, value, *, connection=None):
        normalized = normalize_identifier(identifier_type, value)
        with self._read_connection(connection) as c:
            ids = [uuid_from_db(r[0]) for r in c.execute("SELECT observation_id FROM identifier_observations WHERE identifier_type=? AND normalized_value=? ORDER BY observation_id", (identifier_type.value, normalized))]
            return [self.get_identifier(i, connection=c) for i in ids]

    def list_identifiers_for_asset(self, asset_id, *, identifier_type=None,
                                   since=None, connection=None):
        clauses, values = ["e.asset_id=?"], [str(asset_id)]
        if identifier_type is not None:
            clauses.append("i.identifier_type=?"); values.append(identifier_type.value)
        if since is not None:
            clauses.append("e.timestamp>=?"); values.append(datetime_to_db(since))
        sql = "SELECT e.observation_id FROM observation_entities e JOIN identifier_observations i USING(observation_id) WHERE " + " AND ".join(clauses) + " ORDER BY e.timestamp,e.observation_id"
        with self._read_connection(connection) as c:
            return [self.get_identifier(uuid_from_db(row[0]), connection=c) for row in c.execute(sql, values)]


class NameRepository(_Repository):
    """Append-only storage for exact name observations."""

    def add(self, observation: NameObservation, *, connection=None):
        if not isinstance(observation, NameObservation):
            raise TypeError("observation must be a NameObservation")
        with self._write_connection(connection) as c:
            _register(c, observation.observation_id)
            a = observation.asset
            c.execute(
                """INSERT INTO name_observations (
                    observation_id, session_id, asset_id, observed_asset_id,
                    observed_mac_address, observed_ip_address,
                    observed_hostname, name_type, name, normalized_name,
                    source, interface, interface_scope, observed_at,
                    reliability, success, error_type, error_message,
                    expires_at, raw_reference
                ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    str(observation.observation_id), str(observation.session_id),
                    str(observation.asset_id), a.asset_id, a.mac_address,
                    a.ip_address, a.hostname, observation.name_type.value,
                    observation.name, observation.normalized_name,
                    observation.source, observation.interface,
                    observation.interface_scope.value,
                    datetime_to_db(observation.observed_at),
                    observation.reliability.value, int(observation.success),
                    observation.error_type, observation.error_message,
                    datetime_to_db(observation.expires_at)
                    if observation.expires_at else None,
                    observation.raw_reference,
                ),
            )
            context = observation.protocol_context
            if context is not None:
                c.execute(
                    """INSERT INTO name_protocol_contexts (
                        observation_id, query_name, answer_owner, responder_ip,
                        record_type, ttl_seconds, netbios_suffix
                    ) VALUES(?,?,?,?,?,?,?)""",
                    (str(observation.observation_id), context.query_name,
                     context.answer_owner, context.responder_ip,
                     context.record_type, context.ttl_seconds,
                     context.netbios_suffix),
                )
            for ordinal, parent in enumerate(
                observation.derived_from_observation_ids
            ):
                c.execute(
                    "INSERT OR IGNORE INTO observation_ids VALUES(?,0)",
                    (str(parent),),
                )
                c.execute(
                    """INSERT INTO name_observation_lineage (
                        name_observation_id, parent_observation_id, ordinal
                    ) VALUES(?,?,?)""",
                    (str(observation.observation_id), str(parent), ordinal),
                )

    def get(self, observation_id: UUID, *, connection=None):
        with self._read_connection(connection) as c:
            r = c.execute(
                "SELECT * FROM name_observations WHERE observation_id=?",
                (str(observation_id),),
            ).fetchone()
            if r is None:
                return None
            p = c.execute(
                "SELECT * FROM name_protocol_contexts WHERE observation_id=?",
                (str(observation_id),),
            ).fetchone()
            context = None if p is None else NameProtocolContext(
                p["query_name"], p["answer_owner"], p["responder_ip"],
                p["record_type"], p["ttl_seconds"], p["netbios_suffix"],
            )
            lineage = tuple(uuid_from_db(row[0]) for row in c.execute(
                "SELECT parent_observation_id FROM name_observation_lineage "
                "WHERE name_observation_id=? ORDER BY ordinal",
                (str(observation_id),),
            ))
            return NameObservation(
                session_id=uuid_from_db(r["session_id"]),
                asset_id=uuid_from_db(r["asset_id"]),
                asset=AssetRef(r["observed_asset_id"], r["observed_mac_address"],
                               r["observed_ip_address"], r["observed_hostname"]),
                name_type=NameType(r["name_type"]), name=r["name"],
                normalized_name=r["normalized_name"], source=r["source"],
                interface=r["interface"],
                interface_scope=InterfaceScope(r["interface_scope"]),
                observed_at=datetime_from_db(r["observed_at"]),
                reliability=Confidence(r["reliability"]),
                success=bool(r["success"]), error_type=r["error_type"],
                error_message=r["error_message"],
                expires_at=datetime_from_db(r["expires_at"])
                if r["expires_at"] else None,
                protocol_context=context, raw_reference=r["raw_reference"],
                derived_from_observation_ids=lineage,
                observation_id=uuid_from_db(r["observation_id"]),
            )

    def list_for_asset(self, asset_id: UUID, *, name_type=None, since=None,
                       connection=None):
        clauses, values = ["asset_id=?"], [uuid_to_db(asset_id)]
        if name_type is not None:
            if not isinstance(name_type, NameType):
                raise TypeError("name_type must be a NameType")
            clauses.append("name_type=?"); values.append(name_type.value)
        if since is not None:
            clauses.append("observed_at>=?"); values.append(datetime_to_db(since))
        sql = ("SELECT observation_id FROM name_observations WHERE "
               + " AND ".join(clauses)
               + " ORDER BY observed_at,observation_id")
        with self._read_connection(connection) as c:
            return [self.get(uuid_from_db(row[0]), connection=c)
                    for row in c.execute(sql, values)]

    def list_for_session(self, session_id: UUID, *, name_type=None, since=None,
                         connection=None):
        clauses, values = ["session_id=?"], [uuid_to_db(session_id)]
        if name_type is not None:
            if not isinstance(name_type, NameType):
                raise TypeError("name_type must be a NameType")
            clauses.append("name_type=?"); values.append(name_type.value)
        if since is not None:
            clauses.append("observed_at>=?"); values.append(datetime_to_db(since))
        sql = ("SELECT observation_id FROM name_observations WHERE "
               + " AND ".join(clauses)
               + " ORDER BY observed_at,observation_id")
        with self._read_connection(connection) as c:
            return [self.get(uuid_from_db(row[0]), connection=c)
                    for row in c.execute(sql, values)]

    def find_by_normalized_name(self, name_type: NameType, name: str, *,
                                asset_id: UUID | None = None,
                                connection=None):
        if not isinstance(name_type, NameType):
            raise TypeError("name_type must be a NameType")
        clauses = ["name_type=?", "normalized_name=?"]
        values = [name_type.value, normalize_name(name_type, name)]
        if asset_id is not None:
            clauses.append("asset_id=?"); values.append(uuid_to_db(asset_id))
        sql = ("SELECT observation_id FROM name_observations WHERE "
               + " AND ".join(clauses)
               + " ORDER BY observed_at,observation_id")
        with self._read_connection(connection) as c:
            return [self.get(uuid_from_db(row[0]), connection=c)
                    for row in c.execute(sql, values)]


def _correlation_id(result, policy, engine):
    parts = [engine, str(result.left_asset_id), str(result.right_asset_id), datetime_to_db(result.evaluated_at), result.decision.value, result.confidence.value, str(duration_to_db(policy.max_evidence_age)), str(duration_to_db(policy.max_cross_observation_gap)), str(duration_to_db(policy.stable_identity_max_gap)), policy.minimum_vendor_reliability.value]
    parts += ["support=" + ",".join(sorted(str(s.signal_id) for s in result.supporting_signals))]
    parts += ["contradict=" + ",".join(sorted(str(s.signal_id) for s in result.contradictory_signals))]
    parts += ["excluded=" + ",".join(sorted(str(x) for x in result.excluded_observation_ids))]
    return uuid5(_CORRELATION_NAMESPACE, "|".join(parts))


class CorrelationRepository(_Repository):
    def add(self, result, policy, *, engine_version=IDENTITY_ENGINE_VERSION, connection=None):
        if not engine_version.strip(): raise ValueError("engine_version must be nonblank")
        cid = _correlation_id(result, policy, engine_version)
        with self._write_connection(connection) as c:
            if c.execute("SELECT 1 FROM correlation_results WHERE correlation_id=?", (str(cid),)).fetchone():
                for signal in result.supporting_signals + result.contradictory_signals:
                    self._assert_signal_matches(c, signal)
                return cid
            c.execute("INSERT INTO correlation_results VALUES(?,?,?,?,?,?,?,?,?,?,?,?)", (str(cid), str(result.left_asset_id), str(result.right_asset_id), result.decision.value, result.confidence.value, result.rationale, datetime_to_db(result.evaluated_at), engine_version, duration_to_db(policy.max_evidence_age), duration_to_db(policy.max_cross_observation_gap), duration_to_db(policy.stable_identity_max_gap), policy.minimum_vendor_reliability.value))
            for role, signals in (("supporting", result.supporting_signals), ("contradictory", result.contradictory_signals)):
                for i, s in enumerate(signals): self._add_signal(c, cid, role, i, s)
            for i, oid in enumerate(result.excluded_observation_ids):
                c.execute("INSERT INTO correlation_excluded_observations VALUES(?,?,?)", (str(cid), str(oid), i))
        return cid

    def _add_signal(self, c, cid, role, ordinal, s):
        existing = c.execute(
            "SELECT 1 FROM correlation_signals WHERE signal_id=?",
            (str(s.signal_id),),
        ).fetchone()
        if not existing:
            c.execute("INSERT INTO correlation_signals VALUES(?,?,?,?,?,?,?,?,?,?)", (str(s.signal_id), s.signal_type.value, s.signal_family.value, s.direction.value, s.strength.value, str(s.left_asset_id), str(s.right_asset_id), s.reliability.value, datetime_to_db(s.timestamp), s.rationale))
        c.execute("INSERT INTO correlation_result_signals VALUES(?,?,?,?)", (str(cid), str(s.signal_id), role, ordinal))
        if not existing:
            for i, oid in enumerate(s.supporting_observation_ids): c.execute("INSERT INTO correlation_signal_observations VALUES(?,?,?)", (str(s.signal_id), str(oid), i))
            for i, oid in enumerate(s.root_observation_ids):
                c.execute("INSERT OR IGNORE INTO observation_ids VALUES(?,0)", (str(oid),))
                c.execute("INSERT INTO correlation_signal_roots VALUES(?,?,?)", (str(s.signal_id), str(oid), i))
        else:
            self._assert_signal_matches(c, s)

    def _assert_signal_matches(self, c, signal):
        row = c.execute(
            "SELECT * FROM correlation_signals WHERE signal_id=?",
            (str(signal.signal_id),),
        ).fetchone()
        expected = (
            signal.signal_type.value, signal.signal_family.value,
            signal.direction.value, signal.strength.value,
            str(signal.left_asset_id), str(signal.right_asset_id),
            signal.reliability.value, datetime_to_db(signal.timestamp),
            signal.rationale,
        )
        actual = tuple(row[name] for name in (
            "signal_type", "signal_family", "direction", "strength",
            "left_asset_id", "right_asset_id", "reliability", "timestamp",
            "rationale",
        ))
        observations = tuple(r[0] for r in c.execute(
            "SELECT observation_id FROM correlation_signal_observations WHERE signal_id=? ORDER BY ordinal",
            (str(signal.signal_id),),
        ))
        roots = tuple(r[0] for r in c.execute(
            "SELECT root_observation_id FROM correlation_signal_roots WHERE signal_id=? ORDER BY ordinal",
            (str(signal.signal_id),),
        ))
        if (
            actual != expected
            or observations != tuple(str(item) for item in signal.supporting_observation_ids)
            or roots != tuple(str(item) for item in signal.root_observation_ids)
        ):
            raise PersistenceIntegrityError(
                f"conflicting deterministic signal content for {signal.signal_id}"
            )

    def get(self, correlation_id, *, connection=None):
        with self._read_connection(connection) as c:
            r = c.execute("SELECT * FROM correlation_results WHERE correlation_id=?", (str(correlation_id),)).fetchone()
            if not r: return None
            signals = {"supporting": [], "contradictory": []}
            for link in c.execute("SELECT * FROM correlation_result_signals WHERE correlation_id=? ORDER BY role,ordinal", (str(correlation_id),)):
                s = c.execute("SELECT * FROM correlation_signals WHERE signal_id=?", (link["signal_id"],)).fetchone()
                obs = tuple(uuid_from_db(x[0]) for x in c.execute("SELECT observation_id FROM correlation_signal_observations WHERE signal_id=? ORDER BY ordinal", (s["signal_id"],)))
                roots = tuple(uuid_from_db(x[0]) for x in c.execute("SELECT root_observation_id FROM correlation_signal_roots WHERE signal_id=? ORDER BY ordinal", (s["signal_id"],)))
                signals[link["role"]].append(CorrelationSignal(uuid_from_db(s["signal_id"]), CorrelationSignalType(s["signal_type"]), CorrelationSignalFamily(s["signal_family"]), SignalDirection(s["direction"]), SignalStrength(s["strength"]), uuid_from_db(s["left_asset_id"]), uuid_from_db(s["right_asset_id"]), Confidence(s["reliability"]), obs, roots, datetime_from_db(s["timestamp"]), s["rationale"]))
            excluded = tuple(uuid_from_db(x[0]) for x in c.execute("SELECT observation_id FROM correlation_excluded_observations WHERE correlation_id=? ORDER BY ordinal", (str(correlation_id),)))
            result = CorrelationResult(uuid_from_db(r["left_asset_id"]), uuid_from_db(r["right_asset_id"]), CorrelationDecision(r["decision"]), Confidence(r["confidence"]), tuple(signals["supporting"]), tuple(signals["contradictory"]), excluded, r["rationale"], datetime_from_db(r["evaluated_at"]))
            policy = CorrelationPolicy(duration_from_db(r["max_evidence_age_us"]), duration_from_db(r["max_cross_observation_gap_us"]), duration_from_db(r["stable_identity_max_gap_us"]), Confidence(r["minimum_vendor_reliability"]))
            return StoredCorrelation(uuid_from_db(r["correlation_id"]), result, policy, r["correlation_engine_version"])

    def list_for_asset_pair(self, left_asset_id, right_asset_id, *, connection=None):
        left, right = sorted((left_asset_id, right_asset_id), key=str)
        with self._read_connection(connection) as c:
            ids = [uuid_from_db(row[0]) for row in c.execute(
                "SELECT correlation_id FROM correlation_results WHERE left_asset_id=? AND right_asset_id=? ORDER BY evaluated_at,correlation_id",
                (str(left), str(right)),
            )]
            return [self.get(item, connection=c) for item in ids]
