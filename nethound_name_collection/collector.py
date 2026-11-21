"""Transport-independent, zero-network semantic DNS/PTR collector."""

from __future__ import annotations

import math
from datetime import datetime, timedelta, timezone
from uuid import UUID, uuid4

from nethound_identity import InterfaceScope
from nethound_name_adapters import (
    DnsNameRecord, OfflineNameAttribution, PtrNameRecord,
)

from .models import (
    AuthorizedNameQuery, DnsCollectionWorkItem, DnsPtrSemanticRequest,
    DnsPtrSemanticResponse, DnsQueryType, DnsSemanticAnswer,
    NameCollectionAuthorization, NameCollectionAuthorizationError,
    NameCollectionCapability, NameCollectionError, NameCollectionPlan,
    NameCollectionPreflightError, NameCollectionResult, NameCollectionStatus,
    PtrCollectionWorkItem, PtrSemanticAnswer, SemanticResponseOutcome,
)


def _default_clock():
    return datetime.now(timezone.utc)


def _never_cancelled():
    return False


class DnsPtrNameCollector:
    """Collect correlated semantic responses through an injected transport."""

    def __init__(
        self,
        transport,
        *,
        clock=_default_clock,
        monotonic_clock,
        sleep,
        cancellation_check=_never_cancelled,
        run_id_factory=uuid4,
        request_id_factory=uuid4,
    ):
        self.transport = transport
        self.clock = clock
        self.monotonic_clock = monotonic_clock
        self.sleep = sleep
        self.cancellation_check = cancellation_check
        self.run_id_factory = run_id_factory
        self.request_id_factory = request_id_factory

    def collect(self, plan: NameCollectionPlan, authorization) -> NameCollectionResult:
        if type(plan) is not NameCollectionPlan:
            raise NameCollectionPreflightError("an exact NameCollectionPlan is required")
        if type(authorization) is not NameCollectionAuthorization:
            raise NameCollectionAuthorizationError(
                "an exact NameCollectionAuthorization is required"
            )
        started_at = self.clock()
        start_tick = self.monotonic_clock()
        self._preflight(plan, authorization, started_at, start_tick)
        if self.cancellation_check():
            return self._result(
                NameCollectionStatus.CANCELLED, (), (), started_at,
                0, 0, 0, True,
            )
        run_id = self.run_id_factory()
        if not isinstance(run_id, UUID):
            raise NameCollectionPreflightError("run_id_factory must return UUID")

        records, errors = [], []
        sent = received = ignored = 0
        cancelled = False
        last_send_tick = None
        stop = False

        for operation_index, work in enumerate(plan.work_items):
            if stop:
                break
            request_id = self.request_id_factory()
            if not isinstance(request_id, UUID):
                errors.append(NameCollectionError(
                    "invalid_request_identifier", operation_index, "TypeError",
                ))
                break
            request = DnsPtrSemanticRequest(
                request_id, plan.resolver, plan.selected_interface,
                work.query_name,
                work.query_type if type(work) is DnsCollectionWorkItem else DnsQueryType.PTR,
            )

            for attempt in range(plan.limits.retries + 1):
                if self.cancellation_check():
                    cancelled = True
                    stop = True
                    break
                issue = self._runtime_authorization_issue(plan, authorization)
                if issue is not None:
                    errors.append(NameCollectionError(issue, operation_index))
                    stop = True
                    break
                if sent >= plan.limits.max_queries_per_run:
                    errors.append(NameCollectionError("query_limit", operation_index))
                    stop = True
                    break
                wait_stop = self._wait_for_rate(
                    last_send_tick, start_tick, plan, authorization,
                )
                if wait_stop is not None:
                    if wait_stop == "cancelled":
                        cancelled = True
                    else:
                        errors.append(NameCollectionError(wait_stop, operation_index))
                    stop = True
                    break
                issue = self._runtime_authorization_issue(plan, authorization)
                if issue is not None:
                    errors.append(NameCollectionError(issue, operation_index))
                    stop = True
                    break
                elapsed = self.monotonic_clock() - start_tick
                remaining = plan.limits.max_run_duration_seconds - elapsed
                if remaining < plan.limits.response_timeout_seconds:
                    errors.append(NameCollectionError("run_deadline", operation_index))
                    stop = True
                    break
                last_send_tick = self.monotonic_clock()
                sent += 1
                try:
                    response = self.transport.exchange(
                        request,
                        timeout_seconds=plan.limits.response_timeout_seconds,
                    )
                except TimeoutError as exc:
                    if attempt < plan.limits.retries:
                        if self.cancellation_check():
                            cancelled = True
                            stop = True
                            break
                        continue
                    errors.append(NameCollectionError(
                        "timeout", operation_index, type(exc).__name__,
                    ))
                    break
                except OSError as exc:
                    errors.append(NameCollectionError(
                        "transport", operation_index, type(exc).__name__,
                    ))
                    break
                except Exception as exc:
                    errors.append(NameCollectionError(
                        "transport", operation_index, type(exc).__name__,
                    ))
                    break

                received += 1
                if (
                    self.monotonic_clock() - start_tick
                    >= plan.limits.max_run_duration_seconds
                ):
                    errors.append(NameCollectionError("run_deadline", operation_index))
                    stop = True
                    break
                if self.cancellation_check():
                    cancelled = True
                    stop = True
                    break
                issue = self._runtime_authorization_issue(plan, authorization)
                if issue is not None:
                    errors.append(NameCollectionError(issue, operation_index))
                    stop = True
                    break
                if type(response) is not DnsPtrSemanticResponse:
                    errors.append(NameCollectionError(
                        "malformed_response", operation_index,
                        type(response).__name__,
                    ))
                    break
                if not self._correlated(
                    request, response, plan, authorization, started_at,
                ):
                    ignored = min(ignored + 1, plan.limits.max_queries_per_run)
                    break
                record_count = (
                    len(response.answers)
                    if response.outcome is SemanticResponseOutcome.POSITIVE else 1
                )
                if record_count > plan.limits.max_records_per_response:
                    errors.append(NameCollectionError(
                        "response_record_limit", operation_index,
                    ))
                    break
                if (
                    response.outcome is SemanticResponseOutcome.POSITIVE
                    and len(response.answers) > 1
                    and work.subject.observation_id is not None
                ):
                    errors.append(NameCollectionError(
                        "ambiguous_observation_identifier", operation_index,
                    ))
                    break
                try:
                    created = self._records_for_response(
                        work, response, run_id, len(records), operation_index,
                    )
                except (TypeError, ValueError) as exc:
                    errors.append(NameCollectionError(
                        "malformed_response", operation_index, type(exc).__name__,
                    ))
                    break
                remaining_records = plan.limits.max_records_per_run - len(records)
                if len(created) > remaining_records:
                    errors.append(NameCollectionError("run_record_limit", operation_index))
                    stop = True
                else:
                    for record in created:
                        if self.cancellation_check():
                            cancelled = True
                            stop = True
                            break
                        records.append(record)
                break

        if not cancelled and self.cancellation_check():
            cancelled = True
        if cancelled:
            status = NameCollectionStatus.CANCELLED
        elif errors:
            status = NameCollectionStatus.PARTIAL if records else NameCollectionStatus.FAILED
        else:
            status = NameCollectionStatus.COMPLETED
        return self._result(
            status, tuple(records), tuple(errors), started_at,
            sent, received, ignored, cancelled,
        )

    def _preflight(self, plan, authorization, now, start_tick):
        if not isinstance(now, datetime) or now.tzinfo is None or now.utcoffset() != timedelta(0):
            raise NameCollectionPreflightError("clock must return a UTC datetime")
        if isinstance(start_tick, bool) or not isinstance(start_tick, (int, float)) or not math.isfinite(start_tick):
            raise NameCollectionPreflightError("monotonic clock must return a finite number")
        if now < authorization.granted_at:
            raise NameCollectionAuthorizationError("authorization is not yet valid")
        if now >= authorization.expires_at:
            raise NameCollectionAuthorizationError("authorization has expired")
        if not authorization.allowed_capabilities or not authorization.allowed_capabilities <= {
            NameCollectionCapability.DNS_UNICAST,
            NameCollectionCapability.PTR_UNICAST,
        }:
            raise NameCollectionAuthorizationError("unsupported capability scope")
        if plan.resolver not in authorization.allowed_resolvers:
            raise NameCollectionAuthorizationError("resolver is not authorized")
        if plan.selected_interface not in authorization.allowed_interfaces:
            raise NameCollectionAuthorizationError("interface is not authorized")
        if len(plan.work_items) > plan.limits.max_queries_per_run:
            raise NameCollectionPreflightError("work exceeds query limit")
        for item in plan.work_items:
            capability = (
                NameCollectionCapability.DNS_UNICAST
                if type(item) is DnsCollectionWorkItem
                else NameCollectionCapability.PTR_UNICAST
            )
            query_type = item.query_type if type(item) is DnsCollectionWorkItem else DnsQueryType.PTR
            if capability not in authorization.allowed_capabilities:
                raise NameCollectionAuthorizationError("required capability is absent")
            if item.subject.session_id != authorization.session_id:
                raise NameCollectionAuthorizationError("session is not authorized")
            if item.subject.asset_id not in authorization.allowed_asset_ids:
                raise NameCollectionAuthorizationError("asset is not authorized")
            if AuthorizedNameQuery(item.query_name, query_type) not in authorization.allowed_queries:
                raise NameCollectionAuthorizationError("query is not authorized")

    def _runtime_authorization_issue(self, plan, authorization):
        now = self.clock()
        if now < authorization.granted_at or now >= authorization.expires_at:
            return "authorization_expired"
        if plan.resolver not in authorization.allowed_resolvers:
            return "resolver_scope_changed"
        if plan.selected_interface not in authorization.allowed_interfaces:
            return "interface_scope_changed"
        return None

    def _wait_for_rate(self, last_send, start_tick, plan, authorization):
        if last_send is None:
            return None
        interval = 1.0 / plan.limits.max_queries_per_second
        iterations = 0
        while self.monotonic_clock() - last_send < interval:
            if self.cancellation_check():
                return "cancelled"
            issue = self._runtime_authorization_issue(plan, authorization)
            if issue is not None:
                return issue
            elapsed = self.monotonic_clock() - start_tick
            remaining_run = plan.limits.max_run_duration_seconds - elapsed
            needed = interval - (self.monotonic_clock() - last_send)
            if remaining_run <= 0 or needed > remaining_run:
                return "run_deadline"
            before_sleep = self.monotonic_clock()
            self.sleep(min(needed, remaining_run, 0.05))
            if self.monotonic_clock() <= before_sleep:
                return "clock_stalled"
            iterations += 1
            if iterations > 10000:
                return "clock_stalled"
        return None

    def _correlated(self, request, response, plan, authorization, started_at):
        if type(response) is not DnsPtrSemanticResponse:
            return False
        now = self.clock()
        latest = min(
            now,
            authorization.expires_at,
            started_at + timedelta(seconds=plan.limits.max_run_duration_seconds),
        )
        return (
            response.request_id == request.request_id
            and response.query_name == request.query_name
            and response.query_type is request.query_type
            and response.responder == plan.resolver
            and response.selected_interface == plan.selected_interface
            and started_at <= response.received_at <= latest
        )

    def _records_for_response(self, work, response, run_id, ordinal, operation_index):
        subject = work.subject
        common = dict(
            session_id=subject.session_id,
            asset_id=subject.asset_id,
            asset=subject.asset,
            reliability=subject.reliability,
            interface=response.selected_interface.interface,
            interface_scope=InterfaceScope.COLLECTION_INTERFACE,
            observed_at=response.received_at,
            raw_reference=f"name-run:{run_id}:receive:{ordinal}",
            derived_from_observation_ids=subject.derived_from_observation_ids,
            observation_id=subject.observation_id,
        )
        if response.outcome is not SemanticResponseOutcome.POSITIVE:
            message = "authorized resolver returned a negative name result"
            if type(work) is DnsCollectionWorkItem:
                return (DnsNameRecord(
                    OfflineNameAttribution(source="live.dns", **common),
                    work.name_type, None, work.query_name, None,
                    work.query_type.value, response.responder.ip_address, None,
                    False, response.outcome.value, message,
                ),)
            return (PtrNameRecord(
                OfflineNameAttribution(source="live.ptr", **common),
                None, work.query_name, None, response.responder.ip_address,
                None, False, response.outcome.value, message,
            ),)

        result = []
        if type(work) is DnsCollectionWorkItem:
            allowed_types = {
                DnsQueryType.A: frozenset({DnsQueryType.A, DnsQueryType.CNAME}),
                DnsQueryType.AAAA: frozenset({DnsQueryType.AAAA, DnsQueryType.CNAME}),
                DnsQueryType.CNAME: frozenset({DnsQueryType.CNAME}),
            }[work.query_type]
            if any(
                type(answer) is not DnsSemanticAnswer
                or answer.record_type not in allowed_types
                for answer in response.answers
            ):
                raise TypeError("answer kind or record type does not match DNS query")
        for offset, answer in enumerate(response.answers):
            item_common = dict(common)
            item_common["raw_reference"] = f"name-run:{run_id}:receive:{ordinal + offset}"
            if answer.responder_ip != response.responder.ip_address:
                raise ValueError("answer responder does not match response")
            if type(work) is DnsCollectionWorkItem and type(answer) is DnsSemanticAnswer:
                result.append(DnsNameRecord(
                    OfflineNameAttribution(source="live.dns", **item_common),
                    work.name_type, answer.name, work.query_name,
                    answer.answer_owner, answer.record_type.value,
                    answer.responder_ip, answer.ttl_seconds, True,
                ))
            elif type(work) is PtrCollectionWorkItem and type(answer) is PtrSemanticAnswer:
                result.append(PtrNameRecord(
                    OfflineNameAttribution(source="live.ptr", **item_common),
                    answer.name, work.query_name, answer.answer_owner,
                    answer.responder_ip, answer.ttl_seconds, True,
                ))
            else:
                raise TypeError("answer kind does not match work kind")
        return tuple(result)

    def _result(self, status, records, errors, started_at, sent, received, ignored, cancelled):
        completed_at = self.clock()
        return NameCollectionResult(
            status, records, errors, started_at, completed_at,
            sent, received, ignored, cancelled,
        )
