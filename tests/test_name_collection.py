from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta, timezone
import inspect
import math
from pathlib import Path
from uuid import uuid4

import pytest

from nethound_identity import InterfaceScope
from nethound_models import AssetRef, Confidence
from nethound_name_adapters import DnsNameRecord, PtrNameRecord
from nethound_name_collection import (
    AuthorizedNameQuery, DnsCollectionWorkItem, DnsPtrNameCollector,
    DnsPtrSemanticResponse, DnsQueryType, DnsSemanticAnswer,
    NameCollectionAuthorization, NameCollectionAuthorizationError,
    NameCollectionCapability, NameCollectionLimits, NameCollectionPlan,
    NameCollectionPreflightError, NameCollectionStatus, NameCollectionSubject,
    PtrCollectionWorkItem, PtrSemanticAnswer, ResolverEndpoint,
    SelectedCollectionInterface, SemanticResponseOutcome,
)
from nethound_name_pipeline import prepare_offline_name_pipeline
from nethound_names import NameType


NOW = datetime(2026, 9, 7, 4, 0, tzinfo=timezone.utc)


class FakeTime:
    def __init__(self):
        self.wall = NOW
        self.tick = 100.0
        self.sleeps = []

    def clock(self):
        return self.wall

    def monotonic(self):
        return self.tick

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.tick += seconds
        self.wall += timedelta(seconds=seconds)


class RecordingTransport:
    def __init__(self, handler):
        self.handler = handler
        self.calls = []

    def exchange(self, request, *, timeout_seconds):
        self.calls.append((request, timeout_seconds))
        return self.handler(request, len(self.calls) - 1)


def interface():
    return SelectedCollectionInterface("eth0", "192.0.2.10")


def resolver():
    return ResolverEndpoint("192.0.2.53")


def subject(**changes):
    values = dict(
        session_id=uuid4(), asset_id=uuid4(),
        asset=AssetRef(asset_id="historical", ip_address="192.0.2.20"),
        reliability=Confidence.HIGH,
        derived_from_observation_ids=(uuid4(),), observation_id=None,
    )
    values.update(changes)
    return NameCollectionSubject(**values)


def work_items(item_subject=None):
    item_subject = item_subject or subject()
    return (
        DnsCollectionWorkItem(item_subject, "host.example", DnsQueryType.A,
                              NameType.FQDN),
        PtrCollectionWorkItem(item_subject, "20.2.0.192.in-addr.arpa"),
    )


def authorization(items, **changes):
    queries = tuple(
        AuthorizedNameQuery(
            item.query_name,
            item.query_type if type(item) is DnsCollectionWorkItem else DnsQueryType.PTR,
        ) for item in items
    )
    values = dict(
        authorization_id=uuid4(), granted_at=NOW - timedelta(seconds=1),
        expires_at=NOW + timedelta(minutes=5),
        session_id=items[0].subject.session_id,
        allowed_capabilities=frozenset({
            NameCollectionCapability.DNS_UNICAST,
            NameCollectionCapability.PTR_UNICAST,
        }),
        allowed_interfaces=(interface(),), allowed_resolvers=(resolver(),),
        allowed_queries=queries,
        allowed_asset_ids=frozenset(item.subject.asset_id for item in items),
        rationale="authorized isolated semantic test",
    )
    values.update(changes)
    return NameCollectionAuthorization(**values)


def positive_response(request, _index=0):
    if request.query_type is DnsQueryType.PTR:
        answers = (PtrSemanticAnswer(
            "host.example", request.query_name, request.resolver.ip_address, 60,
        ),)
    else:
        answers = (DnsSemanticAnswer(
            "host.example", request.query_name, request.query_type,
            request.resolver.ip_address, 60,
        ),)
    return DnsPtrSemanticResponse(
        request.request_id, request.query_name, request.query_type,
        request.resolver, request.selected_interface, NOW,
        SemanticResponseOutcome.POSITIVE, answers,
    )


def collector(transport, fake_time=None, **changes):
    fake_time = fake_time or FakeTime()
    values = dict(
        clock=fake_time.clock, monotonic_clock=fake_time.monotonic,
        sleep=fake_time.sleep, run_id_factory=uuid4, request_id_factory=uuid4,
    )
    values.update(changes)
    return DnsPtrNameCollector(transport, **values), fake_time


def collect(items=None, *, auth=None, plan_changes=None, transport=None, **collector_changes):
    items = items or work_items()
    auth = auth or authorization(items)
    values = dict(
        resolver=resolver(), selected_interface=interface(), work_items=items,
        limits=NameCollectionLimits(),
    )
    values.update(plan_changes or {})
    transport = transport or RecordingTransport(positive_response)
    instance, time = collector(transport, **collector_changes)
    return instance.collect(NameCollectionPlan(**values), auth), transport, time


@pytest.mark.parametrize("bad", [None, object(), "authorization"])
def test_wrong_authorization_type_has_zero_transport_calls(bad):
    items = work_items()
    transport = RecordingTransport(positive_response)
    instance, _ = collector(transport)
    with pytest.raises(NameCollectionAuthorizationError):
        instance.collect(NameCollectionPlan(resolver(), interface(), items), bad)
    assert transport.calls == []


@pytest.mark.parametrize("change", [
    {"expires_at": NOW},
    {"granted_at": NOW + timedelta(seconds=1), "expires_at": NOW + timedelta(seconds=2)},
    {"session_id": uuid4()},
    {"allowed_asset_ids": frozenset({uuid4()})},
    {"allowed_resolvers": (ResolverEndpoint("192.0.2.54"),)},
    {"allowed_interfaces": (SelectedCollectionInterface("eth1", "192.0.2.11"),)},
    {"allowed_interfaces": (SelectedCollectionInterface("eth0", "192.0.2.11"),)},
    {"allowed_queries": (AuthorizedNameQuery("other.example", DnsQueryType.A),)},
])
def test_unauthorized_scope_fails_before_transport(change):
    items = work_items()
    auth = authorization(items, **change)
    transport = RecordingTransport(positive_response)
    instance, _ = collector(transport)
    with pytest.raises(NameCollectionAuthorizationError):
        instance.collect(NameCollectionPlan(resolver(), interface(), items), auth)
    assert transport.calls == []


@pytest.mark.parametrize("capability", [
    NameCollectionCapability.DNS_UNICAST,
    NameCollectionCapability.PTR_UNICAST,
])
def test_missing_required_capability_has_zero_calls(capability):
    items = work_items()
    allowed = frozenset({NameCollectionCapability.DNS_UNICAST,
                         NameCollectionCapability.PTR_UNICAST} - {capability})
    auth = authorization(items, allowed_capabilities=allowed)
    transport = RecordingTransport(positive_response)
    instance, _ = collector(transport)
    with pytest.raises(NameCollectionAuthorizationError):
        instance.collect(NameCollectionPlan(resolver(), interface(), items), auth)
    assert transport.calls == []


def test_work_count_beyond_limit_has_zero_calls_and_sleeps():
    base = work_items()[0]
    items = tuple(replace(base, query_name=f"host{index}.example") for index in range(3))
    auth = authorization(items)
    limits = NameCollectionLimits(max_queries_per_run=2)
    transport = RecordingTransport(positive_response)
    instance, time = collector(transport)
    with pytest.raises(NameCollectionPreflightError):
        instance.collect(NameCollectionPlan(resolver(), interface(), items, limits), auth)
    assert transport.calls == [] and time.sleeps == []


def test_models_are_immutable_and_scope_values_are_strict():
    endpoint = resolver()
    with pytest.raises(FrozenInstanceError):
        endpoint.port = 54
    with pytest.raises(ValueError):
        ResolverEndpoint("192.0.2.053")
    with pytest.raises(TypeError):
        ResolverEndpoint("192.0.2.53", True)
    with pytest.raises(ValueError):
        SelectedCollectionInterface(" eth0 ", "192.0.2.10")
    with pytest.raises(ValueError):
        DnsCollectionWorkItem(subject(), "x", DnsQueryType.PTR, NameType.FQDN)


@pytest.mark.parametrize("answer_type", [DnsSemanticAnswer, PtrSemanticAnswer])
@pytest.mark.parametrize("ttl", [0, 0xFFFFFFFF])
def test_full_unsigned_32_bit_ttl_range_is_accepted(answer_type, ttl):
    if answer_type is DnsSemanticAnswer:
        answer = answer_type("host.example", "host.example", DnsQueryType.A,
                             resolver().ip_address, ttl)
    else:
        answer = answer_type("host.example", "20.2.0.192.in-addr.arpa",
                             resolver().ip_address, ttl)
    assert answer.ttl_seconds == ttl


@pytest.mark.parametrize("answer_type", [DnsSemanticAnswer, PtrSemanticAnswer])
@pytest.mark.parametrize("ttl", [-1, 0x100000000, True])
def test_ttl_outside_unsigned_32_bit_range_is_rejected(answer_type, ttl):
    args = (
        ("host.example", "host.example", DnsQueryType.A, resolver().ip_address, ttl)
        if answer_type is DnsSemanticAnswer
        else ("host.example", "20.2.0.192.in-addr.arpa", resolver().ip_address, ttl)
    )
    with pytest.raises((TypeError, ValueError)):
        answer_type(*args)


@pytest.mark.parametrize("field,value", [
    ("max_queries_per_run", 33), ("max_queries_per_second", 2.1),
    ("retries", 2), ("response_timeout_seconds", 2.1),
    ("max_run_duration_seconds", 30.1), ("max_records_per_response", 33),
    ("max_records_per_run", 129), ("max_queries_per_run", True),
    ("max_queries_per_second", math.inf),
])
def test_resource_limit_validation(field, value):
    with pytest.raises((TypeError, ValueError)):
        NameCollectionLimits(**{field: value})


def test_mixed_order_repetition_and_exact_scope_are_preserved():
    first, second = work_items()
    items = (first, second, first)
    result, transport, _ = collect(items)
    assert result.status is NameCollectionStatus.COMPLETED
    assert [type(item) for item in result.records] == [
        DnsNameRecord, PtrNameRecord, DnsNameRecord,
    ]
    assert [call[0].query_name for call in transport.calls] == [
        first.query_name, second.query_name, first.query_name,
    ]
    assert all(call[0].resolver == resolver() for call in transport.calls)
    assert all(call[0].selected_interface == interface() for call in transport.calls)


@pytest.mark.parametrize("mutation", [
    lambda response: replace(response, request_id=uuid4()),
    lambda response: replace(response, query_name="other.example"),
    lambda response: replace(response, query_type=DnsQueryType.AAAA),
    lambda response: replace(response, responder=ResolverEndpoint("192.0.2.54")),
    lambda response: replace(
        response, selected_interface=SelectedCollectionInterface("eth1", "192.0.2.11")
    ),
    lambda response: replace(response, received_at=NOW - timedelta(seconds=1)),
    lambda response: replace(response, received_at=NOW + timedelta(seconds=31)),
])
def test_uncorrelated_or_late_response_is_ignored(mutation):
    def handler(request, index):
        return mutation(positive_response(request, index))
    result, _, _ = collect(items=(work_items()[0],),
                           transport=RecordingTransport(handler))
    assert result.status is NameCollectionStatus.COMPLETED
    assert result.records == () and result.ignored_messages == 1


@pytest.mark.parametrize("query_type", [DnsQueryType.A, DnsQueryType.AAAA, DnsQueryType.CNAME])
def test_positive_dns_records_preserve_context_and_attribution(query_type):
    item_subject = subject(observation_id=uuid4())
    item = DnsCollectionWorkItem(item_subject, "host.example", query_type, NameType.FQDN)
    result, _, _ = collect(items=(item,))
    record = result.records[0]
    assert type(record) is DnsNameRecord
    assert record.record_type == query_type.value
    assert record.ttl_seconds == 60 and record.responder_ip == resolver().ip_address
    assert record.answer_owner == item.query_name and record.query_name == item.query_name
    assert record.attribution.session_id == item_subject.session_id
    assert record.attribution.asset_id == item_subject.asset_id
    assert record.attribution.asset is item_subject.asset
    assert record.attribution.observation_id == item_subject.observation_id
    assert record.attribution.derived_from_observation_ids == item_subject.derived_from_observation_ids
    assert record.attribution.interface == "eth0"
    assert record.attribution.interface_scope is InterfaceScope.COLLECTION_INTERFACE
    assert record.attribution.observed_at == NOW
    assert record.attribution.source == "live.dns"
    assert record.attribution.raw_reference.startswith("name-run:")
    assert "host.example" not in record.attribution.raw_reference


def test_positive_ptr_record_and_pipeline_compatibility():
    item = work_items()[1]
    result, _, _ = collect(items=(item,))
    record = result.records[0]
    assert type(record) is PtrNameRecord
    assert record.attribution.source == "live.ptr"
    batch = prepare_offline_name_pipeline(result.records)
    assert batch.observations[0].normalized_name == "host.example"
    assert batch.observations[0].observed_at == NOW


def two_answer_response(request, _index=0):
    answer = DnsSemanticAnswer(
        "host.example", request.query_name, request.query_type,
        request.resolver.ip_address, 60,
    )
    return DnsPtrSemanticResponse(
        request.request_id, request.query_name, request.query_type,
        request.resolver, request.selected_interface, NOW,
        SemanticResponseOutcome.POSITIVE, (answer, answer),
    )


def test_explicit_observation_id_is_preserved_for_one_positive_answer():
    observation_id = uuid4()
    item = DnsCollectionWorkItem(
        subject(observation_id=observation_id), "host.example",
        DnsQueryType.A, NameType.FQDN,
    )
    result, _, _ = collect(items=(item,))
    assert result.records[0].attribution.observation_id == observation_id


def test_explicit_observation_id_rejects_entire_multi_answer_response():
    observation_id = uuid4()
    item_subject = subject(observation_id=observation_id)
    item = DnsCollectionWorkItem(
        item_subject, "host.example", DnsQueryType.A, NameType.FQDN,
    )
    result, _, _ = collect(
        items=(item,), transport=RecordingTransport(two_answer_response),
    )
    assert result.status is NameCollectionStatus.FAILED
    assert result.records == ()
    assert result.errors[0].category == "ambiguous_observation_identifier"
    assert item.subject is item_subject
    assert item.subject.observation_id == observation_id


def test_explicit_multi_answer_failure_is_partial_after_an_earlier_record():
    base = subject(observation_id=None)
    first = DnsCollectionWorkItem(
        base, "first.example", DnsQueryType.A, NameType.FQDN,
    )
    explicit_id = uuid4()
    second = DnsCollectionWorkItem(
        replace(base, observation_id=explicit_id), "second.example",
        DnsQueryType.A, NameType.FQDN,
    )

    def handler(request, index):
        return positive_response(request, index) if index == 0 else two_answer_response(request, index)

    result, _, _ = collect(
        items=(first, second), transport=RecordingTransport(handler),
    )
    assert result.status is NameCollectionStatus.PARTIAL
    assert len(result.records) == 1
    assert result.errors[0].category == "ambiguous_observation_identifier"
    assert second.subject.observation_id == explicit_id


def test_missing_observation_id_allows_multiple_answers_for_downstream_ids():
    item = DnsCollectionWorkItem(
        subject(observation_id=None), "host.example",
        DnsQueryType.A, NameType.FQDN,
    )
    result, _, _ = collect(
        items=(item,), transport=RecordingTransport(two_answer_response),
    )
    assert result.status is NameCollectionStatus.COMPLETED
    assert len(result.records) == 2
    assert all(record.attribution.observation_id is None for record in result.records)
    batch = prepare_offline_name_pipeline(result.records)
    assert len({observation.observation_id for observation in batch.observations}) == 2


@pytest.mark.parametrize("outcome", [
    SemanticResponseOutcome.NXDOMAIN, SemanticResponseOutcome.NODATA,
])
@pytest.mark.parametrize("kind", ["dns", "ptr"])
def test_correlated_negative_is_safe_factual_record(outcome, kind):
    item = work_items()[0 if kind == "dns" else 1]
    def handler(request, _index):
        return DnsPtrSemanticResponse(
            request.request_id, request.query_name, request.query_type,
            request.resolver, request.selected_interface, NOW, outcome,
        )
    result, _, _ = collect(items=(item,), transport=RecordingTransport(handler))
    record = result.records[0]
    assert not record.success and record.name is None
    assert record.error_type == outcome.value
    assert item.query_name not in record.error_message
    assert result.errors == ()


@pytest.mark.parametrize("outcome", [
    SemanticResponseOutcome.NXDOMAIN, SemanticResponseOutcome.NODATA,
])
def test_correlated_negative_preserves_explicit_observation_id(outcome):
    observation_id = uuid4()
    item = DnsCollectionWorkItem(
        subject(observation_id=observation_id), "host.example",
        DnsQueryType.A, NameType.FQDN,
    )

    def handler(request, _index):
        return DnsPtrSemanticResponse(
            request.request_id, request.query_name, request.query_type,
            request.resolver, request.selected_interface, NOW, outcome,
        )

    result, _, _ = collect(items=(item,), transport=RecordingTransport(handler))
    assert len(result.records) == 1
    assert result.records[0].attribution.observation_id == observation_id


@pytest.mark.parametrize("failure,category", [
    (TimeoutError("secret query"), "timeout"),
    (OSError("secret resolver"), "transport"),
])
def test_infrastructure_failure_creates_no_factual_record(failure, category):
    def handler(_request, _index):
        raise failure
    result, _, _ = collect(items=(work_items()[0],),
                           transport=RecordingTransport(handler))
    assert result.status is NameCollectionStatus.FAILED
    assert result.records == () and result.errors[0].category == category
    assert not hasattr(result.errors[0], "message")


def test_malformed_transport_value_creates_safe_error():
    result, _, _ = collect(items=(work_items()[0],),
                           transport=RecordingTransport(lambda *_: object()))
    assert result.status is NameCollectionStatus.FAILED
    assert result.records == ()
    assert result.errors[0].category == "malformed_response"


def test_oversized_response_accepts_nothing_from_response():
    item = work_items()[0]
    def handler(request, _index):
        answer = DnsSemanticAnswer(
            "host.example", request.query_name, DnsQueryType.A,
            request.resolver.ip_address, 1,
        )
        return DnsPtrSemanticResponse(
            request.request_id, request.query_name, request.query_type,
            request.resolver, request.selected_interface, NOW,
            SemanticResponseOutcome.POSITIVE, (answer, answer),
        )
    result, _, _ = collect(
        items=(item,), transport=RecordingTransport(handler),
        plan_changes={"limits": NameCollectionLimits(max_records_per_response=1)},
    )
    assert result.records == ()
    assert result.errors[0].category == "response_record_limit"


def test_run_record_bound_never_exceeded():
    items = work_items()
    result, _, _ = collect(
        items=items, plan_changes={"limits": NameCollectionLimits(max_records_per_run=1)},
    )
    assert len(result.records) == 1
    assert result.status is NameCollectionStatus.PARTIAL
    assert result.errors[0].category == "run_record_limit"


def test_cancel_before_first_transport():
    result, transport, _ = collect(cancellation_check=lambda: True)
    assert result.status is NameCollectionStatus.CANCELLED
    assert result.cancelled and result.records == () and transport.calls == []


@pytest.mark.parametrize("change", [
    {"expires_at": NOW},
    {"session_id": uuid4()},
])
def test_cancellation_does_not_bypass_authorization_preflight(change):
    items = work_items()
    transport = RecordingTransport(positive_response)
    instance, _ = collector(transport, cancellation_check=lambda: True)
    with pytest.raises(NameCollectionAuthorizationError):
        instance.collect(
            NameCollectionPlan(resolver(), interface(), items),
            authorization(items, **change),
        )
    assert transport.calls == []


def test_cancel_after_first_completed_response_retains_record():
    state = {"checks": 0}
    def cancel():
        state["checks"] += 1
        return state["checks"] >= 5
    result, transport, _ = collect(cancellation_check=cancel)
    assert result.status is NameCollectionStatus.CANCELLED
    assert len(result.records) == 1 and len(transport.calls) == 1


def test_cancel_during_rate_wait_stops_without_second_exchange():
    state = {"cancelled": False}
    fake_time = FakeTime()
    original_sleep = fake_time.sleep
    def sleeping(seconds):
        original_sleep(seconds)
        state["cancelled"] = True
    fake_time.sleep = sleeping
    transport = RecordingTransport(positive_response)
    instance, _ = collector(
        transport, fake_time=fake_time,
        cancellation_check=lambda: state["cancelled"],
    )
    items = work_items()
    result = instance.collect(NameCollectionPlan(resolver(), interface(), items),
                              authorization(items))
    assert result.status is NameCollectionStatus.CANCELLED
    assert len(transport.calls) == 1


def test_retry_timeout_only_and_is_rate_limited():
    def handler(request, index):
        if index == 0:
            raise TimeoutError("controlled")
        return positive_response(request, index)
    items = (work_items()[0],)
    result, transport, time = collect(
        items=items, transport=RecordingTransport(handler),
        plan_changes={"limits": NameCollectionLimits(retries=1)},
    )
    assert result.status is NameCollectionStatus.COMPLETED
    assert result.sent_queries == 2 and len(transport.calls) == 2
    assert sum(time.sleeps) == pytest.approx(0.5)


def test_default_has_no_retry_and_oserror_is_never_retried():
    for failure in (TimeoutError(), OSError()):
        transport = RecordingTransport(lambda *_args, failure=failure: (_ for _ in ()).throw(failure))
        result, _, _ = collect(items=(work_items()[0],), transport=transport)
        assert result.sent_queries == 1 and len(transport.calls) == 1


def test_cancellation_before_retry():
    state = {"cancelled": False}
    def handler(_request, _index):
        state["cancelled"] = True
        raise TimeoutError("controlled")
    result, transport, _ = collect(
        items=(work_items()[0],), transport=RecordingTransport(handler),
        plan_changes={"limits": NameCollectionLimits(retries=1)},
        cancellation_check=lambda: state["cancelled"],
    )
    assert result.status is NameCollectionStatus.CANCELLED
    assert len(transport.calls) == 1


def test_authorization_expiration_during_rate_wait_prevents_second_call():
    fake_time = FakeTime()
    items = work_items()
    auth = authorization(items, expires_at=NOW + timedelta(seconds=0.1))
    transport = RecordingTransport(positive_response)
    instance, _ = collector(transport, fake_time=fake_time)
    result = instance.collect(NameCollectionPlan(resolver(), interface(), items), auth)
    assert len(transport.calls) == 1
    assert result.status is NameCollectionStatus.PARTIAL
    assert result.errors[0].category == "authorization_expired"


def test_run_deadline_during_rate_wait_prevents_second_call():
    items = work_items()
    result, transport, _ = collect(
        items=items,
        plan_changes={"limits": NameCollectionLimits(
            response_timeout_seconds=0.1,
            max_run_duration_seconds=0.4,
        )},
    )
    assert len(transport.calls) == 1
    assert result.status is NameCollectionStatus.PARTIAL
    assert result.errors[0].category == "run_deadline"


def test_stalled_clock_during_rate_wait_prevents_second_call():
    fake_time = FakeTime()
    fake_time.sleep = lambda seconds: fake_time.sleeps.append(seconds)
    items = work_items()
    transport = RecordingTransport(positive_response)
    instance, _ = collector(transport, fake_time=fake_time)
    result = instance.collect(NameCollectionPlan(resolver(), interface(), items),
                              authorization(items))
    assert len(transport.calls) == 1
    assert result.status is NameCollectionStatus.PARTIAL
    assert result.errors[0].category == "clock_stalled"


def test_deadline_exceeded_during_first_exchange_rejects_response():
    fake_time = FakeTime()

    def handler(request, index):
        fake_time.tick += 3
        fake_time.wall += timedelta(seconds=3)
        return positive_response(request, index)

    result, transport, _ = collect(
        items=(work_items()[0],), transport=RecordingTransport(handler),
        plan_changes={"limits": NameCollectionLimits(max_run_duration_seconds=2)},
        fake_time=fake_time,
    )
    assert len(transport.calls) == 1
    assert result.records == ()
    assert result.errors[0].category == "run_deadline"
    assert result.status is NameCollectionStatus.FAILED


def test_deadline_reached_exactly_during_first_exchange_rejects_response():
    fake_time = FakeTime()

    def handler(request, index):
        fake_time.tick += 2
        fake_time.wall += timedelta(seconds=2)
        return positive_response(request, index)

    result, transport, _ = collect(
        items=(work_items()[0],), transport=RecordingTransport(handler),
        plan_changes={"limits": NameCollectionLimits(max_run_duration_seconds=2)},
        fake_time=fake_time,
    )
    assert len(transport.calls) == 1
    assert result.records == ()
    assert result.errors[0].category == "run_deadline"
    assert result.status is NameCollectionStatus.FAILED
    assert result.status is not NameCollectionStatus.COMPLETED


def test_deadline_exceeded_during_later_exchange_retains_earlier_record():
    fake_time = FakeTime()

    def handler(request, index):
        if index == 1:
            fake_time.tick += 3
            fake_time.wall += timedelta(seconds=3)
        return positive_response(request, index)

    result, transport, _ = collect(
        transport=RecordingTransport(handler),
        plan_changes={"limits": NameCollectionLimits(max_run_duration_seconds=3)},
        fake_time=fake_time,
    )
    assert len(transport.calls) == 2
    assert len(result.records) == 1
    assert result.errors[0].category == "run_deadline"
    assert result.status is NameCollectionStatus.PARTIAL


@pytest.mark.parametrize(("query_type", "answer_type"), [
    (DnsQueryType.A, DnsQueryType.A),
    (DnsQueryType.A, DnsQueryType.CNAME),
    (DnsQueryType.AAAA, DnsQueryType.AAAA),
    (DnsQueryType.AAAA, DnsQueryType.CNAME),
    (DnsQueryType.CNAME, DnsQueryType.CNAME),
])
def test_dns_query_accepts_only_relevant_answer_types(query_type, answer_type):
    item = DnsCollectionWorkItem(subject(), "host.example", query_type, NameType.FQDN)

    def handler(request, _index):
        answer = DnsSemanticAnswer(
            "target.example", request.query_name, answer_type,
            request.resolver.ip_address, 60,
        )
        return DnsPtrSemanticResponse(
            request.request_id, request.query_name, request.query_type,
            request.resolver, request.selected_interface, NOW,
            SemanticResponseOutcome.POSITIVE, (answer,),
        )

    result, _, _ = collect(items=(item,), transport=RecordingTransport(handler))
    assert result.status is NameCollectionStatus.COMPLETED
    assert result.records[0].record_type == answer_type.value


@pytest.mark.parametrize(("query_type", "answer_type"), [
    (DnsQueryType.A, DnsQueryType.AAAA),
    (DnsQueryType.AAAA, DnsQueryType.A),
    (DnsQueryType.CNAME, DnsQueryType.A),
    (DnsQueryType.CNAME, DnsQueryType.AAAA),
])
def test_dns_query_rejects_entire_irrelevant_answer_response(query_type, answer_type):
    item = DnsCollectionWorkItem(subject(), "host.example", query_type, NameType.FQDN)

    def handler(request, _index):
        answer = DnsSemanticAnswer(
            "target.example", request.query_name, answer_type,
            request.resolver.ip_address, 60,
        )
        return DnsPtrSemanticResponse(
            request.request_id, request.query_name, request.query_type,
            request.resolver, request.selected_interface, NOW,
            SemanticResponseOutcome.POSITIVE, (answer,),
        )

    result, _, _ = collect(items=(item,), transport=RecordingTransport(handler))
    assert result.records == ()
    assert result.errors[0].category == "malformed_response"
    assert result.status is NameCollectionStatus.FAILED


def test_mixed_dns_answer_types_reject_whole_response():
    item = work_items()[0]

    def handler(request, _index):
        answers = tuple(
            DnsSemanticAnswer("target.example", request.query_name, answer_type,
                              request.resolver.ip_address, 60)
            for answer_type in (DnsQueryType.A, DnsQueryType.AAAA)
        )
        return DnsPtrSemanticResponse(
            request.request_id, request.query_name, request.query_type,
            request.resolver, request.selected_interface, NOW,
            SemanticResponseOutcome.POSITIVE, answers,
        )

    result, _, _ = collect(items=(item,), transport=RecordingTransport(handler))
    assert result.records == ()
    assert result.errors[0].category == "malformed_response"


def test_first_multi_answer_response_is_atomic_at_run_record_limit():
    result, _, _ = collect(
        items=(work_items()[0],), transport=RecordingTransport(two_answer_response),
        plan_changes={"limits": NameCollectionLimits(max_records_per_run=1)},
    )
    assert result.records == ()
    assert result.status is NameCollectionStatus.FAILED
    assert result.errors[0].category == "run_record_limit"


def test_later_multi_answer_response_is_atomic_at_run_record_limit():
    base = subject()
    items = (
        DnsCollectionWorkItem(base, "first.example", DnsQueryType.A, NameType.FQDN),
        DnsCollectionWorkItem(base, "second.example", DnsQueryType.A, NameType.FQDN),
    )

    def handler(request, index):
        return positive_response(request, index) if index == 0 else two_answer_response(request, index)

    result, _, _ = collect(
        items=items, transport=RecordingTransport(handler),
        plan_changes={"limits": NameCollectionLimits(max_records_per_run=2)},
    )
    assert len(result.records) == 1
    assert result.status is NameCollectionStatus.PARTIAL
    assert result.errors[0].category == "run_record_limit"


def test_cancellation_retains_prior_safe_error_and_stops_later_exchange():
    checks = {"count": 0}

    def cancel():
        checks["count"] += 1
        return checks["count"] >= 3

    transport = RecordingTransport(
        lambda *_: (_ for _ in ()).throw(OSError("controlled"))
    )
    result, _, _ = collect(transport=transport, cancellation_check=cancel)
    assert result.status is NameCollectionStatus.CANCELLED
    assert result.cancelled
    assert result.errors[0].category == "transport"
    assert len(transport.calls) == 1


def test_no_first_query_delay_and_timeout_is_bounded():
    item = work_items()[0]
    result, transport, time = collect(items=(item,))
    assert result.status is NameCollectionStatus.COMPLETED
    assert time.sleeps == []
    assert transport.calls[0][1] == 2.0


def test_exchange_does_not_start_when_timeout_cannot_fit_run_duration():
    result, transport, _ = collect(
        items=(work_items()[0],),
        plan_changes={
            "limits": NameCollectionLimits(max_run_duration_seconds=1.0),
        },
    )
    assert result.status is NameCollectionStatus.FAILED
    assert result.errors[0].category == "run_deadline"
    assert transport.calls == []


def test_invalid_request_factory_fails_without_exchange():
    result, transport, _ = collect(request_id_factory=lambda: "bad")
    assert result.status is NameCollectionStatus.FAILED
    assert result.errors[0].category == "invalid_request_identifier"
    assert transport.calls == []


def test_package_is_zero_network_and_has_no_pipeline_or_persistence_dependency():
    import nethound_name_collection.collector as collector_module
    import nethound_name_collection.models as models_module

    source = (inspect.getsource(collector_module) + inspect.getsource(models_module)).casefold()
    forbidden = (
        "import socket", "import asyncio", "selectors", "requests", "urllib",
        "scapy", "pcap", "packet capture", "nethound_discovery",
        "nethound_persistence", "namerepository", "v4database",
        "ingest_offline_name", "persist_offline_names", "run_offline_name_pipeline",
        "prepare_offline_name_pipeline", "raw packet", "auto_elevat",
    )
    assert not any(term in source for term in forbidden)
    package = Path(collector_module.__file__).parent
    assert {path.name for path in package.glob("*.py")} == {
        "__init__.py", "models.py", "collector.py",
    }
