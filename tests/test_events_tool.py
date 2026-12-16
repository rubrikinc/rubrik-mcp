"""rsc_get_events: query cost controls, input normalization and validation."""

import asyncio
from datetime import datetime, timedelta, timezone

import pytest

from rubrik import server

FID = "11c383ef-f33c-5fe3-ae4b-1c2641dde3eb"
CLUSTER = "e711ef1b-83cb-4679-9ef7-44c4de751102"


def _client(captured, *, nodes=None, has_next=False, count=None):
    nodes = nodes if nodes is not None else []

    class _FakeClient:
        def execute(self, operation, variables=None, max_records=None):
            captured["operation"] = operation
            captured["variables"] = variables
            captured["max_records"] = max_records
            conn = {
                "nodes": list(nodes),
                "pageInfo": {"hasNextPage": has_next, "endCursor": "c"},
            }
            if count is not None:
                conn["count"] = count
            return {"data": {"activitySeriesConnection": conn}}

    return _FakeClient()


@pytest.fixture
def run(monkeypatch):
    """Call rsc_get_events with a fake client. Returns (result, captured)."""

    def _run(*, nodes=None, has_next=False, count=None, **kwargs):
        captured = {}
        monkeypatch.setattr(
            server, "_mcp_rsc_client",
            lambda: _client(captured, nodes=nodes, has_next=has_next, count=count),
        )
        return server.rsc_get_events(**kwargs), captured

    return _run


# --- cost controls ---------------------------------------------------------


def test_count_is_not_selected_by_default(run):
    result, cap = run()
    assert "count" not in cap["operation"].replace("activitySeriesConnection", "")
    assert result["count"] is None


def test_count_is_selected_on_request(run):
    nodes = [{"activitySeriesId": str(i)} for i in range(3)]
    result, cap = run(include_count=True, count=42, nodes=nodes, limit=3)
    assert "count nodes" in cap["operation"]
    assert result["count"] == 42
    assert result["truncated"] is True


def test_query_sends_page_size_and_never_selects_activity_connection(run):
    _, cap = run()
    assert "$first: Int" in cap["operation"]
    assert "first: $first" in cap["operation"]
    assert "activityConnection" not in cap["operation"]
    assert cap["variables"]["first"] == 100
    assert cap["variables"]["sortBy"] == "LAST_UPDATED"
    assert cap["variables"]["sortOrder"] == "DESC"


def test_every_query_has_a_time_bound(run):
    _, cap = run()
    bound = datetime.fromisoformat(cap["variables"]["filters"]["lastUpdatedTimeGt"])
    age = datetime.now(timezone.utc) - bound
    assert timedelta(hours=23, minutes=59) < age < timedelta(hours=24, minutes=1)


def test_truncated_comes_from_paging_when_count_is_off(run):
    nodes = [{"activitySeriesId": str(i)} for i in range(5)]
    more, _ = run(nodes=nodes, has_next=True, limit=5)
    done, _ = run(nodes=nodes, has_next=False, limit=5)
    assert more["truncated"] is True
    assert done["truncated"] is False
    assert more["returned"] == 5


def test_limit_none_uses_default_not_the_record_cap(run):
    _, cap = run(limit=None)
    assert cap["max_records"] == 100
    assert cap["variables"]["first"] == 100


def test_limit_is_capped(run):
    _, cap = run(limit=10_000)
    assert cap["max_records"] == 500
    assert cap["variables"]["first"] == 100


def test_small_limit_sets_small_page(run):
    _, cap = run(limit=7)
    assert cap["variables"]["first"] == 7


def test_limit_zero_returns_nothing(run):
    result, cap = run(limit=0, nodes=[{"activitySeriesId": "a"}])
    assert cap["max_records"] == 0
    assert cap["variables"]["first"] == 1
    assert result["events"] == []
    assert result["truncated"] is True


def test_negative_limit_rejected(run):
    with pytest.raises(ValueError):
        run(limit=-1)


# --- name filters ----------------------------------------------------------


def test_prefix_filter_uses_object_name_prefix(run):
    _, cap = run(object_name_prefix="sh2-saphana")
    filters = cap["variables"]["filters"]
    assert filters["objectNamePrefix"] == "sh2-saphana"
    assert "objectName" not in filters


def test_substring_filter_still_works(run):
    _, cap = run(object_name="saphana")
    assert cap["variables"]["filters"]["objectName"] == "saphana"


def test_name_and_prefix_together_rejected(run):
    with pytest.raises(ValueError, match="not both"):
        run(object_name="a", object_name_prefix="b")


# --- enum normalization ----------------------------------------------------


@pytest.mark.parametrize("given,expected", [
    ("FAILURE", ["FAILURE"]),
    ("Failure", ["FAILURE"]),
    ("failure", ["FAILURE"]),
    ("TaskFailure", ["TASK_FAILURE"]),
    ("Partial success", ["PARTIAL_SUCCESS"]),
    (["Failure", "queued", "FAILURE"], ["FAILURE", "QUEUED"]),
])
def test_status_values_are_normalized(run, given, expected):
    _, cap = run(status=given)
    assert cap["variables"]["filters"]["lastActivityStatus"] == expected


@pytest.mark.parametrize("given,expected", [
    ("SEVERITY_CRITICAL", ["SEVERITY_CRITICAL"]),
    ("Critical", ["SEVERITY_CRITICAL"]),
    ("warning", ["SEVERITY_WARNING"]),
    (["Critical", "Info"], ["SEVERITY_CRITICAL", "SEVERITY_INFO"]),
])
def test_severity_values_are_normalized(run, given, expected):
    _, cap = run(severity=given)
    assert cap["variables"]["filters"]["severity"] == expected


@pytest.mark.parametrize("given,expected", [
    ("LOG_BACKUP", ["LOG_BACKUP"]),
    ("Log backup", ["LOG_BACKUP"]),
    ("Diagnostic", ["DIAGNOSTIC"]),
    ("CloudNativeVm", ["CLOUD_NATIVE_VM"]),
    ("UnknownEventType", ["UNKNOWN_EVENT_TYPE"]),
])
def test_activity_type_values_are_normalized(run, given, expected):
    _, cap = run(activity_type=given)
    assert cap["variables"]["filters"]["lastActivityType"] == expected


def test_invalid_enum_value_lists_valid_values(run):
    with pytest.raises(ValueError) as exc:
        run(status="Exploded")
    assert "FAILURE" in str(exc.value) and "QUEUED" in str(exc.value)


def test_filter_style_value_missing_from_known_list_passes_through(run):
    # The known list can lag the schema. A value in filter style is sent as is.
    _, cap = run(status="BRAND_NEW_STATUS")
    assert cap["variables"]["filters"]["lastActivityStatus"] == ["BRAND_NEW_STATUS"]


def test_no_filter_keys_when_values_are_empty(run):
    _, cap = run(status="", severity=[], activity_type=None)
    filters = cap["variables"]["filters"]
    assert set(filters) == {"lastUpdatedTimeGt"}


# --- UUID checks -----------------------------------------------------------


def test_workload_id_must_be_a_uuid_and_hint_says_fid(run):
    with pytest.raises(ValueError, match="fid"):
        run(workload_id="SapHanaDatabase:::ff839125-9eb4-4e28-818c-6486993072d2")


def test_cluster_id_must_be_a_uuid(run):
    with pytest.raises(ValueError, match="cluster_id"):
        run(cluster_id="sh2-Cork")


def test_valid_uuids_are_sent(run):
    _, cap = run(workload_id=FID.upper(), cluster_id=CLUSTER)
    filters = cap["variables"]["filters"]
    assert filters["objectFid"] == [FID]
    assert filters["clusterId"] == [CLUSTER]


# --- time bound ------------------------------------------------------------


def test_updated_after_replaces_last_hours(run):
    _, cap = run(last_hours=1, updated_after="2026-12-14T09:00:00Z")
    assert cap["variables"]["filters"]["lastUpdatedTimeGt"] == "2026-12-14T09:00:00+00:00"


def test_updated_after_without_timezone_is_utc(run):
    _, cap = run(updated_after="2026-12-14T09:00:00")
    assert cap["variables"]["filters"]["lastUpdatedTimeGt"] == "2026-12-14T09:00:00+00:00"


def test_updated_after_converts_offsets_to_utc(run):
    _, cap = run(updated_after="2026-12-14T09:00:00-05:00")
    assert cap["variables"]["filters"]["lastUpdatedTimeGt"] == "2026-12-14T14:00:00+00:00"


def test_bad_updated_after_rejected(run):
    with pytest.raises(ValueError, match="ISO 8601"):
        run(updated_after="yesterday")


@pytest.mark.parametrize("hours", [0, -5, float("nan"), float("inf")])
def test_bad_last_hours_rejected(run, hours):
    with pytest.raises(ValueError, match="last_hours"):
        run(last_hours=hours)


# --- unknown parameters ----------------------------------------------------


def _call_through_mcp(arguments):
    return asyncio.run(server.mcp.call_tool("rsc_get_events", arguments))


def test_unknown_parameter_is_rejected(monkeypatch):
    captured = {}
    monkeypatch.setattr(server, "_mcp_rsc_client", lambda: _client(captured))
    with pytest.raises(Exception) as exc:
        _call_through_mcp({"args": {"search_term": "HXE"}})
    assert "search_term" not in captured  # the query never ran
    assert "operation" not in captured
    assert "args" in str(exc.value) or "Extra inputs" in str(exc.value)


def test_known_parameters_still_pass_through_mcp(monkeypatch):
    captured = {}
    monkeypatch.setattr(server, "_mcp_rsc_client", lambda: _client(captured))
    _call_through_mcp({"last_hours": 72, "workload_id": FID, "status": "Queued"})
    filters = captured["variables"]["filters"]
    assert filters["objectFid"] == [FID]
    assert filters["lastActivityStatus"] == ["QUEUED"]
