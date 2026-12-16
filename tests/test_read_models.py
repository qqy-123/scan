from __future__ import annotations

from app import store
from app.read_models import projects as project_views
from app.read_models import scan_results


def _seed_results(count: int = 45):
    project_id = store.create_project("paged")
    urls = [f"https://host-{i:03}.example.com/path" for i in range(count)]
    store.add_targets(project_id, urls, "test")
    target_ids = [row["id"] for row in store.list_targets(project_id)]
    scan_id = store.create_scan(project_id, "full", {}, count)
    for index, target_id in enumerate(target_ids):
        store.save_result(
            {
                "scan_id": scan_id,
                "target_id": target_id,
                "url": urls[index],
                "alive": 1 if index % 3 else 0,
                "status_code": 200 if index % 2 else 404,
                "final_url": urls[index],
                "title": f"Literal 50% title_with_underscore {index}",
                "fingerprints": [{"name": f"Tech{index}"}] if index == 7 else [],
                "error": None,
            }
        )
    return scan_id


def test_summary_uses_counts_without_returning_result_rows(db):
    scan_id = _seed_results()
    summary = scan_results.summary(scan_id)
    assert "results" not in summary
    assert summary["result_counts"]["completed"] == 45
    assert summary["result_counts"]["alive"] == 30
    assert summary["result_counts"]["dead"] == 15


def test_keyset_pages_are_stable_and_filters_are_server_side(db):
    scan_id = _seed_results()
    first = scan_results.page(scan_id, limit=10)
    second = scan_results.page(scan_id, limit=10, cursor=first["next_cursor"])
    assert len(first["items"]) == 10
    assert first["filtered_total"] == 45
    assert first["has_more"] is True
    assert not ({row["id"] for row in first["items"]} & {row["id"] for row in second["items"]})
    assert first["items"][0]["id"] > first["items"][-1]["id"]

    alive = scan_results.page(scan_id, limit=100, state="alive", code_lo=200, code_hi=200)
    assert alive["filtered_total"] == 15
    assert all(row["alive"] == 1 and row["status_code"] == 200 for row in alive["items"])

    literal_percent = scan_results.page(scan_id, limit=100, query="50%")
    assert literal_percent["filtered_total"] == 45
    assert scan_results.page(scan_id, query="_")["filtered_total"] == 45


def test_result_detail_returns_only_adjacent_ids(db):
    scan_id = _seed_results(3)
    ids = [row["id"] for row in store.list_results(scan_id)]
    middle = scan_results.result_detail(ids[1])
    first = scan_results.result_detail(ids[0])
    last = scan_results.result_detail(ids[-1])
    assert middle["prev_id"] == ids[0]
    assert middle["next_id"] == ids[2]
    assert first["prev_id"] is None
    assert last["next_id"] is None


def test_paginated_api_contract(logged_in):
    scan_id = _seed_results()
    first = logged_in.get(f"/api/scans/{scan_id}/results", params={"limit": 8})
    assert first.status_code == 200
    body = first.json()
    assert len(body["items"]) == 8
    assert body["filtered_total"] == 45
    second = logged_in.get(
        f"/api/scans/{scan_id}/results",
        params={"limit": 8, "cursor": body["next_cursor"], "state": "dead", "code": "4xx"},
    )
    assert second.status_code == 200
    assert all(row["alive"] == 0 and row["status_code"] == 404 for row in second.json()["items"])
    assert logged_in.get(
        f"/api/scans/{scan_id}/results", params={"code": "not-a-code"}
    ).status_code == 400
    assert logged_in.get(
        f"/api/scans/{scan_id}/results", params={"cursor": "bad"}
    ).status_code == 400


def test_scan_stats_streams_and_preserves_counts(logged_in):
    scan_id = _seed_results()
    stats = scan_results.stats(scan_id)
    assert stats["total"] == 45
    assert stats["alive"] == 30
    assert stats["top_fingerprints"] == [("Tech7", 1)]
    response = logged_in.get(f"/api/scans/{scan_id}/stats")
    assert response.status_code == 200
    assert response.json()["total"] == 45
    assert logged_in.get("/api/scans/999999/stats").status_code == 404


def test_project_summary_is_bounded_and_counts_latest_target_state(db):
    scan_id = _seed_results(12)
    project_id = store.get_scan(scan_id)["project_id"]
    summary = project_views.summary(project_id)
    assert summary["target_count"] == 12
    assert summary["alive_count"] == 8
    assert summary["dead_count"] == 4
    assert summary["unscanned_count"] == 0
    assert "targets" not in summary
    assert "latest" not in summary
    assert "scans" not in summary


def test_project_targets_are_filtered_and_keyset_paginated(db):
    scan_id = _seed_results(45)
    project_id = store.get_scan(scan_id)["project_id"]
    first = project_views.targets_page(project_id, limit=7)
    second = project_views.targets_page(
        project_id, limit=7, cursor=first["next_cursor"]
    )
    assert len(first["items"]) == 7
    assert first["filtered_total"] == 45
    assert first["has_more"] is True
    assert first["items"][0]["id"] < first["items"][-1]["id"]
    assert not (
        {row["id"] for row in first["items"]}
        & {row["id"] for row in second["items"]}
    )
    assert first["items"][0]["latest"]["scan_id"] == scan_id

    alive = project_views.targets_page(
        project_id,
        limit=100,
        state="alive",
        code_lo=200,
        code_hi=200,
    )
    assert alive["filtered_total"] == 15
    assert all(
        row["latest"]["alive"] == 1
        and row["latest"]["status_code"] == 200
        for row in alive["items"]
    )
    literal = project_views.targets_page(project_id, limit=100, query="50%")
    assert literal["filtered_total"] == 45


def test_project_api_contract(logged_in):
    scan_id = _seed_results(25)
    project_id = store.get_scan(scan_id)["project_id"]
    summary = logged_in.get(f"/api/projects/{project_id}/summary")
    assert summary.status_code == 200
    assert summary.json()["target_count"] == 25
    assert "targets" not in summary.json()

    first = logged_in.get(
        f"/api/projects/{project_id}/targets",
        params={"limit": 6, "state": "dead", "code": "404"},
    )
    assert first.status_code == 200
    assert len(first.json()["items"]) == 5
    assert all(
        row["latest"]["alive"] == 0
        and row["latest"]["status_code"] == 404
        for row in first.json()["items"]
    )
    assert logged_in.get(
        f"/api/projects/{project_id}/targets",
        params={"state": "unknown"},
    ).status_code == 400
    assert logged_in.get(
        f"/api/projects/{project_id}/targets",
        params={"cursor": "not-an-id"},
    ).status_code == 400


def test_project_scan_history_is_paginated(db):
    project_id = store.create_project("history")
    conn = store._conn()
    for index in range(25):
        conn.execute(
            "INSERT INTO scans(project_id,kind,options,status,total)"
            " VALUES(?,?,?,'done',?)",
            (project_id, "full", "{}", index),
        )
    conn.commit()
    conn.close()
    first = project_views.scans_page(project_id, limit=10)
    second = project_views.scans_page(
        project_id, limit=10, cursor=first["next_cursor"]
    )
    assert first["filtered_total"] == 25
    assert first["items"][0]["id"] > first["items"][-1]["id"]
    assert not (
        {row["id"] for row in first["items"]}
        & {row["id"] for row in second["items"]}
    )
