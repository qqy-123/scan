from __future__ import annotations

import io

import pytest

from app import store
from app.read_models import exposure_results, exposure_rules


def _seed_exposure():
    project_id = store.create_project("exposure")
    store.add_targets(
        project_id,
        ["https://admin.example.com/admin", "https://api.example.com/api/users"],
        "test",
    )
    targets = store.list_targets(project_id)
    run_id = store.create_exposure_run(
        project_id, {"kinds": ["js"], "scope": "all"}, 2
    )
    rows = [
        (targets[0]["id"], {
            "kind": "js",
            "url": targets[0]["url"],
            "source": "app.js",
            "status_code": 200,
            "title": "Admin 50% console",
            "hint": "point:admin",
            "surface": 1,
        }),
        (targets[1]["id"], {
            "kind": "js",
            "url": targets[1]["url"],
            "source": "app.js",
            "status_code": 200,
            "title": "Users API",
            "hint": "point:api",
            "surface": 0,
        }),
        (targets[1]["id"], {
            "kind": "sub",
            "url": "https://api.example.com",
            "source": "ct",
            "hint": "other",
        }),
    ]
    for target_id, row in rows:
        store.save_exposure_result(run_id, target_id, row)
    return run_id, targets


def test_classification_is_persisted_and_refreshed_by_deep_scan(db):
    run_id, targets = _seed_exposure()
    summary = exposure_results.summary(run_id)
    assert summary["result_counts"] == {"total": 3, "surfaces": 1}
    assert summary["severity_counts"]["0"] == 1
    assert summary["tag_counts"]["api"] == 2
    assert summary["options"]["kinds"] == ["js"]
    assert store.exposure_stats() == {
        "runs": 1,
        "projects": 1,
        "findings": 3,
        "surfaces": 1,
        "infos": 2,
    }

    first = exposure_results.page(run_id, limit=1)
    assert len(first["items"]) == 1
    assert isinstance(first["items"][0]["tags"], list)

    store.update_exposure_deep_result(
        run_id,
        targets[1]["url"],
        {
            "status_code": 200,
            "alive": 1,
            "surface": 0,
            "title": "Users API",
            "fingerprints": '[{"name":"Express"}]',
            "response": "HTTP/1.1 200 OK",
        },
    )
    api_rows = exposure_results.page(run_id, limit=100, tags=["api"])
    assert len(api_rows["items"]) == 2
    any_tag = exposure_results.page(
        run_id, limit=100, tags=["surface", "sub"]
    )
    assert any_tag["filtered_total"] == 2

    store.update_exposure_deep_result(
        run_id,
        "https://api.example.com",
        {
            "status_code": 200,
            "alive": 1,
            "surface": 1,
            "title": "API Skinned",
            "response": "HTTP/1.1 200 OK",
        },
    )
    refreshed = exposure_results.summary(run_id)
    assert refreshed["result_counts"]["surfaces"] == 2
    assert refreshed["tag_counts"]["surface"] == 2
    assert all("api" in row["tags"] for row in api_rows["items"])
    assert store.exposure_stats()["surfaces"] == 2
    assert store.exposure_stats()["infos"] == 1


def test_exposure_filters_search_paging_and_target_scope(db):
    run_id, targets = _seed_exposure()
    critical = exposure_results.page(run_id, limit=100, severities=[0], surface=True)
    assert critical["filtered_total"] == 1
    assert critical["items"][0]["severity"] == 0
    assert exposure_results.page(run_id, query="50%")["filtered_total"] == 1
    assert exposure_results.page(run_id, query="攻击面")["filtered_total"] == 1
    assert exposure_results.page(run_id, code_lo=200, code_hi=299)["filtered_total"] == 2

    first = exposure_results.page(run_id, limit=2)
    second = exposure_results.page(run_id, limit=2, cursor=first["next_cursor"])
    assert first["has_more"] is True
    assert not ({r["id"] for r in first["items"]} & {r["id"] for r in second["items"]})

    target_page = exposure_results.target_page(targets[1]["id"], limit=1)
    assert target_page["filtered_total"] == 2
    assert all(row["target_id"] == targets[1]["id"] for row in target_page["items"])
    target_summary = exposure_results.target_summary(targets[1]["id"])
    assert target_summary["result_counts"]["total"] == 2
    assert [run["id"] for run in target_summary["runs"]] == [run_id]

    with pytest.raises(ValueError):
        exposure_results.page(run_id, tags=["not-a-tag"])
    with pytest.raises(ValueError):
        exposure_results.page(run_id, severities=[9])


def test_exposure_page_api_contract(logged_in):
    run_id, targets = _seed_exposure()
    summary = logged_in.get(f"/api/exposure/{run_id}/summary")
    assert summary.status_code == 200
    assert summary.json()["result_counts"]["total"] == 3
    assert "results" not in summary.json()

    page = logged_in.get(
        f"/api/exposure/{run_id}/results",
        params=[("severity", 0), ("tag", "surface"), ("limit", 10)],
    )
    assert page.status_code == 200
    assert page.json()["filtered_total"] == 1
    assert logged_in.get(
        f"/api/exposure/{run_id}/results", params={"tag": "invalid"}
    ).status_code == 400

    target_page = logged_in.get(
        f"/api/targets/{targets[1]['id']}/exposure/results",
        params={"limit": 1},
    )
    assert target_page.status_code == 200
    assert len(target_page.json()["items"]) == 1


def test_classification_rules_match_known_findings():
    row = {
        "kind": "js",
        "url": "https://example.com/admin",
        "status_code": 200,
        "title": "Admin",
        "hint": "point:admin",
        "surface": 1,
    }
    assert exposure_rules.severity_for(row) == 0
    assert "entry" in exposure_rules.tags_for(row)
    assert "surface" in exposure_rules.tags_for(row)


def test_exposure_diff_and_streaming_exports(logged_in):
    first_run, targets = _seed_exposure()
    project_id = store.get_exposure_run(first_run)["project_id"]
    store.finish_exposure(first_run)
    second_run = store.create_exposure_run(
        project_id, {"kinds": ["js"], "scope": "all"}, 2
    )
    store.save_exposure_result(second_run, targets[0]["id"], {
        "kind": "js",
        "url": targets[0]["url"],
        "source": "app.js",
        "status_code": 403,
        "title": "Admin changed 50%",
        "hint": "point:admin",
        "surface": 1,
    })
    store.save_exposure_result(second_run, targets[1]["id"], {
        "kind": "js",
        "url": targets[1]["url"],
        "source": "app.js",
        "status_code": 200,
        "title": "Users API",
        "hint": "point:api",
        "surface": 0,
    })
    store.save_exposure_result(second_run, targets[1]["id"], {
        "kind": "js",
        "url": "https://api.example.com/v2/new",
        "source": "app.js",
        "status_code": 200,
        "title": "New endpoint",
        "hint": "point:api",
        "surface": 1,
    })

    diff = exposure_results.diff(second_run)
    assert diff["prev"] == first_run
    assert diff["new_count"] == 1
    assert diff["gone_count"] == 1
    assert diff["changed_count"] == 1
    assert diff["changed"][0]["old_status"] == 200
    assert diff["changed"][0]["new_status"] == 403

    csv_response = logged_in.get(f"/api/exposure/{second_run}/export?fmt=csv")
    assert csv_response.status_code == 200
    assert csv_response.content.startswith(b"\xef\xbb\xbf")
    assert len(csv_response.content.decode("utf-8-sig").splitlines()) == 4
    xlsx_response = logged_in.get(f"/api/exposure/{second_run}/export?fmt=xlsx")
    assert xlsx_response.status_code == 200
    import openpyxl

    workbook = openpyxl.load_workbook(io.BytesIO(xlsx_response.content), read_only=True)
    assert len(list(workbook["exposure"].values)) == 4
    assert logged_in.get(
        f"/api/exposure/{second_run}/export?fmt=json"
    ).status_code == 400
    assert logged_in.get(f"/api/exposure/{second_run}/diff").json()["new_count"] == 1


def test_exposure_runs_page_filters_and_reports_active_count(logged_in):
    project_id = store.create_project("paged-exposure")
    store.add_targets(project_id, ["https://paged.example.com"], "test")
    run_ids = []
    for index in range(5):
        run_id = store.create_exposure_run(
            project_id, {"scope": "all", "kinds": ["js"]}
        )
        run_ids.append(run_id)
        if index < 4:
            store.finish_exposure(run_id)

    other_id = store.create_project("other-exposure")
    store.add_targets(other_id, ["https://other.example.com"], "test")
    other_run = store.create_exposure_run(
        other_id, {"scope": "all", "kinds": ["js"]}
    )
    store.finish_exposure(other_run)

    first = logged_in.get(
        "/api/exposure/page", params={"project_id": project_id, "limit": 2}
    )
    assert first.status_code == 200
    first_page = first.json()
    assert first_page["filtered_total"] == 5
    assert first_page["active_count"] == 1
    assert [row["id"] for row in first_page["items"]] == [
        run_ids[4],
        run_ids[3],
    ]
    second = logged_in.get(
        "/api/exposure/page",
        params={
            "project_id": project_id,
            "limit": 2,
            "cursor": first_page["next_cursor"],
        },
    ).json()
    assert [row["id"] for row in second["items"]] == [run_ids[2], run_ids[1]]

    global_page = logged_in.get("/api/exposure/page", params={"limit": 1}).json()
    assert global_page["filtered_total"] == 6
    assert logged_in.get(
        "/api/exposure/page", params={"project_id": 999999}
    ).status_code == 404
    assert logged_in.get(
        "/api/exposure/page", params={"cursor": "not-an-int"}
    ).status_code == 400
