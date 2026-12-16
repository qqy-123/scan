from __future__ import annotations

from app import store, traffic


def _touch(name: str):
    traffic.SHOT_DIR.mkdir(parents=True, exist_ok=True)
    path = traffic.SHOT_DIR / name
    path.write_bytes(b"png")
    return path


def test_delete_exposure_run_removes_referenced_and_stale_screenshots(db):
    project_id = store.create_project("artifact-exposure")
    store.add_targets(project_id, ["https://example.com"], "test")
    target = store.list_targets(project_id)[0]
    run_id = store.create_exposure_run(
        project_id, {"kinds": ["js"], "scope": "all"}
    )
    url = "https://example.com/app.js"
    store.save_exposure_result(run_id, target["id"], {
        "kind": "js",
        "url": url,
        "source": "app.js",
    })
    keep = _touch(f"exp{run_id}_keep.png")
    stale = _touch(f"exp{run_id}_stale.png")
    unrelated = _touch("exp999_unrelated.png")
    store.update_exposure_deep_result(run_id, url, {"screenshot": keep.name})

    store.delete_exposure_run(run_id)

    assert not keep.exists()
    assert not stale.exists()
    assert unrelated.exists()


def test_delete_project_cleans_scan_and_exposure_screenshots(db):
    first_id = store.create_project("artifact-project")
    store.add_targets(first_id, ["https://one.example.com"], "test")
    first_target = store.list_targets(first_id)[0]
    scan_id = store.create_scan(first_id, "full", {"scope": "all"})
    scan_shot = f"{scan_id}_current.png"
    scan_stale = f"{scan_id}_stale.png"
    store.save_result({
        "scan_id": scan_id,
        "target_id": first_target["id"],
        "url": first_target["url"],
        "alive": 1,
        "screenshot": scan_shot,
        "fingerprints": [],
    })
    run_id = store.create_exposure_run(
        first_id, {"kinds": ["js"], "scope": "all"}
    )
    exp_url = "https://one.example.com/app.js"
    store.save_exposure_result(run_id, first_target["id"], {
        "kind": "js",
        "url": exp_url,
        "source": "app.js",
    })
    exp_shot = f"exp{run_id}_current.png"
    store.update_exposure_deep_result(run_id, exp_url, {"screenshot": exp_shot})

    second_id = store.create_project("artifact-other")
    store.add_targets(second_id, ["https://two.example.com"], "test")
    second_target = store.list_targets(second_id)[0]
    second_scan = store.create_scan(second_id, "full", {"scope": "all"})
    other_shot = f"{second_scan}_current.png"
    store.save_result({
        "scan_id": second_scan,
        "target_id": second_target["id"],
        "url": second_target["url"],
        "alive": 1,
        "screenshot": other_shot,
        "fingerprints": [],
    })

    files = [
        _touch(scan_shot),
        _touch(scan_stale),
        _touch(exp_shot),
        _touch(other_shot),
    ]
    store.delete_project(first_id)

    assert not files[0].exists()
    assert not files[1].exists()
    assert not files[2].exists()
    assert files[3].exists()


def test_finishing_scan_and_deep_scan_cleans_stale_retry_screenshots(db):
    project_id = store.create_project("artifact-retry")
    store.add_targets(project_id, ["https://retry.example.com"], "test")
    target = store.list_targets(project_id)[0]
    scan_id = store.create_scan(project_id, "full", {"scope": "all"})
    current_scan = f"{scan_id}_current.png"
    stale_scan = f"{scan_id}_stale.png"
    store.save_result({
        "scan_id": scan_id,
        "target_id": target["id"],
        "url": target["url"],
        "alive": 1,
        "screenshot": current_scan,
        "fingerprints": [],
    })
    scan_files = [_touch(current_scan), _touch(stale_scan)]

    store.finish_scan(scan_id, 1)

    assert scan_files[0].exists()
    assert not scan_files[1].exists()

    # A second project avoids the one-active-scan-per-project constraint.
    second_project = store.create_project("artifact-retry-exposure")
    store.add_targets(second_project, ["https://deep.example.com"], "test")
    second_target = store.list_targets(second_project)[0]
    run_id = store.create_exposure_run(
        second_project, {"kinds": ["js"], "scope": "all"}
    )
    url = "https://deep.example.com/app.js"
    store.save_exposure_result(run_id, second_target["id"], {
        "kind": "js",
        "url": url,
        "source": "app.js",
    })
    current_deep = f"exp{run_id}_current.png"
    stale_deep = f"exp{run_id}_stale.png"
    store.update_exposure_deep_result(run_id, url, {"screenshot": current_deep})
    deep_files = [_touch(current_deep), _touch(stale_deep)]

    store.finish_exposure_deep(run_id)

    assert deep_files[0].exists()
    assert not deep_files[1].exists()
