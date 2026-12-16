from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor

from app import fingerprint as fp
from app import learn


def test_rule_cache_detects_cross_process_file_changes(tmp_path, monkeypatch):
    (tmp_path / "base.json").write_text(
        json.dumps([{"name": "Base", "html": ["base-marker"]}]),
        encoding="utf-8",
    )
    (tmp_path / "._base.json").write_bytes(b"\x00\x05\x16\x07Mac OS X")
    monkeypatch.setattr(fp, "RULES_DIR", tmp_path)
    fp.reload()
    assert [rule["name"] for rule in fp.load_rules()] == ["Base"]

    # Emulate another process adding/editing custom.json without calling
    # fp.reload() in this process.
    (tmp_path / "custom.json").write_text(
        json.dumps([{"name": "Custom", "html": ["custom-marker"]}]),
        encoding="utf-8",
    )
    assert {rule["name"] for rule in fp.load_rules()} == {"Base", "Custom"}

    (tmp_path / "custom.json").write_text(
        json.dumps([{"name": "Custom 2", "html": ["custom-marker-2"]}]),
        encoding="utf-8",
    )
    assert {rule["name"] for rule in fp.load_rules()} == {"Base", "Custom 2"}
    fp.reload()


def test_custom_rule_writes_are_atomic_and_serialized(tmp_path, monkeypatch):
    rules_dir = tmp_path / "rules"
    monkeypatch.setattr(learn, "CUSTOM_RULES", rules_dir / "custom.json")
    monkeypatch.setattr(fp, "RULES_DIR", rules_dir)
    fp.reload()

    rules = [
        {"name": f"Rule {index}", "html": [f"marker-{index}"]}
        for index in range(8)
    ]
    with ThreadPoolExecutor(max_workers=6) as executor:
        list(executor.map(learn.save_custom, rules))

    stored = learn.load_custom()
    assert {rule["name"] for rule in stored} == {
        rule["name"] for rule in rules
    }
    assert list(rules_dir.glob("*.tmp")) == []
    assert {rule["name"] for rule in fp.load_rules()} == {
        rule["name"] for rule in rules
    }
    fp.reload()
