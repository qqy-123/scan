from __future__ import annotations

from app import fingerprint as fp


def test_postprocess_excludes_rule_later_in_iteration(monkeypatch):
    rules = [
        {
            "name": "Wrapper",
            "category": "框架",
            "implies": [],
            "excludes": ["Underscore.js"],
        },
        {
            "name": "Underscore.js",
            "category": "JavaScript 库",
            "implies": [],
            "excludes": [],
        },
    ]
    monkeypatch.setattr(fp, "load_rules", lambda: rules)
    hits = [
        {
            "name": "Wrapper",
            "category": "框架",
            "score": fp.CONFIRMED,
            "confidence": "confirmed",
            "evidence": [],
        },
        {
            "name": "Underscore.js",
            "category": "JavaScript 库",
            "score": fp.CONFIRMED,
            "confidence": "confirmed",
            "evidence": [],
        },
    ]

    out = fp.postprocess(hits)

    assert [hit["name"] for hit in out] == ["Wrapper"]
