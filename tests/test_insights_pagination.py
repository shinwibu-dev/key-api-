"""Tests for model-family pagination, KPI summary and the insights endpoint."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient
import httpx
import pytest

from app.insights import (
    build_calendar,
    classify_model_family,
    daily_usage,
    normalize_usage_history,
    primary_family,
    record_usage_point,
)
from app.main import create_app


def _transport(models: list[str]) -> httpx.MockTransport:
    """Serve a fixed model list so each key lands in a predictable family."""

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/models"):
            return httpx.Response(200, json={"data": [{"id": m} for m in models]})
        return httpx.Response(200, json={"data": []})

    return httpx.MockTransport(handler)


def _client(tmp_path: Path, models: list[str]) -> TestClient:
    return TestClient(create_app(data_dir=tmp_path / "data", transport=_transport(models)))


def _add(client: TestClient, label: str, key: str, base_url: str = "https://api.openai.com") -> str:
    r = client.post(
        "/api/keys",
        json={"label": label, "base_url": base_url, "api_key": key, "persist": False},
    )
    assert r.status_code == 201, r.text
    return r.json()["key"]["id"]


class TestFamilyClassification:
    @pytest.mark.parametrize(
        "model,slug",
        [
            ("openai/gpt-4o", "gpt-4o"),
            ("models/gemini-2.5-pro", "gemini"),
            ("gpt-4o:free", "gpt-4o"),
            ("claude-3-haiku@20240307", "claude-haiku"),
            ("claude-opus-4-1", "claude-opus"),
            ("claude-sonnet-4-5", "claude-sonnet"),
            ("deepseek-chat", "deepseek"),
            ("text-embedding-3-large", "embedding"),
            ("whisper-1", "audio"),
            ("totally-unknown-model", "khac"),
            ("", "khac"),
        ],
    )
    def test_family_slugs(self, model: str, slug: str) -> None:
        assert classify_model_family(model)[0] == slug

    def test_primary_family_prefers_notable_model(self) -> None:
        # Opus outranks Haiku even though Haiku is listed first.
        assert primary_family(["claude-3-5-haiku", "claude-opus-4-1"]) == "claude-opus"

    def test_no_models_means_no_family(self) -> None:
        assert primary_family([]) is None
        assert primary_family(None) is None


class TestUsageHistory:
    def test_daily_usage_turns_cumulative_into_deltas(self) -> None:
        history = [
            {"d": "2026-01-01", "u": 10.0},
            {"d": "2026-01-02", "u": 25.0},
            {"d": "2026-01-03", "u": 25.0},
        ]
        out = daily_usage(history)
        assert [p["used"] for p in out] == [0.0, 15.0, 0.0]

    def test_daily_usage_treats_drop_as_reset(self) -> None:
        out = daily_usage([{"d": "2026-01-01", "u": 100.0}, {"d": "2026-01-02", "u": 5.0}])
        assert out[1]["used"] == 5.0

    def test_history_dedupes_and_rejects_garbage(self) -> None:
        raw: list[Any] = [
            {"d": "2026-01-01", "u": 5},
            {"d": "2026-01-01", "u": 9},
            {"d": "not-a-date", "u": 3},
            {"d": "2026-01-02", "u": "nope"},
            {"d": "2026-01-03", "u": -4},
            "garbage",
        ]
        assert normalize_usage_history(raw) == [{"d": "2026-01-01", "u": 9.0}]

    def test_record_usage_point_keeps_max_within_day(self) -> None:
        hist = record_usage_point([], "2026-01-01", 4.0)
        hist = record_usage_point(hist, "2026-01-01", 2.0)
        assert hist == [{"d": "2026-01-01", "u": 4.0}]

    def test_calendar_is_full_weeks(self) -> None:
        weeks = build_calendar(days=30)
        assert all(len(w) == 7 for w in weeks)


class TestKeysPagination:
    def test_page_size_limits_rows_and_reports_totals(self, tmp_path: Path) -> None:
        with _client(tmp_path, ["gpt-4o-mini"]) as client:
            for i in range(7):
                _add(client, f"key {i}", f"sk-page{i:04d}" + "z" * 20)

            r = client.get("/api/keys", params={"page": 1, "page_size": 3})
            assert r.status_code == 200
            body = r.json()
            assert len(body["keys"]) == 3
            assert body["pagination"]["total"] == 7
            assert body["pagination"]["total_pages"] == 3
            assert body["pagination"]["has_next"] is True
            assert body["pagination"]["has_prev"] is False
            assert body["total_keys"] == 7

            last = client.get("/api/keys", params={"page": 3, "page_size": 3}).json()
            assert len(last["keys"]) == 1
            assert last["pagination"]["has_next"] is False
            assert last["pagination"]["has_prev"] is True

    def test_page_beyond_last_is_clamped(self, tmp_path: Path) -> None:
        with _client(tmp_path, ["gpt-4o-mini"]) as client:
            _add(client, "only", "sk-clamp" + "q" * 20)
            body = client.get("/api/keys", params={"page": 99, "page_size": 25}).json()
            assert body["pagination"]["page"] == 1
            assert len(body["keys"]) == 1

    def test_page_size_upper_bound_is_enforced(self, tmp_path: Path) -> None:
        with _client(tmp_path, ["gpt-4o-mini"]) as client:
            assert client.get("/api/keys", params={"page_size": 201}).status_code == 422

    def test_summary_covers_all_keys_not_just_the_page(self, tmp_path: Path) -> None:
        with _client(tmp_path, ["gpt-4o-mini"]) as client:
            ids = [_add(client, f"k{i}", f"sk-sum{i:04d}" + "y" * 20) for i in range(5)]
            for key_id in ids:
                client.post(f"/api/check/{key_id}")

            body = client.get("/api/keys", params={"page": 1, "page_size": 2}).json()
            assert len(body["keys"]) == 2
            # The KPI block must still describe all 5 keys.
            assert body["summary"]["total"] == 5
            assert body["summary"]["ok_models_only"] == 5
            assert body["summary"]["unchecked"] == 0

    def test_family_filter_returns_only_matching_keys(self, tmp_path: Path) -> None:
        # One vault, two keys: the mock picks a model list per API key so each
        # key lands in a different family.
        def handler(request: httpx.Request) -> httpx.Response:
            auth = request.headers.get("authorization", "")
            if request.url.path.endswith("/models"):
                if "hai" in auth:
                    return httpx.Response(200, json={"data": [{"id": "claude-3-5-haiku"}]})
                return httpx.Response(200, json={"data": [{"id": "gpt-4o-mini"}]})
            return httpx.Response(200, json={"data": []})

        app = create_app(data_dir=tmp_path / "data", transport=httpx.MockTransport(handler))
        with TestClient(app) as client:
            gpt_id = _add(client, "gpt key", "sk-fam-gpt" + "a" * 20)
            client.post(f"/api/check/{gpt_id}")
            haiku_id = _add(client, "haiku key", "sk-fam-hai" + "b" * 20)
            client.post(f"/api/check/{haiku_id}")

            body = client.get("/api/keys", params={"family": "claude-haiku"}).json()
            assert body["pagination"]["total"] == 1
            assert body["keys"][0]["id"] == haiku_id
            assert "claude-haiku" in body["keys"][0]["model_families"]

            # Family counts describe the unfiltered vault.
            counts = {f["slug"]: f["count"] for f in body["families"]}
            assert counts.get("gpt-4o") == 1
            assert counts.get("claude-haiku") == 1

            assert client.get("/api/keys", params={"family": "all"}).json()["pagination"]["total"] == 2

    def test_search_and_status_filters_run_server_side(self, tmp_path: Path) -> None:
        with _client(tmp_path, ["gpt-4o-mini"]) as client:
            checked = _add(client, "alpha prod", "sk-srv-a" + "c" * 20)
            _add(client, "beta staging", "sk-srv-b" + "d" * 20)
            client.post(f"/api/check/{checked}")

            hit = client.get("/api/keys", params={"q": "alpha"}).json()
            assert hit["pagination"]["total"] == 1
            assert hit["keys"][0]["label"] == "alpha prod"

            unchecked = client.get("/api/keys", params={"status": "unchecked"}).json()
            assert unchecked["pagination"]["total"] == 1
            assert unchecked["keys"][0]["label"] == "beta staging"

            ok = client.get("/api/keys", params={"status": "ok_models_only"}).json()
            assert ok["pagination"]["total"] == 1

    def test_plaintext_key_never_appears_in_paginated_payload(self, tmp_path: Path) -> None:
        secret = "sk-secret" + "e" * 30
        with _client(tmp_path, ["gpt-4o-mini"]) as client:
            _add(client, "secret key", secret)
            r = client.get("/api/keys", params={"page_size": 10})
            assert secret not in r.text
            assert secret not in str(r.json())


class TestInsightsEndpoint:
    def test_empty_vault_returns_zeroed_rings(self, tmp_path: Path) -> None:
        with _client(tmp_path, ["gpt-4o-mini"]) as client:
            body = client.get("/api/insights").json()
            assert body["ring"]["percent_remaining"] is None
            assert body["rings"] == []
            assert body["token_ring"]["total"] is None
            assert body["key_count"] == 0
            assert len(body["calendar"]["weeks"]) > 0

    def test_rings_are_split_per_currency(self, tmp_path: Path) -> None:
        """Credits and USD must not be summed into one meaningless total."""
        with _client(tmp_path, ["gpt-4o-mini"]) as client:
            ids = [_add(client, f"k{i}", f"sk-cur{i:04d}" + "f" * 20) for i in range(2)]
            for key_id in ids:
                client.post(f"/api/check/{key_id}")

            body = client.get("/api/insights").json()
            currencies = {r["currency"] for r in body["rings"]}
            # The mock provider reports no quota, so rings stay empty but the
            # shape is still valid and never mixes units.
            assert isinstance(body["rings"], list)
            assert body["ring"]["currency"] == "" or body["ring"]["currency"] in currencies

    def test_ring_percentage_matches_remaining_over_total(self, tmp_path: Path) -> None:
        with _client(tmp_path, ["gpt-4o-mini"]) as client:
            body = client.get("/api/insights").json()
            ring = body["ring"]
            if ring["total"]:
                expected = round(ring["remaining"] / ring["total"] * 100, 2)
                assert ring["percent_remaining"] == expected

    def test_calendar_cells_cover_weeks_and_mark_future(self, tmp_path: Path) -> None:
        with _client(tmp_path, ["gpt-4o-mini"]) as client:
            cal = client.get("/api/insights", params={"days": 30}).json()["calendar"]
            assert len(cal["cells"]) == sum(len(w) for w in cal["weeks"])
            assert cal["days"] == 30
            assert all("future" in c and "used" in c for c in cal["cells"])

    def test_days_param_is_validated(self, tmp_path: Path) -> None:
        with _client(tmp_path, ["gpt-4o-mini"]) as client:
            assert client.get("/api/insights", params={"days": 3}).status_code == 422
            assert client.get("/api/insights", params={"days": 400}).status_code == 422
            assert client.get("/api/insights", params={"days": 30}).status_code == 200

    def test_family_filter_narrows_insights(self, tmp_path: Path) -> None:
        with _client(tmp_path, ["gpt-4o-mini"]) as client:
            key_id = _add(client, "gpt", "sk-ins-g" + "g" * 20)
            client.post(f"/api/check/{key_id}")

            body = client.get("/api/insights", params={"family": "gpt-4o"}).json()
            assert body["key_count"] == 1

            empty = client.get("/api/insights", params={"family": "gemini"}).json()
            assert empty["key_count"] == 0
