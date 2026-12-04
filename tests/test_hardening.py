"""Regression tests for the hardening fixes (SSRF, label/key swap, batch, vault)."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient
import httpx
import pytest

from app.main import create_app
from app.providers.base import _probe_token_param, pick_lightweight_model
from app.url_utils import assert_url_allowed
from app.vault import VaultManager

SECRET = "sk-" + "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6"


def _transport() -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.endswith("/models"):
            return httpx.Response(200, json={"data": [{"id": "gpt-4o-mini"}]})
        if path.endswith("/chat/completions"):
            return httpx.Response(200, json={"id": "cmpl-1"})
        return httpx.Response(200, json={"data": []})

    return httpx.MockTransport(handler)


def _client(tmp_path: Path) -> TestClient:
    return TestClient(create_app(data_dir=tmp_path / "data", transport=_transport()))


class TestBulkLabelKeyOrder:
    """`label | key` used to be parsed backwards when default_base_url was set."""

    def test_label_key_order_with_default_base_url(self, tmp_path: Path) -> None:
        with _client(tmp_path) as client:
            r = client.post(
                "/api/keys/bulk",
                json={
                    "text": f"alpha-team-prod | {SECRET}",
                    "default_base_url": "https://api.deepseek.com",
                    "persist": True,
                },
            )
            assert r.status_code == 200
            body = r.json()
            assert len(body["added"]) == 1
            rec = body["added"][0]
            assert rec["label"] == "alpha-team-prod"
            assert SECRET not in rec["label"]
            disk = (tmp_path / "data" / "vault.json").read_text(encoding="utf-8")
            assert SECRET not in disk

    def test_label_containing_secret_is_masked_everywhere(self, tmp_path: Path) -> None:
        with _client(tmp_path) as client:
            r = client.post(
                "/api/keys",
                json={
                    "label": f"prod {SECRET}",
                    "base_url": "https://api.openai.com",
                    "api_key": SECRET,
                    "persist": True,
                },
            )
            assert r.status_code == 201
            assert SECRET not in r.json()["key"]["label"]

            disk = (tmp_path / "data" / "vault.json").read_text(encoding="utf-8")
            assert SECRET not in disk
            assert SECRET not in client.get("/api/export/results?format=csv").text
            assert SECRET not in client.get("/api/export/results?format=json").text


class TestSsrfGuard:
    @pytest.mark.parametrize(
        "url",
        [
            "http://169.254.169.254/latest/meta-data",
            "http://localhost:5432",
            "http://127.0.0.1:8787/api/keys",
            "http://[::1]:8080/x",
            "http://10.0.0.5/v1",
            "http://192.168.1.10/v1",
            "http://metadata.google.internal/computeMetadata/v1",
        ],
    )
    def test_internal_targets_are_rejected(self, url: str) -> None:
        with pytest.raises(ValueError, match="Chặn yêu cầu"):
            assert_url_allowed(url)

    def test_public_host_is_allowed(self) -> None:
        assert_url_allowed("https://api.openai.com")

    def test_quick_check_reports_error_not_network_call(self, tmp_path: Path) -> None:
        with _client(tmp_path) as client:
            r = client.post(
                "/api/check/quick",
                json={"base_url": "http://169.254.169.254/latest/meta-data", "api_key": SECRET},
            )
            assert r.status_code == 200
            res = r.json()["result"]
            assert res["status"] == "error"
            assert "Chặn yêu cầu" in res["status_reason"]


class TestBatchEmptyIds:
    """`{"ids": []}` must mean "nothing", not "every key in the vault"."""

    def test_empty_ids_checks_nothing(self, tmp_path: Path) -> None:
        with _client(tmp_path) as client:
            client.post(
                "/api/keys",
                json={
                    "base_url": "https://api.openai.com",
                    "api_key": SECRET,
                    "label": "one",
                    "persist": True,
                },
            )
            r = client.post("/api/check/batch", json={"ids": []})
            assert r.status_code == 200
            body = r.json()
            assert body["results"] == []
            assert body["skipped"] == []

    def test_missing_body_still_means_all(self, tmp_path: Path) -> None:
        with _client(tmp_path) as client:
            client.post(
                "/api/keys",
                json={
                    "base_url": "https://api.openai.com",
                    "api_key": SECRET,
                    "label": "one",
                    "persist": True,
                },
            )
            r = client.post("/api/check/batch")
            assert r.status_code == 200
            assert len(r.json()["results"]) == 1

    def test_null_ids_means_all(self, tmp_path: Path) -> None:
        """The UI sends {"ids": null} for "check everything"."""
        with _client(tmp_path) as client:
            client.post(
                "/api/keys",
                json={
                    "base_url": "https://api.openai.com",
                    "api_key": SECRET,
                    "label": "one",
                    "persist": True,
                },
            )
            r = client.post("/api/check/batch", json={"ids": None})
            assert r.status_code == 200
            assert len(r.json()["results"]) == 1

    def test_oversized_batch_is_rejected_with_hint(self, tmp_path: Path) -> None:
        with _client(tmp_path) as client:
            r = client.post("/api/check/batch", json={"ids": [f"id-{i}" for i in range(201)]})
            assert r.status_code == 400
            assert "200" in r.json()["detail"]


class TestVaultCorruption:
    def test_corrupt_json_is_quarantined_not_fatal(self, tmp_path: Path) -> None:
        data_dir = tmp_path / "data"
        data_dir.mkdir(parents=True)
        (data_dir / "vault.json").write_text('{"records": [ {"id": "a" ', encoding="utf-8")
        vault = VaultManager(data_dir=data_dir)
        assert vault.list_public() == []
        assert vault.last_load_warning or getattr(vault, "_load_warning", None)
        assert list(data_dir.glob("vault.json.corrupt-*"))

    def test_records_dict_is_rejected_with_warning(self, tmp_path: Path) -> None:
        data_dir = tmp_path / "data"
        data_dir.mkdir(parents=True)
        (data_dir / "vault.json").write_text('{"records": {"a": 1}}', encoding="utf-8")
        vault = VaultManager(data_dir=data_dir)
        assert vault.list_public() == []
        warning = vault.last_load_warning or getattr(vault, "_load_warning", "") or ""
        assert "records" in warning

    def test_app_starts_with_corrupt_vault(self, tmp_path: Path) -> None:
        data_dir = tmp_path / "data"
        data_dir.mkdir(parents=True)
        (data_dir / "vault.json").write_text("{not json", encoding="utf-8")
        app = create_app(data_dir=data_dir, transport=_transport())
        with TestClient(app) as client:
            r = client.get("/api/health")
            assert r.status_code == 200
            assert r.json()["load_warning"]


class TestListPayloadSize:
    def test_list_omits_raw_json_but_detail_keeps_it(self, tmp_path: Path) -> None:
        with _client(tmp_path) as client:
            created = client.post(
                "/api/keys",
                json={
                    "base_url": "https://api.openai.com",
                    "api_key": SECRET,
                    "label": "one",
                    "persist": True,
                },
            )
            key_id = created.json()["key"]["id"]
            assert client.post(f"/api/check/{key_id}").status_code == 200

            listed = client.get("/api/keys").json()["keys"]
            traces = listed[0]["last_result"]["traces"]
            assert traces, "expected at least one trace"
            assert all(t["raw_json"] is None for t in traces)

            detail = client.get(f"/api/keys/{key_id}").json()["key"]
            assert any(t["raw_json"] is not None for t in detail["last_result"]["traces"])

            # Explicit opt-in still returns the full payload.
            full = client.get("/api/keys?traces=true").json()["keys"]
            assert any(t["raw_json"] is not None for t in full[0]["last_result"]["traces"])


class TestDnsRebindingGuard:
    def test_testclient_host_is_allowed(self, tmp_path: Path) -> None:
        with _client(tmp_path) as client:
            assert client.get("/api/health").status_code == 200

    def test_foreign_host_header_is_rejected(self, tmp_path: Path) -> None:
        with _client(tmp_path) as client:
            r = client.get("/api/health", headers={"host": "evil.example.com"})
            assert r.status_code == 403


class TestProbeModelSelection:
    @pytest.mark.parametrize(
        "models,expected",
        [
            (["gemini-2.5-pro"], None),
            (["gemini-2.5-pro", "gemini-2.5-flash-lite"], "gemini-2.5-flash-lite"),
            (["claude-opus-4-1", "claude-3-5-haiku"], "claude-3-5-haiku"),
            (["text-embedding-3-large"], None),
            (["text-embedding-3-large", "gpt-4o-mini"], "gpt-4o-mini"),
            (["o3", "gpt-5-mini"], "gpt-5-mini"),
        ],
    )
    def test_prefers_cheap_models_only(self, models: list[str], expected: str | None) -> None:
        assert pick_lightweight_model(models) == expected

    @pytest.mark.parametrize(
        "model,param",
        [
            ("gpt-4o-mini", "max_tokens"),
            ("o3", "max_completion_tokens"),
            ("o1-mini", "max_completion_tokens"),
            ("gpt-5-nano", "max_completion_tokens"),
            ("gemini-2.5-flash", "max_tokens"),
        ],
    )
    def test_token_param_matches_model_family(self, model: str, param: str) -> None:
        assert _probe_token_param(model) == param


class TestBulkPerf:
    def test_bulk_add_writes_once(self, tmp_path: Path) -> None:
        vault = VaultManager(data_dir=tmp_path / "data")
        items = [
            {
                "base_url": "https://api.openai.com",
                "api_key": f"sk-bench{i:04d}" + "x" * 20,
                "label": f"key {i}",
                "persist": True,
            }
            for i in range(50)
        ]
        records, errors = vault.add_keys_bulk(items)
        assert len(records) == 50 and not errors
        # Duplicate detection still works after a bulk insert.
        again, errs = vault.add_keys_bulk(
            [
                {
                    "base_url": "https://api.openai.com",
                    "api_key": "sk-bench0000" + "x" * 20,
                    "persist": True,
                }
            ]
        )
        assert again == [] and "trùng" in errs[0][1].lower()
