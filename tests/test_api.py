"""Integration tests for FastAPI endpoints in app.main."""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path

from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
import httpx

from app.main import _csv_escape_cell, create_app
from app.vault import VaultManager


def _make_mock_transport(probe_calls: list[str] | None = None) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        host = request.url.host
        path = request.url.path

        if host == "openrouter.ai":
            if path.endswith("/key"):
                return httpx.Response(
                    200,
                    json={"data": {"limit": 25.0, "limit_remaining": 20.0, "usage": 5.0}},
                )
            if path.endswith("/credits"):
                return httpx.Response(200, json={"data": {"total_credits": 25.0, "total_usage": 5.0}})
            if path.endswith("/models"):
                return httpx.Response(200, json={"data": [{"id": "openai/gpt-4o-mini"}]})
            if path.endswith("/chat/completions"):
                if probe_calls is not None:
                    probe_calls.append(str(request.url))
                return httpx.Response(
                    200,
                    json={"id": "cmpl-or"},
                    headers={
                        "x-ratelimit-limit-requests": "200",
                        "x-ratelimit-remaining-requests": "199",
                        "x-ratelimit-limit-tokens": "50000",
                        "x-ratelimit-remaining-tokens": "49999",
                    },
                )

        if host == "api.deepseek.com":
            if path == "/user/balance":
                return httpx.Response(
                    200,
                    json={
                        "is_available": True,
                        "balance_infos": [
                            {
                                "currency": "CNY",
                                "total_balance": "33.5",
                                "granted_balance": "0",
                                "topped_up_balance": "33.5",
                            }
                        ],
                    },
                )
            if path == "/v1/models":
                return httpx.Response(200, json={"data": [{"id": "deepseek-chat"}]})

        if host == "api.anthropic.com":
            if path == "/v1/models":
                return httpx.Response(200, json={"data": [{"id": "claude-3-5-haiku"}]})
            if path == "/v1/messages":
                if probe_calls is not None:
                    probe_calls.append(str(request.url))
                return httpx.Response(
                    200,
                    json={"id": "msg_1"},
                    headers={
                        "anthropic-ratelimit-requests-limit": "50",
                        "anthropic-ratelimit-requests-remaining": "49",
                    },
                )

        if host == "api.xpiki.com":
            if path == "/v1/models":
                return httpx.Response(200, json={"data": [{"id": "gpt-4o-mini"}]})
            if request.method == "POST" and path == "/api/public/key-status":
                return httpx.Response(
                    200,
                    json={
                        "code": 0,
                        "message": "ok",
                        "data": {
                            "enabled": True,
                            "status_flags": {"expired": False},
                            "quota_limit": 500000,
                            "quota_used": 100000,
                            "used_today": 10000,
                            "effective_rpm": 60,
                            "effective_tpm": 100000,
                        },
                    },
                )
            if path == "/api/public/key-status/usage":
                return httpx.Response(200, json={"data": {"overall": {"requests": 12}}})

        if host == "100milionseek.top":
            if path == "/v1/models":
                return httpx.Response(
                    200,
                    json={"data": [{"id": "deepseek-v4.1-flash-free"}]},
                    headers={
                        "x-quota-limit": "1000000",
                        "x-quota-used": "200000",
                        "x-quota-remaining": "800000",
                        "x-quota-reset": "2026-12-05T00:00:00Z",
                        "x-qos": "standard",
                    },
                )

        if host == "custom.example.com":
            if request.method == "POST" and path == "/api/quota":
                return httpx.Response(
                    200,
                    json={"quota": {"remaining": 42.5, "currency": "CREDITS"}},
                )

        return httpx.Response(404, json={"error": "not mocked"})

    return httpx.MockTransport(handler)


class TestStaticAndHealth:
    def test_index_static_and_health(self, tmp_path: Path) -> None:
        app = create_app(data_dir=tmp_path / "data", transport=_make_mock_transport())
        with TestClient(app) as client:
            r_index = client.get("/")
            assert r_index.status_code == 200
            assert "text/html" in r_index.headers["content-type"]

            r_css = client.get("/static/styles.css")
            assert r_css.status_code == 200

            r_js = client.get("/static/app.js")
            assert r_js.status_code == 200

            r_health = client.get("/api/health")
            assert r_health.status_code == 200
            health = r_health.json()
            assert health["ok"] is True
            assert health["total_count"] == 0
            assert health["locked_count"] == 0
            assert health["load_warning"] is None

            # Hardening headers must be present on every response.
            assert r_health.headers["x-content-type-options"] == "nosniff"
            assert "default-src 'self'" in r_health.headers["content-security-policy"]
            assert r_health.headers["cache-control"] == "no-store"


class TestKeyCrudAndBulkImport:
    def test_add_list_delete_and_validation_redaction(self, tmp_path: Path) -> None:
        data_dir = tmp_path / "data"
        secret_ram = "sk-api-ram-secret-111122223333"
        secret_persist = "sk-api-persist-secret-444455556666"
        secret_bad = "sk-api-validation-secret-77778888"

        app = create_app(data_dir=data_dir, transport=_make_mock_transport())
        with TestClient(app) as client:
            r0 = client.get("/api/keys")
            assert r0.status_code == 200
            assert r0.json()["keys"] == []
            assert r0.json()["vault"]["total_count"] == 0

            # Invalid URL -> 400 without leaking key
            r_bad_url = client.post(
                "/api/keys",
                json={"base_url": "ftp://bad.host", "api_key": secret_bad, "persist": False},
            )
            assert r_bad_url.status_code == 400
            assert secret_bad not in r_bad_url.text

            # Blank key -> 400
            r_blank = client.post(
                "/api/keys",
                json={"base_url": "https://api.deepseek.com", "api_key": "   ", "persist": False},
            )
            assert r_blank.status_code == 400

            # 422 validation error redacts api_key
            r_422 = client.post(
                "/api/keys",
                json={"base_url": "https://api.deepseek.com", "api_key": secret_bad, "provider": "invalid_prov"},
            )
            assert r_422.status_code == 422
            assert secret_bad not in r_422.text

            # Add RAM-only key
            r_ram = client.post(
                "/api/keys",
                json={
                    "label": "RAM Key",
                    "base_url": "https://api.deepseek.com/v1/chat/completions",
                    "api_key": secret_ram,
                    "persist": False,
                },
            )
            assert r_ram.status_code == 201
            ram_rec = r_ram.json()["key"]
            assert ram_rec["base_url"] == "https://api.deepseek.com"
            assert ram_rec["persist"] is False
            assert secret_ram not in r_ram.text
            assert not (data_dir / "vault.json").exists()

            # Add persisted key
            r_pers = client.post(
                "/api/keys",
                json={
                    "label": "Persist Key",
                    "base_url": "https://openrouter.ai/api/v1",
                    "api_key": secret_persist,
                    "persist": True,
                },
            )
            assert r_pers.status_code == 201
            pers_rec = r_pers.json()["key"]
            assert pers_rec["persist"] is True
            assert secret_persist not in r_pers.text
            assert (data_dir / "vault.json").exists()

            r_list = client.get("/api/keys")
            assert r_list.status_code == 200
            body = r_list.json()
            assert body["vault"]["total_count"] == 2
            assert body["vault"]["ram_count"] == 1
            assert body["vault"]["persisted_count"] == 1
            assert secret_ram not in r_list.text
            assert secret_persist not in r_list.text

            # Delete key
            r_del = client.delete(f"/api/keys/{ram_rec['id']}")
            assert r_del.status_code == 200
            assert r_del.json() == {"deleted": True, "id": ram_rec["id"]}

            r_del_again = client.delete(f"/api/keys/{ram_rec['id']}")
            assert r_del_again.status_code == 404

    def test_bulk_import_valid_and_skipped_never_exposes_plaintext_keys(self, tmp_path: Path) -> None:
        s1 = "sk-bulk-valid-one-1234567890"
        s2 = "sk-bulk-valid-two-abcdefghij"
        s_bad_url = "sk-bulk-badurl-secret-99998888"
        s_no_url = "sk-bulk-nourl-secret-77776666"

        app = create_app(data_dir=tmp_path / "data", transport=_make_mock_transport())
        bulk_text = "\n".join([
            "# Comment line should be ignored",
            "",
            f"https://api.deepseek.com | {s1} | DeepSeek 1",
            f"https://openrouter.ai/api/v1\t{s2}\tOR 2",
            f"ftp://bad.host | {s_bad_url} | Bad Scheme",
            "https://api.openai.com | ",
            f"{s_no_url} | Missing Default URL",
        ])

        with TestClient(app) as client:
            resp = client.post(
                "/api/keys/bulk",
                json={"text": bulk_text, "default_base_url": "", "persist": False},
            )
            assert resp.status_code == 200
            data = resp.json()
            assert len(data["added"]) == 2
            assert len(data["skipped"]) == 3
            assert all("line" in item and "raw" in item and "reason" in item for item in data["skipped"])

            # Never leak ANY plaintext API key in response body (including skipped.raw!)
            for secret in (s1, s2, s_bad_url, s_no_url):
                assert secret not in resp.text

            # Also verify default_base_url works with `key | label`
            s3 = "sk-bulk-default-url-33334444"
            resp2 = client.post(
                "/api/keys/bulk",
                json={
                    "text": f"{s3} | Default Host Key",
                    "default_base_url": "https://api.deepseek.com",
                    "persist": False,
                },
            )
            assert resp2.status_code == 200
            assert len(resp2.json()["added"]) == 1
            assert resp2.json()["added"][0]["label"] == "Default Host Key"
            assert s3 not in resp2.text


class TestCheckAndProbeEndpoints:
    def test_quick_check_does_not_save_and_single_check_updates_vault(self, tmp_path: Path) -> None:
        secret_quick = "sk-or-quick-secret-1234567890"
        secret_saved = "sk-ds-saved-secret-0987654321"

        app = create_app(data_dir=tmp_path / "data", transport=_make_mock_transport())
        with TestClient(app) as client:
            r_quick = client.post(
                "/api/check/quick",
                json={"base_url": "https://openrouter.ai/api/v1", "api_key": secret_quick},
            )
            assert r_quick.status_code == 200
            q_body = r_quick.json()
            assert q_body["result"]["status"] == "ok_quota"
            assert q_body["result"]["quota"]["remaining"] == 20.0
            assert secret_quick not in r_quick.text
            assert client.get("/api/keys").json()["vault"]["total_count"] == 0

            r_add = client.post(
                "/api/keys",
                json={"label": "DS", "base_url": "https://api.deepseek.com", "api_key": secret_saved},
            )
            key_id = r_add.json()["key"]["id"]

            r_check = client.post(f"/api/check/{key_id}")
            assert r_check.status_code == 200
            c_body = r_check.json()
            assert c_body["result"]["status"] == "ok_quota"
            assert c_body["key"]["last_result"]["quota"]["remaining"] == 33.5
            assert secret_saved not in r_check.text

            assert client.post("/api/check/nonexistent").status_code == 404

    def test_batch_check_and_locked_key_handling(self, tmp_path: Path) -> None:
        data_dir = tmp_path / "data"
        app1 = create_app(data_dir=data_dir, transport=_make_mock_transport())
        with TestClient(app1) as c1:
            r_locked_setup = c1.post(
                "/api/keys",
                json={
                    "label": "Will Lock",
                    "base_url": "https://api.deepseek.com",
                    "api_key": "sk-ds-locked-1234567890",
                    "persist": True,
                },
            )
            locked_id = r_locked_setup.json()["key"]["id"]

        # Corrupt/swap .vault.key so locked_id loads as locked=True.
        (data_dir / ".vault.key").write_bytes(Fernet.generate_key())

        app2 = create_app(data_dir=data_dir, transport=_make_mock_transport())
        with TestClient(app2) as c2:
            r_ok_add = c2.post(
                "/api/keys",
                json={
                    "label": "Unlocked RAM",
                    "base_url": "https://openrouter.ai/api/v1",
                    "api_key": "sk-or-unlocked-1234567890",
                    "persist": False,
                },
            )
            ok_id = r_ok_add.json()["key"]["id"]

            # Direct check on locked key returns 423
            assert c2.post(f"/api/check/{locked_id}").status_code == 423

            # Batch check skips locked + missing, checks unlocked
            r_batch = c2.post(
                "/api/check/batch",
                json={"ids": [ok_id, locked_id, "missing-id"]},
            )
            assert r_batch.status_code == 200
            b_data = r_batch.json()
            assert [item["id"] for item in b_data["results"]] == [ok_id]
            assert b_data["results"][0]["result"]["status"] == "ok_quota"
            skipped_ids = {s["id"]: s for s in b_data["skipped"]}
            assert locked_id in skipped_ids
            assert "missing-id" in skipped_ids

    def test_probe_requires_confirm_spend_and_preserves_quota(self, tmp_path: Path) -> None:
        probe_calls: list[str] = []
        app = create_app(data_dir=tmp_path / "data", transport=_make_mock_transport(probe_calls))

        with TestClient(app) as client:
            # Quick probe without confirm_spend=True -> 400 and NO HTTP call
            r_q_deny = client.post(
                "/api/probe/quick",
                json={
                    "base_url": "https://openrouter.ai/api/v1",
                    "api_key": "sk-or-probe-123456",
                    "confirm_spend": False,
                },
            )
            assert r_q_deny.status_code == 400
            assert probe_calls == []

            # Quick probe with confirm_spend=True -> 200
            r_q_ok = client.post(
                "/api/probe/quick",
                json={
                    "base_url": "https://openrouter.ai/api/v1",
                    "api_key": "sk-or-probe-123456",
                    "confirm_spend": True,
                },
            )
            assert r_q_ok.status_code == 200
            assert r_q_ok.json()["result"]["rate_limits"]["rpm_limit"] == 200
            assert len(probe_calls) == 1

            # Saved key: check first (gets quota), then probe (must preserve quota!)
            r_add = client.post(
                "/api/keys",
                json={
                    "label": "OR Probe",
                    "base_url": "https://openrouter.ai/api/v1",
                    "api_key": "sk-or-saved-probe-654321",
                },
            )
            key_id = r_add.json()["key"]["id"]
            assert client.post(f"/api/check/{key_id}").status_code == 200

            r_p_deny = client.post(f"/api/probe/{key_id}", json={"confirm_spend": False})
            assert r_p_deny.status_code == 400
            assert len(probe_calls) == 1

            r_p_ok = client.post(f"/api/probe/{key_id}", json={"confirm_spend": True})
            assert r_p_ok.status_code == 200
            merged = r_p_ok.json()["result"]
            assert merged["status"] == "ok_quota"
            assert merged["quota"]["remaining"] == 20.0
            assert merged["rate_limits"]["rpm_limit"] == 200
            assert merged["models"] == ["openai/gpt-4o-mini"]
            assert len(probe_calls) == 2


class TestExportAndVaultBackupRestore:
    def test_export_csv_and_json_no_secrets_and_formula_escaped(self, tmp_path: Path) -> None:
        secret = "sk-export-secret-never-leak-123456"
        app = create_app(data_dir=tmp_path / "data", transport=_make_mock_transport())

        with TestClient(app) as client:
            for label in ("=CMD|' /C calc'!A0", "+SUM(1,2)", "-1+1", "@IMPORTXML"):
                r_add = client.post(
                    "/api/keys",
                    json={"label": label, "base_url": "https://api.deepseek.com", "api_key": secret},
                )
                assert r_add.status_code == 201
                key_id = r_add.json()["key"]["id"]
                assert client.post(f"/api/check/{key_id}").status_code == 200

            r_json = client.get("/api/export/results?format=json")
            assert r_json.status_code == 200
            assert "results.json" in r_json.headers["content-disposition"]
            assert secret not in r_json.text
            exported = r_json.json()
            assert len(exported["keys"]) == 4

            r_csv = client.get("/api/export/results?format=csv")
            assert r_csv.status_code == 200
            assert "text/csv" in r_csv.headers["content-type"]
            assert "results.csv" in r_csv.headers["content-disposition"]
            assert secret not in r_csv.text

            rows = list(csv.DictReader(io.StringIO(r_csv.text)))
            assert len(rows) == 4
            labels = [row["label"] for row in rows]
            assert labels == ["'=CMD|' /C calc'!A0", "'+SUM(1,2)", "'-1+1", "'@IMPORTXML"]

        # Also verify control-char and leading-space formula prefixes directly.
        assert _csv_escape_cell("\tmalicious") == "'\tmalicious"
        assert _csv_escape_cell("\rmalicious") == "'\rmalicious"
        assert _csv_escape_cell(" =1+1") == "' =1+1"
        assert _csv_escape_cell("safe_label") == "safe_label"

    def test_backup_and_restore_matching_and_mismatched_fingerprint(self, tmp_path: Path) -> None:
        src_dir = tmp_path / "src_data"
        dst_dir = tmp_path / "dst_data"
        secret = "sk-backup-api-secret-99887766"

        src_app = create_app(data_dir=src_dir, transport=_make_mock_transport())
        with TestClient(src_app) as src_client:
            r_add = src_client.post(
                "/api/keys",
                json={
                    "label": "Persisted OR",
                    "base_url": "https://openrouter.ai/api/v1",
                    "api_key": secret,
                    "persist": True,
                },
            )
            key_id = r_add.json()["key"]["id"]
            vault_key_text = (src_dir / ".vault.key").read_text(encoding="utf-8").strip()

            r_backup = src_client.get("/api/vault/backup")
            assert r_backup.status_code == 200
            assert "vault-backup.json" in r_backup.headers["content-disposition"]
            assert secret not in r_backup.text
            assert vault_key_text not in r_backup.text
            backup_json = r_backup.json()

            # Delete key then restore into same vault (matching key_fingerprint)
            assert src_client.delete(f"/api/keys/{key_id}").status_code == 200
            r_restore_match = src_client.post(
                "/api/vault/restore",
                json={"backup": backup_json, "mode": "merge"},
            )
            assert r_restore_match.status_code == 200
            assert r_restore_match.json()["imported_count"] == 1
            assert r_restore_match.json()["locked_count"] == 0
            assert r_restore_match.json()["warning"] == ""
            assert src_client.post(f"/api/check/{key_id}").status_code == 200

        # Restore into a different vault -> mismatched fingerprint -> locked=True, 423 on check
        dst_app = create_app(data_dir=dst_dir, transport=_make_mock_transport())
        with TestClient(dst_app) as dst_client:
            dst_client.post(
                "/api/keys",
                json={
                    "label": "Local Key",
                    "base_url": "https://api.deepseek.com",
                    "api_key": "sk-local-dst-secret-112233",
                    "persist": True,
                },
            )
            r_restore_mismatch = dst_client.post(
                "/api/vault/restore",
                json={"backup": backup_json, "mode": "merge"},
            )
            assert r_restore_mismatch.status_code == 200
            summary = r_restore_mismatch.json()
            assert summary["imported_count"] == 1
            assert summary["locked_count"] == 1
            assert summary["warning"]
            assert dst_client.post(f"/api/check/{key_id}").status_code == 423


class TestRound2ProvidersAndCustomHttpMethod:
    def test_quick_check_xpiki_milionseek_and_custom_post(self, tmp_path: Path) -> None:
        xpiki_secret = "sk-xpiki-api-quick-1234567890"
        milion_secret = "sk-milion-api-quick-1234567890"
        custom_secret = "sk-custom-post-quick-1234567890"

        app = create_app(data_dir=tmp_path / "data", transport=_make_mock_transport())
        with TestClient(app) as client:
            r_xpiki = client.post(
                "/api/check/quick",
                json={"base_url": "https://api.xpiki.com", "api_key": xpiki_secret, "provider": "auto"},
            )
            assert r_xpiki.status_code == 200
            xpiki_res = r_xpiki.json()["result"]
            assert xpiki_res["detected_provider"] == "xpiki"
            assert xpiki_res["status"] == "ok_quota"
            assert xpiki_res["quota"]["currency"] == "credits"
            assert xpiki_res["quota"]["remaining"] == 40.0
            assert xpiki_secret not in r_xpiki.text

            r_milion = client.post(
                "/api/check/quick",
                json={"base_url": "https://100milionseek.top/v1", "api_key": milion_secret, "provider": "auto"},
            )
            assert r_milion.status_code == 200
            milion_res = r_milion.json()["result"]
            assert milion_res["detected_provider"] == "milionseek"
            assert milion_res["status"] == "ok_quota"
            assert milion_res["quota"]["currency"] == "tokens"
            assert milion_res["quota"]["remaining"] == 800000.0
            assert milion_secret not in r_milion.text

            r_custom = client.post(
                "/api/check/quick",
                json={
                    "base_url": "https://custom.example.com",
                    "api_key": custom_secret,
                    "provider": "custom",
                    "custom_config": {
                        "quota_url": "https://custom.example.com/api/quota",
                        "http_method": "POST",
                        "auth_mode": "bearer",
                        "remaining_path": "quota.remaining",
                        "currency_path": "quota.currency",
                    },
                },
            )
            assert r_custom.status_code == 200
            custom_res = r_custom.json()["result"]
            assert custom_res["detected_provider"] == "custom"
            assert custom_res["status"] == "ok_quota"
            assert custom_res["quota"]["remaining"] == 42.5
            assert custom_res["quota"]["currency"] == "CREDITS"
            assert custom_res["traces"][0]["method"] == "POST"
            assert custom_secret not in r_custom.text

    def test_persisted_custom_post_reload_and_legacy_custom_defaults_to_get(self, tmp_path: Path) -> None:
        data_dir = tmp_path / "data"
        post_secret = "sk-custom-persist-post-123456"

        app1 = create_app(data_dir=data_dir, transport=_make_mock_transport())
        with TestClient(app1) as c1:
            r_add = c1.post(
                "/api/keys",
                json={
                    "label": "Custom POST Key",
                    "base_url": "https://custom.example.com",
                    "api_key": post_secret,
                    "provider": "custom",
                    "persist": True,
                    "custom_config": {
                        "quota_url": "https://custom.example.com/api/quota",
                        "http_method": "POST",
                        "auth_mode": "bearer",
                        "remaining_path": "quota.remaining",
                        "currency_path": "quota.currency",
                    },
                },
            )
            assert r_add.status_code == 201
            post_key_id = r_add.json()["key"]["id"]
            assert r_add.json()["key"]["custom_config"]["http_method"] == "POST"

        # Inject a legacy persisted record without http_method in custom_config.
        vault_path = data_dir / "vault.json"
        key_bytes = (data_dir / ".vault.key").read_bytes().strip()
        legacy_secret = "sk-legacy-custom-secret-654321"
        legacy_enc = Fernet(key_bytes).encrypt(legacy_secret.encode("utf-8")).decode("utf-8")
        vault_payload = json.loads(vault_path.read_text(encoding="utf-8"))
        vault_payload["records"].append({
            "id": "legacy000001",
            "label": "Legacy Custom",
            "base_url": "https://legacy.example.com",
            "provider": "custom",
            "masked_key": "sk-leg...4321",
            "api_key_enc": legacy_enc,
            "custom_config": {
                "quota_url": "https://legacy.example.com/quota",
                "auth_mode": "bearer",
                "auth_name": "Authorization",
                "total_path": "",
                "used_path": "",
                "remaining_path": "remaining",
                "currency_path": "",
                "unit_divisor": 1.0,
            },
            "created_at": "2026-12-01T00:00:00+00:00",
            "last_result": None,
        })
        vault_path.write_text(json.dumps(vault_payload, ensure_ascii=False, indent=2), encoding="utf-8")

        app2 = create_app(data_dir=data_dir, transport=_make_mock_transport())
        with TestClient(app2) as c2:
            r_keys = c2.get("/api/keys")
            assert r_keys.status_code == 200
            by_id = {rec["id"]: rec for rec in r_keys.json()["keys"]}

            assert by_id[post_key_id]["locked"] is False
            assert by_id[post_key_id]["custom_config"]["http_method"] == "POST"

            assert by_id["legacy000001"]["locked"] is False
            assert by_id["legacy000001"]["custom_config"]["http_method"] == "GET"
            assert VaultManager(data_dir=data_dir).get_secret("legacy000001") == legacy_secret

            r_check_post = c2.post(f"/api/check/{post_key_id}")
            assert r_check_post.status_code == 200
            assert r_check_post.json()["result"]["status"] == "ok_quota"
            assert r_check_post.json()["result"]["traces"][0]["method"] == "POST"
            assert post_secret not in r_check_post.text
