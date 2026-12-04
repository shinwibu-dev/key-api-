"""Unit tests for app.providers and app.engine using httpx.MockTransport."""

from __future__ import annotations

import asyncio
from datetime import date, timedelta
import json
from typing import Any

import httpx
import pytest

from app.engine import CheckEngine
from app.models import CustomEndpointConfig, ProviderType
from app.providers import detect_provider, get_provider


def _run(coro: Any) -> Any:
    return asyncio.run(coro)


class TestProviderRegistry:
    @pytest.mark.parametrize(
        ("url", "expected"),
        [
            ("https://openrouter.ai/api/v1", ProviderType.openrouter),
            ("https://api.openrouter.ai/v1", ProviderType.openrouter),
            ("https://api.deepseek.com", ProviderType.deepseek),
            ("https://api.deepseek.com/v1", ProviderType.deepseek),
            ("https://api.siliconflow.cn/v1", ProviderType.siliconflow),
            ("https://api.siliconflow.com/v1", ProviderType.siliconflow),
            ("https://api.moonshot.cn/v1", ProviderType.moonshot),
            ("https://api.moonshot.ai/v1", ProviderType.moonshot),
            ("https://api.anthropic.com", ProviderType.anthropic),
            ("https://generativelanguage.googleapis.com/v1beta", ProviderType.gemini),
            ("https://api.xpiki.com", ProviderType.xpiki),
            ("https://sub.xpiki.com/v1", ProviderType.xpiki),
            ("https://100milionseek.top/v1", ProviderType.milionseek),
            ("https://sub.100milionseek.top", ProviderType.milionseek),
            ("https://api.openai.com/v1", ProviderType.openai_compat),
            ("https://api.groq.com/openai/v1", ProviderType.openai_compat),
            ("http://127.0.0.1:3000/proxy/v1", ProviderType.openai_compat),
            ("", ProviderType.openai_compat),
        ],
    )
    def test_detect_provider(self, url: str, expected: ProviderType) -> None:
        assert detect_provider(url) == expected

    def test_get_provider(self) -> None:
        with pytest.raises(ValueError):
            get_provider(ProviderType.auto)
        assert get_provider(ProviderType.openrouter).provider_name == "openrouter"
        assert get_provider("deepseek").provider_name == "deepseek"
        assert get_provider(ProviderType.xpiki).provider_name == "xpiki"
        assert get_provider("milionseek").provider_name == "milionseek"


class TestOpenAICompatProvider:
    def test_one_api_usage_token_with_subpath_and_rate_limits(self) -> None:
        secret = "sk-oneapi-secret-token-123456"
        seen: list[tuple[str, str, str | None]] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen.append((request.method, str(request.url), request.headers.get("authorization")))
            if request.url.path == "/proxy/v1/models":
                return httpx.Response(
                    200,
                    json={"data": [{"id": "gpt-4o-mini"}, {"id": "gpt-4o"}]},
                    headers={
                        "x-ratelimit-limit-requests": "60",
                        "x-ratelimit-remaining-requests": "59",
                    },
                )
            if request.url.path == "/proxy/api/usage/token":
                return httpx.Response(
                    200,
                    json={
                        "code": True,
                        "data": {
                            "unlimited_quota": False,
                            "total_granted": 5000000,
                            "total_used": 1250000,
                            "total_available": 3750000,
                            "expires_at": 1800000000,
                        },
                    },
                )
            raise AssertionError(f"Unexpected path: {request.url}")

        engine = CheckEngine(transport=httpx.MockTransport(handler))
        res = _run(engine.check_one("https://oneapi.example.com/proxy/v1/chat/completions", secret))

        assert res.status == "ok_quota"
        assert res.detected_provider == "openai_compat"
        assert res.normalized_base_url == "https://oneapi.example.com/proxy"
        assert res.quota is not None
        assert res.quota.currency == "USD*"
        assert res.quota.total == pytest.approx(10.0)
        assert res.quota.used == pytest.approx(2.5)
        assert res.quota.remaining == pytest.approx(7.5)
        assert res.quota.unlimited is False
        assert res.quota.expires_at is not None
        assert "5000000" in res.quota.unit_note
        assert "÷500,000 USD est." in res.quota.unit_note
        assert res.rate_limits is not None
        assert res.rate_limits.rpm_limit == 60
        assert res.rate_limits.rpm_remaining == 59
        assert res.models == ["gpt-4o-mini", "gpt-4o"]
        assert res.model_count == 2
        # Never probe /chat/completions during regular check.
        assert all("/chat/completions" not in url for _, url, _ in seen)
        assert all(auth == f"Bearer {secret}" for _, _, auth in seen)
        assert secret not in res.model_dump_json()

    def test_one_api_unlimited_quota(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/v1/models":
                return httpx.Response(200, json={"data": [{"id": "gpt-4o"}]})
            if request.url.path == "/api/usage/token":
                return httpx.Response(
                    200,
                    json={
                        "data": {
                            "unlimited_quota": True,
                            "total_granted": 0,
                            "total_used": 250000,
                            "total_available": 0,
                            "expires_at": 0,
                        }
                    },
                )
            return httpx.Response(404)

        engine = CheckEngine(transport=httpx.MockTransport(handler))
        res = _run(engine.check_one("https://proxy.example.com", "sk-unlim-secret-123456"))

        assert res.status == "ok_quota"
        assert res.quota is not None
        assert res.quota.unlimited is True
        assert res.quota.total is None
        assert res.quota.remaining is None
        assert res.quota.used == pytest.approx(0.5)
        assert res.quota.currency == "USD*"
        assert res.quota.expires_at is None

    def test_billing_90d_fallback(self) -> None:
        usage_params: dict[str, str] = {}

        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/v1/models":
                return httpx.Response(200, json={"data": [{"id": "gpt-3.5-turbo"}]})
            if request.url.path == "/api/usage/token":
                return httpx.Response(404, json={"error": "not found"})
            if request.url.path == "/v1/dashboard/billing/subscription":
                return httpx.Response(
                    200,
                    json={"hard_limit_usd": 120.0, "access_until": 1800000000},
                )
            if request.url.path == "/v1/dashboard/billing/usage":
                usage_params.update(dict(request.url.params))
                return httpx.Response(200, json={"total_usage": 2550})
            raise AssertionError(f"Unexpected path: {request.url}")

        engine = CheckEngine(transport=httpx.MockTransport(handler))
        res = _run(engine.check_one("https://api.openai.com/v1", "sk-billing-secret-123456"))

        assert res.status == "ok_quota"
        assert res.quota is not None
        assert res.quota.currency == "USD"
        assert res.quota.total == pytest.approx(120.0)
        assert res.quota.used == pytest.approx(25.5)
        assert res.quota.remaining == pytest.approx(94.5)
        assert "start_date" in usage_params and "end_date" in usage_params
        start_d = date.fromisoformat(usage_params["start_date"])
        end_d = date.fromisoformat(usage_params["end_date"])
        assert (end_d - start_d) == timedelta(days=91)

    def test_ok_models_only_when_billing_404(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/openai/v1/models":
                return httpx.Response(200, json={"data": [{"id": "llama-3.1-8b-instant"}]})
            return httpx.Response(404, json={"error": {"message": "Not Found"}})

        engine = CheckEngine(transport=httpx.MockTransport(handler))
        res = _run(engine.check_one("https://api.groq.com/openai/v1", "gsk_models_only_123456"))

        assert res.status == "ok_models_only"
        assert res.quota is None
        assert res.models == ["llama-3.1-8b-instant"]
        assert res.model_count == 1
        assert "không đọc được quota" in res.status_reason

    def test_header_quota_fallback_when_usage_and_billing_404(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/v1/models":
                return httpx.Response(
                    200,
                    json={"data": [{"id": "gpt-4o-mini"}]},
                    headers={
                        "x-quota-limit": "200000",
                        "x-quota-used": "50000",
                        "x-quota-remaining": "150000",
                        "x-quota-reset": "2026-12-05T00:00:00Z",
                        "x-qos": "tier1",
                    },
                )
            return httpx.Response(404, json={"error": "not found"})

        engine = CheckEngine(transport=httpx.MockTransport(handler))
        res = _run(engine.check_one("https://header-quota.example.com/v1", "sk-hdr-quota-123456"))

        assert res.status == "ok_quota"
        assert res.detected_provider == "openai_compat"
        assert res.quota is not None
        assert res.quota.currency == "tokens"
        assert res.quota.total == pytest.approx(200000.0)
        assert res.quota.used == pytest.approx(50000.0)
        assert res.quota.remaining == pytest.approx(150000.0)
        assert res.quota.expires_at == "2026-12-05T00:00:00Z"
        assert "x-qos=tier1" in res.quota.unit_note
        assert res.models == ["gpt-4o-mini"]

    @pytest.mark.parametrize(
        ("http_code", "expected_status"),
        [
            (401, "unauthorized"),
            (403, "forbidden"),
        ],
    )
    def test_401_and_403_status_mapping(self, http_code: int, expected_status: str) -> None:
        secret = "sk-bad-auth-secret-999999"

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(http_code, json={"error": {"message": f"Rejected token {secret}"}})

        engine = CheckEngine(transport=httpx.MockTransport(handler))
        res = _run(engine.check_one("https://api.openai.com/v1", secret))

        assert res.status == expected_status
        assert secret not in res.model_dump_json()

    def test_timeout_handled_cleanly(self) -> None:
        secret = "sk-timeout-secret-123456"

        def handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ReadTimeout(f"Read timed out for {secret}", request=request)

        engine = CheckEngine(transport=httpx.MockTransport(handler))
        res = _run(engine.check_one("https://api.openai.com/v1", secret))

        assert res.status == "error"
        assert len(res.traces) == 1
        assert res.traces[0].http_status is None
        assert secret not in res.model_dump_json()

    def test_opt_in_probe_rate_limits(self) -> None:
        secret = "sk-probe-openai-123456"
        post_bodies: list[dict[str, Any]] = []

        def handler(request: httpx.Request) -> httpx.Response:
            if request.method == "GET" and request.url.path == "/v1/models":
                return httpx.Response(
                    200,
                    json={"data": [{"id": "text-embedding-3-small"}, {"id": "gpt-4o"}, {"id": "gpt-4o-mini"}]},
                )
            if request.method == "POST" and request.url.path == "/v1/chat/completions":
                post_bodies.append(json.loads(request.content.decode("utf-8")))
                return httpx.Response(
                    200,
                    json={"id": "chatcmpl-1", "choices": [{"message": {"content": "hi"}}]},
                    headers={
                        "x-ratelimit-limit-requests": "500",
                        "x-ratelimit-remaining-requests": "499",
                        "x-ratelimit-limit-tokens": "30000",
                        "x-ratelimit-remaining-tokens": "29990",
                        "x-ratelimit-reset-requests": "120ms",
                        "x-ratelimit-reset-tokens": "20ms",
                    },
                )
            raise AssertionError(f"Unexpected request: {request.method} {request.url}")

        engine = CheckEngine(transport=httpx.MockTransport(handler))
        res = _run(engine.probe_rate_limits("https://api.openai.com/v1", secret))

        assert len(post_bodies) == 1
        assert post_bodies[0]["model"] == "gpt-4o-mini"
        assert post_bodies[0]["max_tokens"] == 1
        assert res.status == "ok_models_only"
        assert res.rate_limits is not None
        assert res.rate_limits.rpm_limit == 500
        assert res.rate_limits.rpm_remaining == 499
        assert res.rate_limits.tpm_limit == 30000
        assert res.rate_limits.tpm_remaining == 29990
        assert res.rate_limits.reset_requests == "120ms"
        assert res.rate_limits.reset_tokens == "20ms"


class TestOpenRouterProvider:
    def test_key_limit_and_credits_and_models(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/api/v1/key":
                return httpx.Response(
                    200,
                    json={
                        "data": {
                            "limit": 50.0,
                            "limit_remaining": 35.5,
                            "usage": 14.5,
                            "is_free_tier": False,
                            "rate_limit": {"requests": 200, "interval": "10s"},
                        }
                    },
                )
            if request.url.path == "/api/v1/credits":
                return httpx.Response(200, json={"data": {"total_credits": 100.0, "total_usage": 25.0}})
            if request.url.path == "/api/v1/models":
                return httpx.Response(200, json={"data": [{"id": "openai/gpt-4o-mini"}]})
            raise AssertionError(f"Unexpected path: {request.url}")

        engine = CheckEngine(transport=httpx.MockTransport(handler))
        res = _run(engine.check_one("https://openrouter.ai/api/v1", "sk-or-v1-secret-123456"))

        assert res.status == "ok_quota"
        assert res.detected_provider == "openrouter"
        assert res.quota is not None
        assert res.quota.total == pytest.approx(50.0)
        assert res.quota.remaining == pytest.approx(35.5)
        assert res.quota.used == pytest.approx(14.5)
        assert res.quota.currency == "USD"
        assert "Account credits" in res.quota.unit_note
        assert res.models == ["openai/gpt-4o-mini"]

    def test_auth_key_fallback_when_key_limit_null_uses_credits(self) -> None:
        paths: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            paths.append(request.url.path)
            if request.url.path == "/api/v1/key":
                return httpx.Response(404)
            if request.url.path == "/api/v1/auth/key":
                return httpx.Response(
                    200,
                    json={"data": {"limit": None, "limit_remaining": None, "usage": 1.25, "is_free_tier": True}},
                )
            if request.url.path == "/api/v1/credits":
                return httpx.Response(200, json={"data": {"total_credits": 20.0, "total_usage": 5.0}})
            if request.url.path == "/api/v1/models":
                return httpx.Response(200, json={"data": [{"id": "meta-llama/llama-3.1-8b-instruct"}]})
            raise AssertionError(f"Unexpected path: {request.url}")

        engine = CheckEngine(transport=httpx.MockTransport(handler))
        res = _run(engine.check_one("https://openrouter.ai/api/v1", "sk-or-v1-fallback-123456"))

        assert "/api/v1/key" in paths
        assert "/api/v1/auth/key" in paths
        assert res.status == "ok_quota"
        assert res.quota is not None
        assert res.quota.total == pytest.approx(20.0)
        assert res.quota.used == pytest.approx(5.0)
        assert res.quota.remaining == pytest.approx(15.0)
        assert "is_free_tier=true" in res.quota.unit_note


class TestDeepSeekSiliconFlowMoonshot:
    def test_deepseek_balance_and_models_fallback(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/user/balance":
                return httpx.Response(
                    200,
                    json={
                        "is_available": True,
                        "balance_infos": [
                            {
                                "currency": "CNY",
                                "total_balance": "42.50",
                                "granted_balance": "10.00",
                                "topped_up_balance": "32.50",
                            }
                        ],
                    },
                )
            if request.url.path == "/v1/models":
                return httpx.Response(404)
            if request.url.path == "/models":
                return httpx.Response(200, json={"data": [{"id": "deepseek-chat"}, {"id": "deepseek-reasoner"}]})
            raise AssertionError(f"Unexpected path: {request.url}")

        engine = CheckEngine(transport=httpx.MockTransport(handler))
        res = _run(engine.check_one("https://api.deepseek.com", "sk-deepseek-secret-123456"))

        assert res.status == "ok_quota"
        assert res.detected_provider == "deepseek"
        assert res.quota is not None
        assert res.quota.total is None
        assert res.quota.used is None
        assert res.quota.remaining == pytest.approx(42.5)
        assert res.quota.currency == "CNY"
        assert "granted_balance=10.00" in res.quota.unit_note
        assert "topped_up_balance=32.50" in res.quota.unit_note
        assert res.models == ["deepseek-chat", "deepseek-reasoner"]

    def test_siliconflow_user_info(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/v1/user/info":
                return httpx.Response(
                    200,
                    json={
                        "status": True,
                        "data": {
                            "totalBalance": "88.8",
                            "balance": "50.0",
                            "chargeBalance": "38.8",
                            "status": "normal",
                        },
                    },
                )
            if request.url.path == "/v1/models":
                return httpx.Response(200, json={"data": [{"id": "Qwen/Qwen2.5-7B-Instruct"}]})
            raise AssertionError(f"Unexpected path: {request.url}")

        engine = CheckEngine(transport=httpx.MockTransport(handler))
        res = _run(engine.check_one("https://api.siliconflow.cn/v1", "sk-sf-secret-123456"))

        assert res.status == "ok_quota"
        assert res.detected_provider == "siliconflow"
        assert res.quota is not None
        assert res.quota.total is None
        assert res.quota.used is None
        assert res.quota.remaining == pytest.approx(88.8)
        assert res.quota.currency == "CNY"
        assert "balance=50.0" in res.quota.unit_note
        assert "chargeBalance=38.8" in res.quota.unit_note

    def test_moonshot_balance(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/v1/users/me/balance":
                return httpx.Response(
                    200,
                    json={
                        "status": True,
                        "data": {
                            "available_balance": 19.75,
                            "voucher_balance": 5.0,
                            "cash_balance": 14.75,
                        },
                    },
                )
            if request.url.path == "/v1/models":
                return httpx.Response(200, json={"data": [{"id": "moonshot-v1-8k"}]})
            raise AssertionError(f"Unexpected path: {request.url}")

        engine = CheckEngine(transport=httpx.MockTransport(handler))
        res = _run(engine.check_one("https://api.moonshot.cn/v1", "sk-moonshot-secret-123456"))

        assert res.status == "ok_quota"
        assert res.detected_provider == "moonshot"
        assert res.quota is not None
        assert res.quota.total is None
        assert res.quota.used is None
        assert res.quota.remaining == pytest.approx(19.75)
        assert res.quota.currency == "CNY"
        assert "voucher_balance=5.0" in res.quota.unit_note
        assert "cash_balance=14.75" in res.quota.unit_note


class TestAnthropicAndGemini:
    def test_anthropic_check_and_probe(self) -> None:
        secret = "sk-ant-api03-secret-123456"
        seen_requests: list[httpx.Request] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen_requests.append(request)
            assert request.headers.get("x-api-key") == secret
            assert request.headers.get("anthropic-version") == "2023-06-01"
            assert "authorization" not in request.headers

            if request.method == "GET" and request.url.path == "/v1/models":
                return httpx.Response(
                    200,
                    json={"data": [{"id": "claude-3-7-sonnet"}, {"id": "claude-3-5-haiku"}]},
                )
            if request.method == "POST" and request.url.path == "/v1/messages":
                body = json.loads(request.content.decode("utf-8"))
                assert body["model"] == "claude-3-5-haiku"
                assert body["max_tokens"] == 1
                return httpx.Response(
                    200,
                    json={"id": "msg_1"},
                    headers={
                        "anthropic-ratelimit-requests-limit": "100",
                        "anthropic-ratelimit-requests-remaining": "99",
                        "anthropic-ratelimit-requests-reset": "2026-12-04T12:01:00Z",
                        "anthropic-ratelimit-tokens-limit": "40000",
                        "anthropic-ratelimit-tokens-remaining": "39995",
                        "anthropic-ratelimit-tokens-reset": "2026-12-04T12:01:00Z",
                    },
                )
            raise AssertionError(f"Unexpected Anthropic request: {request.method} {request.url}")

        engine = CheckEngine(transport=httpx.MockTransport(handler))
        res = _run(engine.check_one("https://api.anthropic.com", secret))
        assert res.status == "ok_models_only"
        assert res.detected_provider == "anthropic"
        assert res.quota is None
        assert res.models == ["claude-3-7-sonnet", "claude-3-5-haiku"]
        assert len(seen_requests) == 1  # Never posts /v1/messages during normal check

        probe_res = _run(engine.probe_rate_limits("https://api.anthropic.com", secret))
        assert probe_res.status == "ok_models_only"
        assert probe_res.rate_limits is not None
        assert probe_res.rate_limits.rpm_limit == 100
        assert probe_res.rate_limits.rpm_remaining == 99
        assert probe_res.rate_limits.tpm_limit == 40000
        assert probe_res.rate_limits.tpm_remaining == 39995
        assert probe_res.rate_limits.reset_requests == "2026-12-04T12:01:00Z"

    def test_gemini_uses_header_never_query_and_probes_generatable_model(self) -> None:
        secret = "AIzaSyGeminiHeaderOnlySecret1234"
        seen_urls: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen_urls.append(str(request.url))
            assert request.headers.get("x-goog-api-key") == secret
            assert "key=" not in str(request.url)
            assert secret not in str(request.url)

            if request.method == "GET" and request.url.path == "/v1beta/models":
                return httpx.Response(
                    200,
                    json={
                        "models": [
                            {
                                "name": "models/text-embedding-004",
                                "supportedGenerationMethods": ["embedContent"],
                            },
                            {
                                "name": "models/gemini-2.0-flash",
                                "supportedGenerationMethods": ["generateContent"],
                            },
                        ]
                    },
                )
            if request.method == "POST" and request.url.path == "/v1beta/models/gemini-2.0-flash:generateContent":
                body = json.loads(request.content.decode("utf-8"))
                assert body["generationConfig"]["maxOutputTokens"] == 1
                return httpx.Response(200, json={"candidates": []})
            raise AssertionError(f"Unexpected Gemini request: {request.method} {request.url}")

        engine = CheckEngine(transport=httpx.MockTransport(handler))
        res = _run(engine.check_one("https://generativelanguage.googleapis.com", secret))
        assert res.status == "ok_models_only"
        assert res.detected_provider == "gemini"
        assert res.models == ["text-embedding-004", "gemini-2.0-flash"]
        assert secret not in res.model_dump_json()

        probe_res = _run(engine.probe_rate_limits("https://generativelanguage.googleapis.com", secret))
        assert probe_res.status == "ok_models_only"
        assert any(":generateContent" in u for u in seen_urls)

    def test_gemini_invalid_api_key_400_maps_to_unauthorized(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                400,
                json={
                    "error": {
                        "code": 400,
                        "message": "API key not valid. Please pass a valid API key.",
                        "details": [{"reason": "API_KEY_INVALID"}],
                    }
                },
            )

        engine = CheckEngine(transport=httpx.MockTransport(handler))
        res = _run(engine.check_one("https://generativelanguage.googleapis.com", "AIzaSyInvalidKey0000"))
        assert res.status == "unauthorized"


class TestCustomProvider:
    @pytest.mark.parametrize(
        ("auth_mode", "auth_name", "expected_header", "expected_value"),
        [
            ("bearer", "Authorization", "authorization", "Bearer sk-custom-secret-123456"),
            ("header", "X-Custom-Token", "x-custom-token", "sk-custom-secret-123456"),
            ("x-api-key", "Authorization", "x-api-key", "sk-custom-secret-123456"),
        ],
    )
    def test_custom_header_auth_modes_and_divisor(
        self,
        auth_mode: str,
        auth_name: str,
        expected_header: str,
        expected_value: str,
    ) -> None:
        secret = "sk-custom-secret-123456"

        def handler(request: httpx.Request) -> httpx.Response:
            assert request.headers.get(expected_header) == expected_value
            return httpx.Response(
                200,
                json={
                    "data": {
                        "wallets": [
                            {
                                "limit": 50000,
                                "used": 12500,
                                "left": 37500,
                                "currency": "USD",
                            }
                        ]
                    }
                },
            )

        cfg = CustomEndpointConfig(
            quota_url="https://custom.example.com/api/balance",
            auth_mode=auth_mode,  # type: ignore[arg-type]
            auth_name=auth_name,
            total_path="data.wallets.0.limit",
            used_path="data.wallets.0.used",
            remaining_path="data.wallets.0.left",
            currency_path="data.wallets.0.currency",
            unit_divisor=1000.0,
        )
        engine = CheckEngine(transport=httpx.MockTransport(handler))
        res = _run(engine.check_one("https://custom.example.com", secret, ProviderType.auto, cfg))

        assert res.status == "ok_quota"
        assert res.detected_provider == "custom"
        assert res.quota is not None
        assert res.quota.total == pytest.approx(50.0)
        assert res.quota.used == pytest.approx(12.5)
        assert res.quota.remaining == pytest.approx(37.5)
        assert res.quota.currency == "USD"
        assert "÷1000" in res.quota.unit_note
        assert res.traces[0].raw_json is not None

    def test_custom_query_auth_masks_secret_in_traces(self) -> None:
        secret = "sk-query-secret-token-998877"
        seen_param: list[str | None] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen_param.append(request.url.params.get("api_token"))
            return httpx.Response(
                200,
                json={"echo_url": str(request.url), "balance": {"remaining": 15.5, "unit": "USD"}},
            )

        cfg = CustomEndpointConfig(
            quota_url="https://custom.example.com/quota",
            auth_mode="query",
            auth_name="api_token",
            remaining_path="balance.remaining",
            currency_path="balance.unit",
            unit_divisor=1.0,
        )
        engine = CheckEngine(transport=httpx.MockTransport(handler))
        res = _run(engine.check_one("https://custom.example.com", secret, ProviderType.custom, cfg))

        assert seen_param == [secret]
        assert res.status == "ok_quota"
        assert res.quota is not None and res.quota.remaining == pytest.approx(15.5)
        assert secret not in res.traces[0].url
        assert "api_token=" in res.traces[0].url
        assert secret not in res.model_dump_json()

    def test_custom_without_config_returns_error(self) -> None:
        engine = CheckEngine(transport=httpx.MockTransport(lambda req: httpx.Response(200)))
        res = _run(engine.check_one("https://custom.example.com", "sk-abc123456", ProviderType.custom, None))
        assert res.status == "error"

    def test_custom_post_http_method(self) -> None:
        secret = "sk-custom-post-secret-123456"
        seen_methods: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen_methods.append(request.method)
            assert request.headers.get("authorization") == f"Bearer {secret}"
            return httpx.Response(
                200,
                json={"data": {"remaining": 88.5, "currency": "CREDITS"}},
                headers={"x-ratelimit-limit-requests": "120"},
            )

        cfg = CustomEndpointConfig(
            quota_url="https://custom.example.com/api/post-quota",
            http_method=" post ",  # type: ignore[arg-type]
            auth_mode="bearer",
            remaining_path="data.remaining",
            currency_path="data.currency",
        )
        assert cfg.http_method == "POST"

        engine = CheckEngine(transport=httpx.MockTransport(handler))
        res = _run(engine.check_one("https://custom.example.com", secret, ProviderType.custom, cfg))

        assert seen_methods == ["POST"]
        assert res.status == "ok_quota"
        assert res.quota is not None
        assert res.quota.remaining == pytest.approx(88.5)
        assert res.quota.currency == "CREDITS"
        assert res.traces[0].method == "POST"
        assert res.rate_limits is not None
        assert res.rate_limits.source.startswith("POST ")


class TestXpikiProvider:
    def test_xpiki_normal_ok_quota_usage_and_rate_limits(self) -> None:
        secret = "sk-xpiki-normal-secret-123456"

        def handler(request: httpx.Request) -> httpx.Response:
            assert request.headers.get("authorization") == f"Bearer {secret}"
            if request.method == "GET" and request.url.path == "/v1/models":
                return httpx.Response(
                    200,
                    json={"data": [{"id": "gpt-4o-mini"}, {"id": "claude-3-5-sonnet"}]},
                )
            if request.method == "POST" and request.url.path == "/api/public/key-status":
                assert request.content == b""
                return httpx.Response(
                    200,
                    json={
                        "code": 0,
                        "message": "ok",
                        "data": {
                            "enabled": True,
                            "status_flags": {"expired": False},
                            "quota_limit": 500000,
                            "quota_used": 125000,
                            "used_today": 25000,
                            "effective_rpm": 60,
                            "effective_tpm": 120000,
                            "expires_at": 1800000000,
                            "conversion": {
                                "models": [
                                    {
                                        "slug": "claude-sonnet-4-5",
                                        "display_name": "Claude Sonnet 4.5",
                                        "input_price_per_1m": 1500,
                                    },
                                ]
                            },
                        },
                    },
                )
            if request.method == "GET" and request.url.path == "/api/public/key-status/usage":
                assert request.url.params.get("days") == "14"
                assert request.url.params.get("top_n") == "8"
                return httpx.Response(200, json={"code": 0, "data": {"overall": {"requests": 42}}})
            raise AssertionError(f"Unexpected XPiki request: {request.method} {request.url}")

        engine = CheckEngine(transport=httpx.MockTransport(handler))
        res = _run(engine.check_one("https://api.xpiki.com", secret))

        assert res.status == "ok_quota"
        assert res.detected_provider == "xpiki"
        assert res.quota is not None
        assert res.quota.currency == "credits"
        assert res.quota.total == pytest.approx(50.0)
        assert res.quota.used == pytest.approx(12.5)
        assert res.quota.remaining == pytest.approx(37.5)
        assert res.quota.unlimited is False
        assert res.quota.expires_at is not None
        assert "used_today=2.5 credits" in res.quota.unit_note
        assert "est_tokens(claude-sonnet-4-5)≈250,000,000" in res.quota.unit_note
        assert "14d_requests=42" in res.quota.unit_note
        assert res.rate_limits is not None
        assert res.rate_limits.rpm_limit == 60
        assert res.rate_limits.tpm_limit == 120000
        assert res.models == ["gpt-4o-mini", "claude-3-5-sonnet"]
        assert len(res.traces) == 3
        assert secret not in res.model_dump_json()

    def test_xpiki_unlimited_key(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/v1/models":
                return httpx.Response(200, json={"data": [{"id": "gpt-4o-mini"}]})
            if request.url.path == "/api/public/key-status":
                return httpx.Response(
                    200,
                    json={
                        "code": 0,
                        "data": {
                            "enabled": True,
                            "status_flags": {"expired": False},
                            "quota_limit": 0,
                            "quota_used": 50000,
                            "effective_rpm": 0,
                            "effective_tpm": 0,
                        },
                    },
                )
            if request.url.path == "/api/public/key-status/usage":
                return httpx.Response(200, json={"data": {"overall": {"requests": 5}}})
            return httpx.Response(404)

        engine = CheckEngine(transport=httpx.MockTransport(handler))
        res = _run(engine.check_one("https://api.xpiki.com", "sk-xpiki-unlim-123456"))

        assert res.status == "ok_quota"
        assert res.quota is not None
        assert res.quota.unlimited is True
        assert res.quota.total is None
        assert res.quota.remaining is None
        assert res.quota.used == pytest.approx(5.0)
        assert res.rate_limits is None
        assert "RPM=unlimited" in res.quota.unit_note
        assert "TPM=unlimited" in res.quota.unit_note

    @pytest.mark.parametrize(
        ("enabled", "expired", "expected_fragment"),
        [
            (False, False, "enabled=false"),
            (True, True, "expired=true"),
        ],
    )
    def test_xpiki_disabled_or_expired_returns_forbidden_preserving_quota_and_rate_limits(
        self,
        enabled: bool,
        expired: bool,
        expected_fragment: str,
    ) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/v1/models":
                return httpx.Response(200, json={"data": [{"id": "gpt-4o-mini"}]})
            if request.url.path == "/api/public/key-status":
                return httpx.Response(
                    200,
                    json={
                        "code": 0,
                        "data": {
                            "enabled": enabled,
                            "status_flags": {"expired": expired},
                            "quota_limit": 500000,
                            "quota_used": 125000,
                            "effective_rpm": 30,
                            "effective_tpm": 60000,
                        },
                    },
                )
            if request.url.path == "/api/public/key-status/usage":
                return httpx.Response(404)
            return httpx.Response(404)

        engine = CheckEngine(transport=httpx.MockTransport(handler))
        res = _run(engine.check_one("https://api.xpiki.com", "sk-xpiki-blocked-123456"))

        assert res.status == "forbidden"
        assert expected_fragment in res.status_reason
        assert res.quota is not None
        assert res.quota.total == pytest.approx(50.0)
        assert res.quota.remaining == pytest.approx(37.5)
        assert res.rate_limits is not None
        assert res.rate_limits.rpm_limit == 30
        assert res.rate_limits.tpm_limit == 60000

    def test_xpiki_optional_usage_error_does_not_break_ok_quota(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/v1/models":
                return httpx.Response(200, json={"data": [{"id": "gpt-4o-mini"}]})
            if request.url.path == "/api/public/key-status":
                return httpx.Response(
                    200,
                    json={
                        "code": 0,
                        "data": {
                            "enabled": True,
                            "status_flags": {"expired": False},
                            "quota_limit": 100000,
                            "quota_used": 20000,
                        },
                    },
                )
            if request.url.path == "/api/public/key-status/usage":
                return httpx.Response(500, json={"error": "usage unavailable"})
            return httpx.Response(404)

        engine = CheckEngine(transport=httpx.MockTransport(handler))
        res = _run(engine.check_one("https://api.xpiki.com", "sk-xpiki-usage-err-123456"))

        assert res.status == "ok_quota"
        assert res.quota is not None
        assert res.quota.remaining == pytest.approx(8.0)

    def test_xpiki_401_on_models_and_key_status_returns_unauthorized(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(401, json={"error": {"message": "invalid api key"}})

        engine = CheckEngine(transport=httpx.MockTransport(handler))
        res = _run(engine.check_one("https://api.xpiki.com", "sk-xpiki-401-123456"))

        assert res.status == "unauthorized"

    def test_xpiki_quota_exhausted_nonzero_usage_code_and_display_name_fallback(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/v1/models":
                return httpx.Response(200, json={"data": [{"id": "gpt-4o-mini"}]})
            if request.url.path == "/api/public/key-status":
                return httpx.Response(
                    200,
                    json={
                        "code": 0,
                        "data": {
                            "enabled": True,
                            "status_flags": {"expired": False, "quota_exhausted": True},
                            "quota_limit": 100000,
                            "quota_used": 100000,
                            "conversion": {
                                "models": [
                                    {"display_name": "GPT 4o Mini", "input_price_per_1m": 1500},
                                ]
                            },
                        },
                    },
                )
            if request.url.path == "/api/public/key-status/usage":
                return httpx.Response(200, json={"code": 1, "data": {"overall": {"requests": 999}}})
            return httpx.Response(404)

        engine = CheckEngine(transport=httpx.MockTransport(handler))
        res = _run(engine.check_one("https://api.xpiki.com", "sk-xpiki-exhausted-123456"))

        assert res.status == "ok_quota"
        assert "quota_exhausted=true" in res.status_reason
        assert res.quota is not None
        assert res.quota.remaining == pytest.approx(0.0)
        assert "quota_exhausted=true" in res.quota.unit_note
        assert "est_tokens(GPT 4o Mini)≈0" in res.quota.unit_note
        assert "14d_requests=" not in res.quota.unit_note


class TestMilionseekProvider:
    def test_milionseek_200_header_quota(self) -> None:
        secret = "sk-milion-secret-123456"

        def handler(request: httpx.Request) -> httpx.Response:
            assert request.method == "GET"
            assert request.url.path == "/v1/models"
            assert request.headers.get("authorization") == f"Bearer {secret}"
            return httpx.Response(
                200,
                json={"data": [{"id": "deepseek-v4.1-flash-free"}]},
                headers={
                    "x-quota-limit": "1000000",
                    "x-quota-used": "250000",
                    "x-quota-remaining": "750000",
                    "x-quota-reset": "2026-12-05T00:00:00Z",
                    "x-qos": "standard",
                    "x-ratelimit-limit-requests": "30",
                },
            )

        engine = CheckEngine(transport=httpx.MockTransport(handler))
        res = _run(engine.check_one("https://100milionseek.top/v1", secret))

        assert res.status == "ok_quota"
        assert res.detected_provider == "milionseek"
        assert res.quota is not None
        assert res.quota.currency == "tokens"
        assert res.quota.total == pytest.approx(1000000.0)
        assert res.quota.used == pytest.approx(250000.0)
        assert res.quota.remaining == pytest.approx(750000.0)
        assert res.quota.expires_at == "2026-12-05T00:00:00Z"
        assert "x-qos=standard" in res.quota.unit_note
        assert res.rate_limits is not None
        assert res.rate_limits.rpm_limit == 30
        assert res.models == ["deepseek-v4.1-flash-free"]
        assert "2026-12-05T00:00:00Z" in res.status_reason

    def test_milionseek_429_daily_quota_exceeded_falls_back_to_public_status_without_auth(self) -> None:
        secret = "sk-milion-exhausted-123456"
        status_auth_headers: list[str | None] = []

        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/v1/models":
                return httpx.Response(
                    429,
                    json={
                        "error": {
                            "code": "daily_quota_exceeded",
                            "message": "Daily token quota exceeded",
                            "limit": 500000,
                            "used": 500000,
                            "reset_at": "2026-12-05T00:00:00Z",
                        }
                    },
                    headers={
                        "x-quota-remaining": "0",
                        "x-quota-reset": "2026-12-05T00:00:00Z",
                    },
                )
            if request.url.path == "/api/status":
                status_auth_headers.append(request.headers.get("authorization"))
                return httpx.Response(
                    200,
                    json={"data": {"model": {"id": "deepseek-v4.1-flash-free"}}},
                )
            raise AssertionError(f"Unexpected request: {request.method} {request.url}")

        engine = CheckEngine(transport=httpx.MockTransport(handler))
        res = _run(engine.check_one("https://100milionseek.top/v1", secret))

        assert status_auth_headers == [None]
        assert res.status == "ok_quota"
        assert res.quota is not None
        assert res.quota.currency == "tokens"
        assert res.quota.remaining == pytest.approx(0.0)
        assert res.quota.total == pytest.approx(500000.0)
        assert res.quota.used == pytest.approx(500000.0)
        assert res.quota.expires_at == "2026-12-05T00:00:00Z"
        assert "deepseek-v4.1-flash-free" in res.models
        assert secret not in res.model_dump_json()

    def test_milionseek_401_returns_unauthorized(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(401, json={"error": {"message": "Invalid token"}})

        engine = CheckEngine(transport=httpx.MockTransport(handler))
        res = _run(engine.check_one("https://100milionseek.top/v1", "sk-milion-401-123456"))

        assert res.status == "unauthorized"


class TestCheckEngineBatch:
    def test_check_many_heterogeneous_items(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            host = request.url.host
            if host == "openrouter.ai":
                if request.url.path.endswith("/key"):
                    return httpx.Response(200, json={"data": {"limit": 10.0, "limit_remaining": 9.0, "usage": 1.0}})
                if request.url.path.endswith("/credits"):
                    return httpx.Response(200, json={"data": {"total_credits": 10.0, "total_usage": 1.0}})
                return httpx.Response(200, json={"data": [{"id": "openai/gpt-4o-mini"}]})
            if host == "api.deepseek.com":
                if request.url.path == "/user/balance":
                    return httpx.Response(
                        200,
                        json={"is_available": True, "balance_infos": [{"currency": "CNY", "total_balance": "12.0"}]},
                    )
                return httpx.Response(200, json={"data": [{"id": "deepseek-chat"}]})
            if host == "api.anthropic.com":
                return httpx.Response(401, json={"error": {"message": "invalid x-api-key"}})
            raise AssertionError(f"Unexpected host: {request.url}")

        engine = CheckEngine(transport=httpx.MockTransport(handler), max_concurrency=3)
        results = _run(
            engine.check_many([
                ("k1", "https://openrouter.ai/api/v1", "sk-or-batch-111111", ProviderType.auto, None),
                ("k2", "https://api.deepseek.com", "sk-ds-batch-222222", ProviderType.auto, None),
                ("k3", "https://api.anthropic.com", "sk-ant-batch-333333", ProviderType.auto, None),
                ("k4", "not-a-valid-url", "sk-bad-url-444444", ProviderType.auto, None),
                ("k5", "https://api.openai.com", "   ", ProviderType.auto, None),
            ])
        )

        assert set(results.keys()) == {"k1", "k2", "k3", "k4", "k5"}
        assert results["k1"].status == "ok_quota"
        assert results["k2"].status == "ok_quota"
        assert results["k3"].status == "unauthorized"
        assert results["k4"].status == "error"
        assert results["k5"].status == "error"
