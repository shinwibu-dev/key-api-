"""Anthropic API models and opt-in messages rate-limit probe adapter."""

from __future__ import annotations

import time

import httpx

from app.models import CheckResult, CustomEndpointConfig, EndpointTrace, RateLimitInfo
from app.providers.base import (
    BaseProvider,
    elapsed_ms_since,
    extract_model_ids,
    pick_lightweight_model,
    utc_now_iso,
)
from app.url_utils import split_v1_root, strip_endpoint_suffix


_ANTHROPIC_VERSION = "2023-06-01"
_ANTHROPIC_PREFS: tuple[str, ...] = (
    "claude-3-5-haiku",
    "claude-3-haiku",
    "claude-haiku",
    "haiku",
)


class AnthropicProvider(BaseProvider):
    """Adapter for Anthropic Messages API (x-api-key + anthropic-version)."""

    provider_name = "anthropic"

    @staticmethod
    def _headers(api_key: str) -> dict[str, str]:
        return {
            "x-api-key": api_key,
            "anthropic-version": _ANTHROPIC_VERSION,
            "Accept": "application/json",
        }

    async def check(
        self,
        client: httpx.AsyncClient,
        base_url: str,
        api_key: str,
        custom_config: CustomEndpointConfig | None = None,
    ) -> CheckResult:
        """Validate Anthropic API key and fetch available models via GET /v1/models."""
        t_start = time.perf_counter()
        normalized = strip_endpoint_suffix(base_url)
        root, _ = split_v1_root(normalized)
        models_url = f"{root}/v1/models"

        status, json_data, headers, trace = await self.safe_request(
            client,
            "GET",
            models_url,
            headers=self._headers(api_key),
            extra_secrets=(api_key,),
        )
        traces: list[EndpointTrace] = [trace]
        rate_limits: RateLimitInfo | None = self.extract_rate_limits(
            headers,
            source=f"GET {models_url}",
        )

        if status == 401:
            return CheckResult(
                status="unauthorized",
                status_reason=f"Anthropic API key không hợp lệ (HTTP 401): {trace.error or 'Unauthorized'}",
                detected_provider=self.provider_name,
                normalized_base_url=normalized,
                rate_limits=rate_limits,
                latency_ms=elapsed_ms_since(t_start),
                checked_at=utc_now_iso(),
                traces=traces,
            )
        if status == 403:
            return CheckResult(
                status="forbidden",
                status_reason=f"Anthropic API key bị từ chối quyền (HTTP 403): {trace.error or 'Forbidden'}",
                detected_provider=self.provider_name,
                normalized_base_url=normalized,
                rate_limits=rate_limits,
                latency_ms=elapsed_ms_since(t_start),
                checked_at=utc_now_iso(),
                traces=traces,
            )
        if status is not None and 200 <= status < 300:
            models = extract_model_ids(json_data)
            return CheckResult(
                status="ok_models_only",
                status_reason=(
                    f"Anthropic API key hợp lệ (lấy được {len(models)} model), nhưng Anthropic không cung cấp "
                    "endpoint đọc số dư/hạn mức theo API key. Hãy dùng Probe RPM/TPM nếu cần kiểm tra giới hạn tốc độ."
                ),
                detected_provider=self.provider_name,
                normalized_base_url=normalized,
                quota=None,
                rate_limits=rate_limits,
                models=models,
                model_count=len(models),
                latency_ms=elapsed_ms_since(t_start),
                checked_at=utc_now_iso(),
                traces=traces,
            )

        return CheckResult(
            status="error",
            status_reason=f"Không thể kiểm tra Anthropic API key ({trace.error or trace.summary}).",
            detected_provider=self.provider_name,
            normalized_base_url=normalized,
            rate_limits=rate_limits,
            latency_ms=elapsed_ms_since(t_start),
            checked_at=utc_now_iso(),
            traces=traces,
        )

    async def probe_rate_limits(
        self,
        client: httpx.AsyncClient,
        base_url: str,
        api_key: str,
        custom_config: CustomEndpointConfig | None = None,
        model: str | None = None,
    ) -> CheckResult:
        """Send an opt-in minimal POST /v1/messages (max_tokens=1) to read anthropic-ratelimit-* headers."""
        t_start = time.perf_counter()
        normalized = strip_endpoint_suffix(base_url)
        root, _ = split_v1_root(normalized)
        headers = self._headers(api_key)

        traces: list[EndpointTrace] = []
        models: list[str] = []
        rate_limits: RateLimitInfo | None = None

        chosen_model = model.strip() if isinstance(model, str) and model.strip() else None
        if not chosen_model:
            models_url = f"{root}/v1/models"
            m_status, m_json, m_headers, m_trace = await self.safe_request(
                client,
                "GET",
                models_url,
                headers=headers,
                extra_secrets=(api_key,),
            )
            traces.append(m_trace)
            rate_limits = self.extract_rate_limits(m_headers, source=f"GET {models_url}")

            if m_status == 401:
                return CheckResult(
                    status="unauthorized",
                    status_reason=f"Anthropic API key không hợp lệ (HTTP 401): {m_trace.error or 'Unauthorized'}",
                    detected_provider=self.provider_name,
                    normalized_base_url=normalized,
                    rate_limits=rate_limits,
                    latency_ms=elapsed_ms_since(t_start),
                    checked_at=utc_now_iso(),
                    traces=traces,
                )
            if m_status == 403:
                return CheckResult(
                    status="forbidden",
                    status_reason=f"Anthropic API key bị từ chối quyền (HTTP 403): {m_trace.error or 'Forbidden'}",
                    detected_provider=self.provider_name,
                    normalized_base_url=normalized,
                    rate_limits=rate_limits,
                    latency_ms=elapsed_ms_since(t_start),
                    checked_at=utc_now_iso(),
                    traces=traces,
                )

            models = extract_model_ids(m_json)
            chosen_model = pick_lightweight_model(models, extra_preferences=_ANTHROPIC_PREFS)
            if not chosen_model:
                return CheckResult(
                    status="error",
                    status_reason=(
                        f"Không lấy được danh sách model Anthropic để probe ({m_trace.error or m_trace.summary}). "
                        "Hãy chọn hoặc nhập tên model thủ công."
                    ),
                    detected_provider=self.provider_name,
                    normalized_base_url=normalized,
                    rate_limits=rate_limits,
                    models=models,
                    model_count=len(models),
                    latency_ms=elapsed_ms_since(t_start),
                    checked_at=utc_now_iso(),
                    traces=traces,
                )
        else:
            models = [chosen_model]

        messages_url = f"{root}/v1/messages"
        post_headers = {**headers, "Content-Type": "application/json"}
        p_status, _, p_headers, p_trace = await self.safe_request(
            client,
            "POST",
            messages_url,
            headers=post_headers,
            json_body={
                "model": chosen_model,
                "max_tokens": 1,
                "messages": [{"role": "user", "content": "hi"}],
            },
            extra_secrets=(api_key,),
        )
        traces.append(p_trace)
        post_rl = self.extract_rate_limits(p_headers, source=f"POST {messages_url}")
        if post_rl is not None:
            rate_limits = post_rl

        if p_status is not None and 200 <= p_status < 300:
            reason = (
                f"Đã probe Anthropic model '{chosen_model}' và đọc được header anthropic-ratelimit-*."
                if rate_limits is not None
                else f"Đã probe Anthropic model '{chosen_model}' thành công (HTTP {p_status}), nhưng server không trả về header rate-limit."
            )
            return CheckResult(
                status="ok_models_only",
                status_reason=reason,
                detected_provider=self.provider_name,
                normalized_base_url=normalized,
                rate_limits=rate_limits,
                models=models,
                model_count=len(models),
                latency_ms=elapsed_ms_since(t_start),
                checked_at=utc_now_iso(),
                traces=traces,
            )

        if p_status == 401:
            return CheckResult(
                status="unauthorized",
                status_reason=f"Probe Anthropic bị từ chối xác thực (HTTP 401): {p_trace.error or 'Unauthorized'}",
                detected_provider=self.provider_name,
                normalized_base_url=normalized,
                rate_limits=rate_limits,
                models=models,
                model_count=len(models),
                latency_ms=elapsed_ms_since(t_start),
                checked_at=utc_now_iso(),
                traces=traces,
            )
        if p_status == 403:
            return CheckResult(
                status="forbidden",
                status_reason=f"Probe Anthropic bị chặn quyền (HTTP 403): {p_trace.error or 'Forbidden'}",
                detected_provider=self.provider_name,
                normalized_base_url=normalized,
                rate_limits=rate_limits,
                models=models,
                model_count=len(models),
                latency_ms=elapsed_ms_since(t_start),
                checked_at=utc_now_iso(),
                traces=traces,
            )

        return CheckResult(
            status="error",
            status_reason=f"Probe Anthropic model '{chosen_model}' thất bại: {p_trace.error or p_trace.summary}",
            detected_provider=self.provider_name,
            normalized_base_url=normalized,
            rate_limits=rate_limits,
            models=models,
            model_count=len(models),
            latency_ms=elapsed_ms_since(t_start),
            checked_at=utc_now_iso(),
            traces=traces,
        )
