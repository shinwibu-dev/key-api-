"""Moonshot (Kimi) API balance and models adapter."""

from __future__ import annotations

import time
from typing import Any

import httpx

from app.models import CheckResult, CustomEndpointConfig, EndpointTrace, QuotaInfo, RateLimitInfo
from app.providers.base import (
    BaseProvider,
    elapsed_ms_since,
    extract_model_ids,
    utc_now_iso,
)
from app.url_utils import split_v1_root, strip_endpoint_suffix, to_float


class MoonshotProvider(BaseProvider):
    """Adapter for Moonshot / Kimi (/v1/users/me/balance and /v1/models)."""

    provider_name = "moonshot"

    @staticmethod
    def _parse_balance(json_data: Any) -> QuotaInfo | None:
        """Parse Moonshot /v1/users/me/balance response into QuotaInfo."""
        if not isinstance(json_data, dict):
            return None
        if json_data.get("status") is False:
            return None
        data = json_data.get("data")
        if not isinstance(data, dict):
            data = json_data

        available = to_float(data.get("available_balance"))
        if available is None:
            return None

        note_parts: list[str] = []
        if data.get("voucher_balance") is not None:
            note_parts.append(f"voucher_balance={data.get('voucher_balance')}")
        if data.get("cash_balance") is not None:
            note_parts.append(f"cash_balance={data.get('cash_balance')}")

        return QuotaInfo(
            total=None,
            used=None,
            remaining=available,
            unlimited=False,
            currency="CNY",
            unit_note="; ".join(note_parts),
        )

    async def check(
        self,
        client: httpx.AsyncClient,
        base_url: str,
        api_key: str,
        custom_config: CustomEndpointConfig | None = None,
    ) -> CheckResult:
        """Query Moonshot /v1/users/me/balance and /v1/models."""
        t_start = time.perf_counter()
        normalized = strip_endpoint_suffix(base_url)
        _, v1_base = split_v1_root(normalized)
        headers = {"Authorization": f"Bearer {api_key}", "Accept": "application/json"}

        traces: list[EndpointTrace] = []
        rate_limits: RateLimitInfo | None = None

        # 1. GET {v1_base}/users/me/balance
        b_status, b_json, b_headers, b_trace = await self.safe_request(
            client,
            "GET",
            f"{v1_base}/users/me/balance",
            headers=headers,
            extra_secrets=(api_key,),
        )
        traces.append(b_trace)
        rate_limits = self.extract_rate_limits(b_headers, source=f"GET {v1_base}/users/me/balance")

        if b_status == 401:
            return CheckResult(
                status="unauthorized",
                status_reason=f"Moonshot API key không hợp lệ (HTTP 401): {b_trace.error or 'Unauthorized'}",
                detected_provider=self.provider_name,
                normalized_base_url=normalized,
                rate_limits=rate_limits,
                latency_ms=elapsed_ms_since(t_start),
                checked_at=utc_now_iso(),
                traces=traces,
            )
        if b_status == 403:
            return CheckResult(
                status="forbidden",
                status_reason=f"Moonshot API key bị từ chối quyền (HTTP 403): {b_trace.error or 'Forbidden'}",
                detected_provider=self.provider_name,
                normalized_base_url=normalized,
                rate_limits=rate_limits,
                latency_ms=elapsed_ms_since(t_start),
                checked_at=utc_now_iso(),
                traces=traces,
            )

        quota: QuotaInfo | None = None
        if b_status is not None and 200 <= b_status < 300:
            quota = self._parse_balance(b_json)

        # 2. GET {v1_base}/models
        m_status, m_json, m_headers, m_trace = await self.safe_request(
            client,
            "GET",
            f"{v1_base}/models",
            headers=headers,
            extra_secrets=(api_key,),
        )
        traces.append(m_trace)
        if rate_limits is None:
            rate_limits = self.extract_rate_limits(m_headers, source=f"GET {v1_base}/models")

        models_ok = m_status is not None and 200 <= m_status < 300
        models = extract_model_ids(m_json) if models_ok else []

        if quota is not None:
            return CheckResult(
                status="ok_quota",
                status_reason="Đã đọc số dư khả dụng Moonshot từ /users/me/balance.",
                detected_provider=self.provider_name,
                normalized_base_url=normalized,
                quota=quota,
                rate_limits=rate_limits,
                models=models,
                model_count=len(models),
                latency_ms=elapsed_ms_since(t_start),
                checked_at=utc_now_iso(),
                traces=traces,
            )

        if m_status == 401:
            return CheckResult(
                status="unauthorized",
                status_reason=f"Moonshot API key không hợp lệ (HTTP 401): {m_trace.error or 'Unauthorized'}",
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
                status_reason=f"Moonshot API key bị từ chối quyền (HTTP 403): {m_trace.error or 'Forbidden'}",
                detected_provider=self.provider_name,
                normalized_base_url=normalized,
                rate_limits=rate_limits,
                latency_ms=elapsed_ms_since(t_start),
                checked_at=utc_now_iso(),
                traces=traces,
            )

        if models_ok:
            return CheckResult(
                status="ok_models_only",
                status_reason=f"Lấy được {len(models)} model từ Moonshot, nhưng không đọc được /users/me/balance ({b_trace.summary}).",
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
            status_reason=f"Không thể kiểm tra Moonshot ({b_trace.error or b_trace.summary}).",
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
        """Send an opt-in minimal chat completion probe on Moonshot."""
        normalized = strip_endpoint_suffix(base_url)
        _, v1_base = split_v1_root(normalized)
        return await self._probe_openai_chat(
            client,
            normalized,
            v1_base,
            api_key,
            model=model,
            extra_preferences=("moonshot-v1-8k",),
        )
