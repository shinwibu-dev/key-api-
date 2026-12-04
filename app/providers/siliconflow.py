"""SiliconFlow API balance and models adapter."""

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


class SiliconFlowProvider(BaseProvider):
    """Adapter for SiliconFlow (/v1/user/info and /v1/models)."""

    provider_name = "siliconflow"

    @staticmethod
    def _parse_user_info(json_data: Any) -> QuotaInfo | None:
        """Parse SiliconFlow /v1/user/info response into QuotaInfo."""
        if not isinstance(json_data, dict):
            return None
        if json_data.get("status") is False:
            return None
        data = json_data.get("data")
        if not isinstance(data, dict):
            return None

        total_balance = to_float(data.get("totalBalance"))
        balance = to_float(data.get("balance"))
        charge_balance = to_float(data.get("chargeBalance"))
        remaining = total_balance if total_balance is not None else balance
        if remaining is None:
            return None

        note_parts: list[str] = []
        if data.get("balance") is not None:
            note_parts.append(f"balance={data.get('balance')}")
        if data.get("chargeBalance") is not None:
            note_parts.append(f"chargeBalance={data.get('chargeBalance')}")
        if data.get("status") is not None:
            note_parts.append(f"account_status={data.get('status')}")

        return QuotaInfo(
            total=None,
            used=None,
            remaining=remaining,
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
        """Query SiliconFlow /v1/user/info and /v1/models."""
        t_start = time.perf_counter()
        normalized = strip_endpoint_suffix(base_url)
        _, v1_base = split_v1_root(normalized)
        headers = {"Authorization": f"Bearer {api_key}", "Accept": "application/json"}

        traces: list[EndpointTrace] = []
        rate_limits: RateLimitInfo | None = None

        # 1. GET {v1_base}/user/info
        u_status, u_json, u_headers, u_trace = await self.safe_request(
            client,
            "GET",
            f"{v1_base}/user/info",
            headers=headers,
            extra_secrets=(api_key,),
        )
        traces.append(u_trace)
        rate_limits = self.extract_rate_limits(u_headers, source=f"GET {v1_base}/user/info")

        if u_status == 401:
            return CheckResult(
                status="unauthorized",
                status_reason=f"SiliconFlow API key không hợp lệ (HTTP 401): {u_trace.error or 'Unauthorized'}",
                detected_provider=self.provider_name,
                normalized_base_url=normalized,
                rate_limits=rate_limits,
                latency_ms=elapsed_ms_since(t_start),
                checked_at=utc_now_iso(),
                traces=traces,
            )
        if u_status == 403:
            return CheckResult(
                status="forbidden",
                status_reason=f"SiliconFlow API key bị từ chối quyền (HTTP 403): {u_trace.error or 'Forbidden'}",
                detected_provider=self.provider_name,
                normalized_base_url=normalized,
                rate_limits=rate_limits,
                latency_ms=elapsed_ms_since(t_start),
                checked_at=utc_now_iso(),
                traces=traces,
            )

        quota: QuotaInfo | None = None
        if u_status is not None and 200 <= u_status < 300:
            quota = self._parse_user_info(u_json)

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
                status_reason="Đã đọc số dư SiliconFlow từ /user/info.",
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
                status_reason=f"SiliconFlow API key không hợp lệ (HTTP 401): {m_trace.error or 'Unauthorized'}",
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
                status_reason=f"SiliconFlow API key bị từ chối quyền (HTTP 403): {m_trace.error or 'Forbidden'}",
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
                status_reason=f"Lấy được {len(models)} model từ SiliconFlow, nhưng không đọc được /user/info ({u_trace.summary}).",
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
            status_reason=f"Không thể kiểm tra SiliconFlow ({u_trace.error or u_trace.summary}).",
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
        """Send an opt-in minimal chat completion probe on SiliconFlow."""
        normalized = strip_endpoint_suffix(base_url)
        _, v1_base = split_v1_root(normalized)
        return await self._probe_openai_chat(
            client,
            normalized,
            v1_base,
            api_key,
            model=model,
        )
