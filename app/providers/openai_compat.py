"""OpenAI-compatible, One-API, New-API, VoAPI, and Sub-API provider adapter."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import time
from typing import Any

import httpx

from app.models import CheckResult, CustomEndpointConfig, EndpointTrace, QuotaInfo, RateLimitInfo
from app.providers.base import (
    BaseProvider,
    elapsed_ms_since,
    extract_model_ids,
    format_raw_number,
    timestamp_to_iso,
    utc_now_iso,
)
from app.url_utils import split_v1_root, strip_endpoint_suffix, to_float


_ONE_API_UNITS_PER_USD = 500_000.0


class OpenAICompatProvider(BaseProvider):
    """Adapter for OpenAI, One-API/New-API proxies, Groq, Together, and compatible APIs."""

    provider_name = "openai_compat"

    @staticmethod
    def _parse_one_api_quota(json_data: Any) -> QuotaInfo | None:
        """Parse One-API / New-API /api/usage/token payload into QuotaInfo."""
        if not isinstance(json_data, dict):
            return None
        if json_data.get("code") is False or json_data.get("success") is False:
            return None

        payload = json_data.get("data")
        if not isinstance(payload, dict):
            payload = json_data

        unlimited = payload.get("unlimited_quota") is True
        raw_total = to_float(payload.get("total_granted"))
        raw_used = to_float(payload.get("total_used"))
        raw_avail = to_float(payload.get("total_available"))

        if not unlimited and raw_total is None and raw_used is None and raw_avail is None:
            return None

        if raw_avail is None and raw_total is not None and raw_used is not None:
            raw_avail = max(0.0, raw_total - raw_used)

        raw_parts: list[str] = []
        if raw_total is not None:
            raw_parts.append(f"total={format_raw_number(raw_total)}")
        if raw_used is not None:
            raw_parts.append(f"used={format_raw_number(raw_used)}")
        if raw_avail is not None:
            raw_parts.append(f"available={format_raw_number(raw_avail)}")

        raw_summary = ", ".join(raw_parts) if raw_parts else "none"
        prefix = "unlimited_quota=true; " if unlimited else ""
        unit_note = f"{prefix}Raw units: {raw_summary} (÷500,000 USD est.)"

        used_usd = round(raw_used / _ONE_API_UNITS_PER_USD, 6) if raw_used is not None else None
        if unlimited:
            total_usd = None
            remaining_usd = None
        else:
            total_usd = round(raw_total / _ONE_API_UNITS_PER_USD, 6) if raw_total is not None else None
            remaining_usd = round(raw_avail / _ONE_API_UNITS_PER_USD, 6) if raw_avail is not None else None

        return QuotaInfo(
            total=total_usd,
            used=used_usd,
            remaining=remaining_usd,
            unlimited=unlimited,
            currency="USD*",
            unit_note=unit_note,
            expires_at=timestamp_to_iso(payload.get("expires_at")),
        )

    async def check(
        self,
        client: httpx.AsyncClient,
        base_url: str,
        api_key: str,
        custom_config: CustomEndpointConfig | None = None,
    ) -> CheckResult:
        """Verify key via /models, then query One-API token usage or legacy billing."""
        t_start = time.perf_counter()
        normalized = strip_endpoint_suffix(base_url)
        root, v1_base = split_v1_root(normalized)
        headers = {"Authorization": f"Bearer {api_key}", "Accept": "application/json"}

        traces: list[EndpointTrace] = []
        rate_limits: RateLimitInfo | None = None
        models: list[str] = []
        models_ok = False

        # 1. GET {v1_base}/models
        m_status, m_json, m_headers, m_trace = await self.safe_request(
            client,
            "GET",
            f"{v1_base}/models",
            headers=headers,
            extra_secrets=(api_key,),
        )
        traces.append(m_trace)
        rate_limits = self.extract_rate_limits(m_headers, source=f"GET {v1_base}/models")

        if m_status == 401:
            return CheckResult(
                status="unauthorized",
                status_reason=f"API key bị từ chối (HTTP 401): {m_trace.error or 'Unauthorized'}",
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
                status_reason=f"API key không có quyền truy cập (HTTP 403): {m_trace.error or 'Forbidden'}",
                detected_provider=self.provider_name,
                normalized_base_url=normalized,
                rate_limits=rate_limits,
                latency_ms=elapsed_ms_since(t_start),
                checked_at=utc_now_iso(),
                traces=traces,
            )
        if m_status is None:
            return CheckResult(
                status="error",
                status_reason=f"Không thể kết nối tới {v1_base}/models: {m_trace.error or m_trace.summary}",
                detected_provider=self.provider_name,
                normalized_base_url=normalized,
                rate_limits=rate_limits,
                latency_ms=elapsed_ms_since(t_start),
                checked_at=utc_now_iso(),
                traces=traces,
            )
        if 200 <= m_status < 300:
            models_ok = True
            models = extract_model_ids(m_json)

        # 2. GET {root}/api/usage/token (One-API / New-API / VoAPI / Sub-API)
        t_status, t_json, t_headers, t_trace = await self.safe_request(
            client,
            "GET",
            f"{root}/api/usage/token",
            headers=headers,
            extra_secrets=(api_key,),
        )
        traces.append(t_trace)
        if rate_limits is None:
            rate_limits = self.extract_rate_limits(t_headers, source=f"GET {root}/api/usage/token")

        if t_status is not None and 200 <= t_status < 300:
            quota = self._parse_one_api_quota(t_json)
            if quota is not None:
                return CheckResult(
                    status="ok_quota",
                    status_reason="Đọc được hạn mức token qua /api/usage/token (One-API/New-API, quy đổi ước tính 500,000 units = $1 USD).",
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

        if not models_ok and t_status == 401:
            return CheckResult(
                status="unauthorized",
                status_reason=f"API key bị từ chối (HTTP 401): {t_trace.error or 'Unauthorized'}",
                detected_provider=self.provider_name,
                normalized_base_url=normalized,
                rate_limits=rate_limits,
                latency_ms=elapsed_ms_since(t_start),
                checked_at=utc_now_iso(),
                traces=traces,
            )
        if not models_ok and t_status == 403:
            return CheckResult(
                status="forbidden",
                status_reason=f"API key bị từ chối quyền (HTTP 403): {t_trace.error or 'Forbidden'}",
                detected_provider=self.provider_name,
                normalized_base_url=normalized,
                rate_limits=rate_limits,
                latency_ms=elapsed_ms_since(t_start),
                checked_at=utc_now_iso(),
                traces=traces,
            )

        # 3. Fallback: GET {v1_base}/dashboard/billing/subscription & usage
        s_status, s_json, s_headers, s_trace = await self.safe_request(
            client,
            "GET",
            f"{v1_base}/dashboard/billing/subscription",
            headers=headers,
            extra_secrets=(api_key,),
        )
        traces.append(s_trace)
        if rate_limits is None:
            rate_limits = self.extract_rate_limits(
                s_headers,
                source=f"GET {v1_base}/dashboard/billing/subscription",
            )

        if s_status is not None and 200 <= s_status < 300 and isinstance(s_json, dict):
            hard_limit = to_float(s_json.get("hard_limit_usd"))
            if hard_limit is None:
                hard_limit = to_float(s_json.get("system_hard_limit_usd"))

            if hard_limit is not None:
                today = datetime.now(timezone.utc).date()
                start_date = (today - timedelta(days=90)).isoformat()
                end_date = (today + timedelta(days=1)).isoformat()

                u_status, u_json, u_headers, u_trace = await self.safe_request(
                    client,
                    "GET",
                    f"{v1_base}/dashboard/billing/usage",
                    headers=headers,
                    params={"start_date": start_date, "end_date": end_date},
                    extra_secrets=(api_key,),
                )
                traces.append(u_trace)
                if rate_limits is None:
                    rate_limits = self.extract_rate_limits(
                        u_headers,
                        source=f"GET {v1_base}/dashboard/billing/usage",
                    )

                used_usd: float | None = None
                remaining_usd: float | None = None
                unit_note = f"Billing subscription ({start_date} -> {end_date})"

                if u_status is not None and 200 <= u_status < 300 and isinstance(u_json, dict):
                    usage_cents = to_float(u_json.get("total_usage"))
                    if usage_cents is not None:
                        used_usd = round(usage_cents / 100.0, 6)
                        remaining_usd = round(max(0.0, hard_limit - used_usd), 6)
                        unit_note = (
                            f"Billing 90d ({start_date} -> {end_date}); "
                            f"raw total_usage={format_raw_number(usage_cents)} cents"
                        )
                    else:
                        unit_note = f"Billing subscription OK; /dashboard/billing/usage không có trường total_usage"
                else:
                    unit_note = f"Billing subscription OK; không đọc được /dashboard/billing/usage ({u_trace.summary})"

                quota = QuotaInfo(
                    total=hard_limit,
                    used=used_usd,
                    remaining=remaining_usd,
                    unlimited=False,
                    currency="USD",
                    unit_note=unit_note,
                    expires_at=timestamp_to_iso(s_json.get("access_until")),
                )
                return CheckResult(
                    status="ok_quota",
                    status_reason="Đọc được hạn mức qua endpoint /dashboard/billing.",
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

        # 4. Header quota fallback (x-quota-*) before models-only / full error
        header_quota = self.extract_header_quota(m_headers, default_currency="tokens")
        if models_ok and header_quota is not None:
            reset_suffix = f" (reset UTC: {header_quota.expires_at})" if header_quota.expires_at else ""
            return CheckResult(
                status="ok_quota",
                status_reason=(
                    f"API key hợp lệ (lấy được {len(models)} model) và đọc được quota từ response headers{reset_suffix}."
                ),
                detected_provider=self.provider_name,
                normalized_base_url=normalized,
                quota=header_quota,
                rate_limits=rate_limits,
                models=models,
                model_count=len(models),
                latency_ms=elapsed_ms_since(t_start),
                checked_at=utc_now_iso(),
                traces=traces,
            )

        if models_ok:
            return CheckResult(
                status="ok_models_only",
                status_reason=(
                    f"API key hợp lệ (lấy được {len(models)} model), nhưng không đọc được quota "
                    f"(/api/usage/token: {t_trace.summary}; /dashboard/billing/subscription: {s_trace.summary})."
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

        statuses = [tr.http_status for tr in traces if tr.http_status is not None]
        if 401 in statuses:
            final_status = "unauthorized"
            reason = f"API key không hợp lệ (HTTP 401). Chi tiết: {m_trace.error or m_trace.summary}"
        elif 403 in statuses:
            final_status = "forbidden"
            reason = f"Không có quyền truy cập (HTTP 403). Chi tiết: {m_trace.error or m_trace.summary}"
        else:
            final_status = "error"
            reason = f"Không đọc được danh sách model hoặc quota ({m_trace.error or m_trace.summary})."

        return CheckResult(
            status=final_status,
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

    async def probe_rate_limits(
        self,
        client: httpx.AsyncClient,
        base_url: str,
        api_key: str,
        custom_config: CustomEndpointConfig | None = None,
        model: str | None = None,
    ) -> CheckResult:
        """Send an opt-in minimal chat completion request to read x-ratelimit-* headers."""
        normalized = strip_endpoint_suffix(base_url)
        _, v1_base = split_v1_root(normalized)
        return await self._probe_openai_chat(
            client,
            normalized,
            v1_base,
            api_key,
            model=model,
        )
