"""100milionseek API header-quota and daily-limit adapter."""

from __future__ import annotations

import time
from typing import Any

import httpx

from app.models import CheckResult, CustomEndpointConfig, EndpointTrace, QuotaInfo, RateLimitInfo
from app.providers.base import (
    BaseProvider,
    elapsed_ms_since,
    extract_model_ids,
    timestamp_to_iso,
    utc_now_iso,
)
from app.url_utils import split_v1_root, strip_endpoint_suffix, to_float


class MilionseekProvider(BaseProvider):
    """Adapter for 100milionseek (/v1/models with x-quota-* headers and 429 daily quota)."""

    provider_name = "milionseek"

    @staticmethod
    def _extract_status_models(json_data: Any) -> list[str]:
        """Extract model IDs from public GET {root}/api/status payload."""
        if not isinstance(json_data, dict):
            return []
        found: list[str] = []

        def _add(val: str | None) -> None:
            if isinstance(val, str):
                cleaned = val.strip()
                if cleaned.startswith("models/"):
                    cleaned = cleaned[len("models/") :]
                if cleaned and cleaned not in found:
                    found.append(cleaned)

        for container in (json_data, json_data.get("data")):
            if not isinstance(container, dict):
                continue
            model_obj = container.get("model")
            if isinstance(model_obj, dict):
                _add(model_obj.get("id") or model_obj.get("name") or model_obj.get("model"))
            elif isinstance(model_obj, str):
                _add(model_obj)
            for m in extract_model_ids(container):
                _add(m)

        return found

    async def check(
        self,
        client: httpx.AsyncClient,
        base_url: str,
        api_key: str,
        custom_config: CustomEndpointConfig | None = None,
    ) -> CheckResult:
        """Query /v1/models and parse x-quota-* headers or 429 daily_quota_exceeded."""
        t_start = time.perf_counter()
        normalized = strip_endpoint_suffix(base_url)
        root, v1_base = split_v1_root(normalized)
        headers = {"Authorization": f"Bearer {api_key}", "Accept": "application/json"}

        m_status, m_json, m_headers, m_trace = await self.safe_request(
            client,
            "GET",
            f"{v1_base}/models",
            headers=headers,
            extra_secrets=(api_key,),
        )
        traces: list[EndpointTrace] = [m_trace]
        header_quota = self.extract_header_quota(m_headers, default_currency="tokens")
        rate_limits: RateLimitInfo | None = self.extract_rate_limits(
            m_headers,
            source=f"GET {v1_base}/models",
        )

        if m_status == 401:
            return CheckResult(
                status="unauthorized",
                status_reason=f"100milionseek API key không hợp lệ (HTTP 401): {m_trace.error or 'Unauthorized'}",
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
                status_reason=f"100milionseek API key bị từ chối quyền (HTTP 403): {m_trace.error or 'Forbidden'}",
                detected_provider=self.provider_name,
                normalized_base_url=normalized,
                rate_limits=rate_limits,
                latency_ms=elapsed_ms_since(t_start),
                checked_at=utc_now_iso(),
                traces=traces,
            )

        if m_status is not None and 200 <= m_status < 300:
            models = extract_model_ids(m_json)
            if header_quota is not None:
                reset_info = f" (reset UTC: {header_quota.expires_at})" if header_quota.expires_at else ""
                return CheckResult(
                    status="ok_quota",
                    status_reason=f"API key hợp lệ ({len(models)} model); đã đọc quota tokens từ response headers{reset_info}.",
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
            return CheckResult(
                status="ok_models_only",
                status_reason=f"API key hợp lệ ({len(models)} model), nhưng server không trả về header x-quota-*.",
                detected_provider=self.provider_name,
                normalized_base_url=normalized,
                rate_limits=rate_limits,
                models=models,
                model_count=len(models),
                latency_ms=elapsed_ms_since(t_start),
                checked_at=utc_now_iso(),
                traces=traces,
            )

        if m_status == 429:
            err_obj = (
                m_json.get("error")
                if isinstance(m_json, dict) and isinstance(m_json.get("error"), dict)
                else {}
            )
            err_code = str(err_obj.get("code") or "").strip()
            x_rem_raw = (m_headers.get("x-quota-remaining") or "").strip()
            is_daily_exhausted = err_code == "daily_quota_exceeded" or x_rem_raw == "0"

            if is_daily_exhausted:
                err_limit = to_float(err_obj.get("limit"))
                err_used = to_float(err_obj.get("used"))
                err_reset = timestamp_to_iso(err_obj.get("reset_at"))

                if header_quota is not None:
                    note_parts = [header_quota.unit_note] if header_quota.unit_note else []
                    if err_code:
                        note_parts.append(f"code={err_code}")
                    quota = header_quota.model_copy(
                        update={
                            "total": header_quota.total if header_quota.total is not None else err_limit,
                            "used": header_quota.used if header_quota.used is not None else err_used,
                            "remaining": 0.0 if header_quota.remaining is None else header_quota.remaining,
                            "expires_at": header_quota.expires_at or err_reset,
                            "unit_note": "; ".join(note_parts),
                        }
                    )
                else:
                    note_parts = ["Vượt hạn mức ngày (HTTP 429)"]
                    if err_code:
                        note_parts.append(f"code={err_code}")
                    if err_reset:
                        note_parts.append(f"reset_at={err_reset}")
                    quota = QuotaInfo(
                        total=err_limit,
                        used=err_used,
                        remaining=0.0,
                        unlimited=False,
                        currency="tokens",
                        unit_note="; ".join(note_parts),
                        expires_at=err_reset,
                    )

                models = extract_model_ids(m_json)
                if not models:
                    # Public /api/status call MUST NOT include Authorization header.
                    s_status, s_json, _, s_trace = await self.safe_request(
                        client,
                        "GET",
                        f"{root}/api/status",
                        headers={"Accept": "application/json"},
                    )
                    traces.append(s_trace)
                    if s_status is not None and 200 <= s_status < 300:
                        models = self._extract_status_models(s_json)

                reset_info = f" (reset UTC: {quota.expires_at})" if quota.expires_at else ""
                return CheckResult(
                    status="ok_quota",
                    status_reason=f"Key đã hết hạn mức ngày (HTTP 429, còn lại 0 tokens){reset_info}.",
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

        return CheckResult(
            status="error",
            status_reason=f"Không thể kiểm tra 100milionseek ({m_trace.error or m_trace.summary}).",
            detected_provider=self.provider_name,
            normalized_base_url=normalized,
            quota=header_quota,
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
        """Send an opt-in minimal chat completion probe on 100milionseek."""
        normalized = strip_endpoint_suffix(base_url)
        _, v1_base = split_v1_root(normalized)
        return await self._probe_openai_chat(
            client,
            normalized,
            v1_base,
            api_key,
            model=model,
        )
