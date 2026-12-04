"""OpenRouter API quota, credits, and model adapter."""

from __future__ import annotations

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


class OpenRouterProvider(BaseProvider):
    """Adapter for OpenRouter (/key, /auth/key, /credits, /models)."""

    provider_name = "openrouter"

    async def check(
        self,
        client: httpx.AsyncClient,
        base_url: str,
        api_key: str,
        custom_config: CustomEndpointConfig | None = None,
    ) -> CheckResult:
        """Query OpenRouter key metadata, account credits, and models."""
        t_start = time.perf_counter()
        normalized = strip_endpoint_suffix(base_url)
        _, v1_base = split_v1_root(normalized)
        headers = {"Authorization": f"Bearer {api_key}", "Accept": "application/json"}

        traces: list[EndpointTrace] = []
        rate_limits: RateLimitInfo | None = None

        # 1. GET {v1_base}/key (fallback {v1_base}/auth/key)
        k_status, k_json, k_headers, k_trace = await self.safe_request(
            client,
            "GET",
            f"{v1_base}/key",
            headers=headers,
            extra_secrets=(api_key,),
        )
        traces.append(k_trace)
        rate_limits = self.extract_rate_limits(k_headers, source=f"GET {v1_base}/key")

        if k_status == 401:
            return CheckResult(
                status="unauthorized",
                status_reason=f"OpenRouter API key không hợp lệ (HTTP 401): {k_trace.error or 'Unauthorized'}",
                detected_provider=self.provider_name,
                normalized_base_url=normalized,
                rate_limits=rate_limits,
                latency_ms=elapsed_ms_since(t_start),
                checked_at=utc_now_iso(),
                traces=traces,
            )
        if k_status == 403:
            return CheckResult(
                status="forbidden",
                status_reason=f"OpenRouter API key bị từ chối quyền (HTTP 403): {k_trace.error or 'Forbidden'}",
                detected_provider=self.provider_name,
                normalized_base_url=normalized,
                rate_limits=rate_limits,
                latency_ms=elapsed_ms_since(t_start),
                checked_at=utc_now_iso(),
                traces=traces,
            )

        if k_status in (404, 405):
            ak_status, ak_json, ak_headers, ak_trace = await self.safe_request(
                client,
                "GET",
                f"{v1_base}/auth/key",
                headers=headers,
                extra_secrets=(api_key,),
            )
            traces.append(ak_trace)
            if rate_limits is None:
                rate_limits = self.extract_rate_limits(ak_headers, source=f"GET {v1_base}/auth/key")
            if ak_status == 401:
                return CheckResult(
                    status="unauthorized",
                    status_reason=f"OpenRouter API key không hợp lệ (HTTP 401): {ak_trace.error or 'Unauthorized'}",
                    detected_provider=self.provider_name,
                    normalized_base_url=normalized,
                    rate_limits=rate_limits,
                    latency_ms=elapsed_ms_since(t_start),
                    checked_at=utc_now_iso(),
                    traces=traces,
                )
            if ak_status == 403:
                return CheckResult(
                    status="forbidden",
                    status_reason=f"OpenRouter API key bị từ chối quyền (HTTP 403): {ak_trace.error or 'Forbidden'}",
                    detected_provider=self.provider_name,
                    normalized_base_url=normalized,
                    rate_limits=rate_limits,
                    latency_ms=elapsed_ms_since(t_start),
                    checked_at=utc_now_iso(),
                    traces=traces,
                )
            k_status, k_json, k_trace = ak_status, ak_json, ak_trace

        key_ok = k_status is not None and 200 <= k_status < 300 and isinstance(k_json, dict)
        key_data: dict[str, Any] = {}
        if key_ok:
            key_data = k_json.get("data") if isinstance(k_json.get("data"), dict) else k_json

        key_limit = to_float(key_data.get("limit")) if key_ok else None
        key_remaining = to_float(key_data.get("limit_remaining")) if key_ok else None
        key_usage = to_float(key_data.get("usage")) if key_ok else None
        is_free_tier = key_data.get("is_free_tier") if isinstance(key_data.get("is_free_tier"), bool) else None
        expires_at = timestamp_to_iso(key_data.get("expires_at")) if key_ok else None

        # 2. GET {v1_base}/credits (when key limit is null, for account credits, or if /key didn't return data)
        acct_total: float | None = None
        acct_used: float | None = None
        acct_remaining: float | None = None
        credits_ok = False
        c_status, c_json, c_headers, c_trace = await self.safe_request(
            client,
            "GET",
            f"{v1_base}/credits",
            headers=headers,
            extra_secrets=(api_key,),
        )
        traces.append(c_trace)
        if rate_limits is None:
            rate_limits = self.extract_rate_limits(c_headers, source=f"GET {v1_base}/credits")

        if c_status is not None and 200 <= c_status < 300 and isinstance(c_json, dict):
            c_data = c_json.get("data") if isinstance(c_json.get("data"), dict) else c_json
            acct_total = to_float(c_data.get("total_credits"))
            acct_used = to_float(c_data.get("total_usage"))
            if acct_total is not None or acct_used is not None:
                credits_ok = True
                if acct_total is not None and acct_used is not None:
                    acct_remaining = round(max(0.0, acct_total - acct_used), 6)

        # 3. GET {v1_base}/models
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

        if not key_ok and not credits_ok:
            if m_status == 401 or (c_status == 401 and not models_ok):
                return CheckResult(
                    status="unauthorized",
                    status_reason="OpenRouter API key không hợp lệ (HTTP 401).",
                    detected_provider=self.provider_name,
                    normalized_base_url=normalized,
                    rate_limits=rate_limits,
                    latency_ms=elapsed_ms_since(t_start),
                    checked_at=utc_now_iso(),
                    traces=traces,
                )
            if m_status == 403 or (c_status == 403 and not models_ok):
                return CheckResult(
                    status="forbidden",
                    status_reason="OpenRouter API key bị từ chối quyền (HTTP 403).",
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
                    status_reason=(
                        f"Lấy được {len(models)} model từ OpenRouter, nhưng không đọc được /key ({k_trace.summary}) "
                        f"hoặc /credits ({c_trace.summary})."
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
            return CheckResult(
                status="error",
                status_reason=f"Không thể kiểm tra OpenRouter key ({k_trace.error or k_trace.summary}).",
                detected_provider=self.provider_name,
                normalized_base_url=normalized,
                rate_limits=rate_limits,
                latency_ms=elapsed_ms_since(t_start),
                checked_at=utc_now_iso(),
                traces=traces,
            )

        note_parts: list[str] = []
        if is_free_tier is not None:
            note_parts.append(f"is_free_tier={str(is_free_tier).lower()}")

        raw_rl = key_data.get("rate_limit") if isinstance(key_data, dict) else None
        if isinstance(raw_rl, dict):
            reqs = raw_rl.get("requests")
            interval = raw_rl.get("interval")
            if reqs is not None and interval:
                note_parts.append(f"key_rate_limit={reqs}/{interval}")

        quota: QuotaInfo
        if key_limit is not None:
            remaining = (
                key_remaining
                if key_remaining is not None
                else (round(max(0.0, key_limit - key_usage), 6) if key_usage is not None else None)
            )
            if credits_ok:
                acct_bits: list[str] = []
                if acct_remaining is not None:
                    acct_bits.append(f"remaining={format_raw_number(acct_remaining)}")
                if acct_total is not None:
                    acct_bits.append(f"total={format_raw_number(acct_total)}")
                if acct_used is not None:
                    acct_bits.append(f"used={format_raw_number(acct_used)}")
                if acct_bits:
                    note_parts.append(f"Account credits: {', '.join(acct_bits)} USD")
            quota = QuotaInfo(
                total=key_limit,
                used=key_usage,
                remaining=remaining,
                unlimited=False,
                currency="USD",
                unit_note="; ".join(note_parts) if note_parts else "Per-key spending limit",
                expires_at=expires_at,
            )
            reason = "Đã đọc hạn mức OpenRouter theo giới hạn của key (/key)."
        elif credits_ok:
            note_parts.insert(0, "Key không đặt limit riêng (limit=null), hiển thị số dư tài khoản (/credits)")
            if key_usage is not None:
                note_parts.append(f"key_usage={format_raw_number(key_usage)} USD")
            quota = QuotaInfo(
                total=acct_total,
                used=acct_used,
                remaining=acct_remaining,
                unlimited=False,
                currency="USD",
                unit_note="; ".join(note_parts),
                expires_at=expires_at,
            )
            reason = "Key không đặt limit riêng (limit=null); đã đọc số dư tài khoản qua /credits."
        else:
            note_parts.insert(0, "Key không đặt limit riêng (limit=null); không đọc được /credits")
            quota = QuotaInfo(
                total=None,
                used=key_usage,
                remaining=None,
                unlimited=False,
                currency="USD",
                unit_note="; ".join(note_parts),
                expires_at=expires_at,
            )
            reason = f"Đọc được thông tin sử dụng key từ /key; endpoint /credits không khả dụng ({c_trace.summary})."

        return CheckResult(
            status="ok_quota",
            status_reason=reason,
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

    async def probe_rate_limits(
        self,
        client: httpx.AsyncClient,
        base_url: str,
        api_key: str,
        custom_config: CustomEndpointConfig | None = None,
        model: str | None = None,
    ) -> CheckResult:
        """Send an opt-in minimal chat completion probe on OpenRouter."""
        normalized = strip_endpoint_suffix(base_url)
        _, v1_base = split_v1_root(normalized)
        return await self._probe_openai_chat(
            client,
            normalized,
            v1_base,
            api_key,
            model=model,
        )
