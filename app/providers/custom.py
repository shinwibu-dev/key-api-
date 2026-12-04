"""Configurable custom quota endpoint adapter."""

from __future__ import annotations

import time
from typing import Any

import httpx

from app.models import CheckResult, CustomEndpointConfig, EndpointTrace, QuotaInfo
from app.providers.base import (
    BaseProvider,
    elapsed_ms_since,
    format_raw_number,
    utc_now_iso,
    validate_http_url,
)
from app.url_utils import extract_json_path, split_v1_root, strip_endpoint_suffix, to_float


class CustomProvider(BaseProvider):
    """Adapter querying a user-supplied quota URL and JSON path mapping."""

    provider_name = "custom"

    @staticmethod
    def _build_auth(
        cfg: CustomEndpointConfig,
        api_key: str,
    ) -> tuple[dict[str, str], dict[str, Any], tuple[str, ...]]:
        headers: dict[str, str] = {"Accept": "application/json"}
        params: dict[str, Any] = {}
        extra_secret_params: list[str] = ["key", "api_key", "token", "apikey", "access_token", "secret"]

        raw_name = (cfg.auth_name or "").strip()
        if cfg.auth_mode == "bearer":
            header_name = raw_name or "Authorization"
            headers[header_name] = f"Bearer {api_key}"
        elif cfg.auth_mode == "x-api-key":
            header_name = "x-api-key" if raw_name.lower() in ("", "authorization") else raw_name
            headers[header_name] = api_key
        elif cfg.auth_mode == "header":
            header_name = raw_name or "X-API-Key"
            headers[header_name] = api_key
        elif cfg.auth_mode == "query":
            param_name = "key" if raw_name.lower() in ("", "authorization") else raw_name
            params[param_name] = api_key
            if param_name not in extra_secret_params:
                extra_secret_params.append(param_name)

        return headers, params, tuple(extra_secret_params)

    async def check(
        self,
        client: httpx.AsyncClient,
        base_url: str,
        api_key: str,
        custom_config: CustomEndpointConfig | None = None,
    ) -> CheckResult:
        """Query custom_config.quota_url and extract quota values by dot path."""
        t_start = time.perf_counter()
        normalized = strip_endpoint_suffix(base_url)

        if custom_config is None:
            return CheckResult(
                status="error",
                status_reason="Thiếu cấu hình custom_config cho provider 'custom'.",
                detected_provider=self.provider_name,
                normalized_base_url=normalized,
                latency_ms=elapsed_ms_since(t_start),
                checked_at=utc_now_iso(),
            )

        try:
            quota_url = validate_http_url(custom_config.quota_url)
        except ValueError as exc:
            return CheckResult(
                status="error",
                status_reason=f"Quota URL tùy chỉnh không hợp lệ: {exc}",
                detected_provider=self.provider_name,
                normalized_base_url=normalized,
                latency_ms=elapsed_ms_since(t_start),
                checked_at=utc_now_iso(),
            )

        divisor = custom_config.unit_divisor
        if divisor <= 0:
            return CheckResult(
                status="error",
                status_reason="Hệ số chia (unit_divisor) phải lớn hơn 0.",
                detected_provider=self.provider_name,
                normalized_base_url=normalized,
                latency_ms=elapsed_ms_since(t_start),
                checked_at=utc_now_iso(),
            )

        method = (custom_config.http_method or "GET").strip().upper()
        if method not in ("GET", "POST"):
            method = "GET"
        headers, params, secret_query_names = self._build_auth(custom_config, api_key)
        status, json_data, resp_headers, trace = await self.safe_request(
            client,
            method,
            quota_url,
            headers=headers,
            params=params or None,
            secret_query_names=secret_query_names,
            extra_secrets=(api_key,),
        )
        traces: list[EndpointTrace] = [trace]
        rate_limits = self.extract_rate_limits(resp_headers, source=f"{method} {trace.url}")

        if status == 401:
            return CheckResult(
                status="unauthorized",
                status_reason=f"Endpoint tùy chỉnh từ chối xác thực (HTTP 401): {trace.error or 'Unauthorized'}",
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
                status_reason=f"Endpoint tùy chỉnh từ chối quyền truy cập (HTTP 403): {trace.error or 'Forbidden'}",
                detected_provider=self.provider_name,
                normalized_base_url=normalized,
                rate_limits=rate_limits,
                latency_ms=elapsed_ms_since(t_start),
                checked_at=utc_now_iso(),
                traces=traces,
            )
        if status is None or not (200 <= status < 300):
            return CheckResult(
                status="error",
                status_reason=f"Lỗi gọi endpoint tùy chỉnh ({trace.error or trace.summary}).",
                detected_provider=self.provider_name,
                normalized_base_url=normalized,
                rate_limits=rate_limits,
                latency_ms=elapsed_ms_since(t_start),
                checked_at=utc_now_iso(),
                traces=traces,
            )

        if json_data is None:
            return CheckResult(
                status="error",
                status_reason="Endpoint tùy chỉnh trả về HTTP 200 nhưng phản hồi không phải JSON hợp lệ.",
                detected_provider=self.provider_name,
                normalized_base_url=normalized,
                rate_limits=rate_limits,
                latency_ms=elapsed_ms_since(t_start),
                checked_at=utc_now_iso(),
                traces=traces,
            )

        raw_total = to_float(extract_json_path(json_data, custom_config.total_path)) if custom_config.total_path.strip() else None
        raw_used = to_float(extract_json_path(json_data, custom_config.used_path)) if custom_config.used_path.strip() else None
        raw_remaining = (
            to_float(extract_json_path(json_data, custom_config.remaining_path))
            if custom_config.remaining_path.strip()
            else None
        )

        total = round(raw_total / divisor, 6) if raw_total is not None else None
        used = round(raw_used / divisor, 6) if raw_used is not None else None
        remaining = round(raw_remaining / divisor, 6) if raw_remaining is not None else None

        currency = ""
        if custom_config.currency_path.strip():
            raw_curr = extract_json_path(json_data, custom_config.currency_path)
            if raw_curr is not None and not isinstance(raw_curr, (dict, list)):
                currency = str(raw_curr).strip()

        if total is None and used is None and remaining is None:
            return CheckResult(
                status="error",
                status_reason=(
                    "Endpoint tùy chỉnh trả về HTTP 200 nhưng không trích xuất được giá trị số nào "
                    "theo total_path / used_path / remaining_path. Hãy kiểm tra raw_json trong Inspector."
                ),
                detected_provider=self.provider_name,
                normalized_base_url=normalized,
                rate_limits=rate_limits,
                latency_ms=elapsed_ms_since(t_start),
                checked_at=utc_now_iso(),
                traces=traces,
            )

        note_parts: list[str] = []
        if divisor != 1.0:
            raw_bits: list[str] = []
            if raw_total is not None:
                raw_bits.append(f"total={format_raw_number(raw_total)}")
            if raw_used is not None:
                raw_bits.append(f"used={format_raw_number(raw_used)}")
            if raw_remaining is not None:
                raw_bits.append(f"remaining={format_raw_number(raw_remaining)}")
            note_parts.append(f"Raw: {', '.join(raw_bits)} (÷{format_raw_number(divisor)})")

        quota = QuotaInfo(
            total=total,
            used=used,
            remaining=remaining,
            unlimited=False,
            currency=currency,
            unit_note="; ".join(note_parts),
        )
        return CheckResult(
            status="ok_quota",
            status_reason="Đã đọc hạn mức từ endpoint tùy chỉnh.",
            detected_provider=self.provider_name,
            normalized_base_url=normalized,
            quota=quota,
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
        """Attempt OpenAI-compatible chat completion probe against {v1_base}/chat/completions."""
        normalized = strip_endpoint_suffix(base_url)
        _, v1_base = split_v1_root(normalized)
        return await self._probe_openai_chat(
            client,
            normalized,
            v1_base,
            api_key,
            model=model,
        )
