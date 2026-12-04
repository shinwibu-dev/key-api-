"""Google Gemini API models and opt-in generateContent probe adapter."""

from __future__ import annotations

import time
from typing import Any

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


_GEMINI_PREFS: tuple[str, ...] = (
    "gemini-2.5-flash-lite",
    "gemini-2.5-flash",
    "gemini-2.0-flash-lite",
    "gemini-2.0-flash",
    "gemini-1.5-flash",
    "flash-lite",
    "flash",
)


class GeminiProvider(BaseProvider):
    """Adapter for Google Gemini REST API (x-goog-api-key header only)."""

    provider_name = "gemini"

    @staticmethod
    def _v1beta_base(normalized_base: str) -> str:
        root, _ = split_v1_root(normalized_base)
        low = root.lower()
        if low.endswith("/v1beta"):
            return root
        if low.endswith("/v1alpha"):
            return f"{root[:-8]}/v1beta"
        return f"{root}/v1beta"

    @staticmethod
    def _headers(api_key: str) -> dict[str, str]:
        return {
            "x-goog-api-key": api_key,
            "Accept": "application/json",
        }

    @staticmethod
    def _is_invalid_api_key_400(status: int | None, json_data: Any) -> bool:
        if status != 400 or not isinstance(json_data, dict):
            return False
        err = json_data.get("error")
        if not isinstance(err, dict):
            return False
        details = err.get("details")
        if isinstance(details, list):
            for detail in details:
                if isinstance(detail, dict) and detail.get("reason") == "API_KEY_INVALID":
                    return True
        msg = str(err.get("message") or "").lower()
        return "api key not valid" in msg or "api_key_invalid" in msg

    @staticmethod
    def _extract_generatable_models(json_data: Any) -> list[str]:
        """Extract models that advertise generateContent support if available."""
        if not isinstance(json_data, dict) or not isinstance(json_data.get("models"), list):
            return extract_model_ids(json_data)
        preferred: list[str] = []
        for item in json_data["models"]:
            if not isinstance(item, dict):
                continue
            methods = item.get("supportedGenerationMethods")
            if isinstance(methods, list) and "generateContent" not in methods:
                continue
            name = item.get("name") or item.get("id")
            if isinstance(name, str) and name.strip():
                cleaned = name.strip()
                if cleaned.startswith("models/"):
                    cleaned = cleaned[len("models/") :]
                if cleaned not in preferred:
                    preferred.append(cleaned)
        return preferred if preferred else extract_model_ids(json_data)

    async def check(
        self,
        client: httpx.AsyncClient,
        base_url: str,
        api_key: str,
        custom_config: CustomEndpointConfig | None = None,
    ) -> CheckResult:
        """Validate Gemini API key via GET /v1beta/models using x-goog-api-key header."""
        t_start = time.perf_counter()
        normalized = strip_endpoint_suffix(base_url)
        v1beta_base = self._v1beta_base(normalized)
        models_url = f"{v1beta_base}/models"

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

        if status == 401 or self._is_invalid_api_key_400(status, json_data):
            return CheckResult(
                status="unauthorized",
                status_reason=f"Google Gemini API key không hợp lệ (HTTP {status}): {trace.error or 'Unauthorized'}",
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
                status_reason=f"Google Gemini API key bị từ chối quyền (HTTP 403): {trace.error or 'Forbidden'}",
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
                    f"Google Gemini API key hợp lệ (lấy được {len(models)} model), nhưng Gemini API không cung cấp "
                    "endpoint đọc số dư/hạn mức theo API key. Có thể dùng Probe RPM/TPM để kiểm tra khả năng sinh text."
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
            status_reason=f"Không thể kiểm tra Google Gemini API key ({trace.error or trace.summary}).",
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
        """Send an opt-in minimal POST /v1beta/models/{model}:generateContent (maxOutputTokens=1)."""
        t_start = time.perf_counter()
        normalized = strip_endpoint_suffix(base_url)
        v1beta_base = self._v1beta_base(normalized)
        headers = self._headers(api_key)

        traces: list[EndpointTrace] = []
        models: list[str] = []
        rate_limits: RateLimitInfo | None = None

        chosen_model = model.strip() if isinstance(model, str) and model.strip() else None
        if chosen_model and chosen_model.startswith("models/"):
            chosen_model = chosen_model[len("models/") :]

        if not chosen_model:
            models_url = f"{v1beta_base}/models"
            m_status, m_json, m_headers, m_trace = await self.safe_request(
                client,
                "GET",
                models_url,
                headers=headers,
                extra_secrets=(api_key,),
            )
            traces.append(m_trace)
            rate_limits = self.extract_rate_limits(m_headers, source=f"GET {models_url}")

            if m_status == 401 or self._is_invalid_api_key_400(m_status, m_json):
                return CheckResult(
                    status="unauthorized",
                    status_reason=f"Google Gemini API key không hợp lệ (HTTP {m_status}): {m_trace.error or 'Unauthorized'}",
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
                    status_reason=f"Google Gemini API key bị từ chối quyền (HTTP 403): {m_trace.error or 'Forbidden'}",
                    detected_provider=self.provider_name,
                    normalized_base_url=normalized,
                    rate_limits=rate_limits,
                    latency_ms=elapsed_ms_since(t_start),
                    checked_at=utc_now_iso(),
                    traces=traces,
                )

            models = extract_model_ids(m_json)
            generatable = self._extract_generatable_models(m_json)
            chosen_model = pick_lightweight_model(generatable, extra_preferences=_GEMINI_PREFS)
            if not chosen_model:
                return CheckResult(
                    status="error",
                    status_reason=(
                        f"Không lấy được danh sách model Gemini để probe ({m_trace.error or m_trace.summary}). "
                        "Hãy nhập tên model thủ công."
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

        probe_url = f"{v1beta_base}/models/{chosen_model}:generateContent"
        post_headers = {**headers, "Content-Type": "application/json"}
        p_status, p_json, p_headers, p_trace = await self.safe_request(
            client,
            "POST",
            probe_url,
            headers=post_headers,
            json_body={
                "contents": [{"parts": [{"text": "hi"}]}],
                "generationConfig": {"maxOutputTokens": 1},
            },
            extra_secrets=(api_key,),
        )
        traces.append(p_trace)
        post_rl = self.extract_rate_limits(p_headers, source=f"POST {probe_url}")
        if post_rl is not None:
            rate_limits = post_rl

        if p_status is not None and 200 <= p_status < 300:
            reason = (
                f"Đã probe Gemini model '{chosen_model}' và đọc được header giới hạn tốc độ."
                if rate_limits is not None
                else f"Đã probe Gemini model '{chosen_model}' thành công (HTTP {p_status}), nhưng Google không trả về header RPM/TPM qua REST."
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

        if p_status == 401 or self._is_invalid_api_key_400(p_status, p_json):
            return CheckResult(
                status="unauthorized",
                status_reason=f"Probe Gemini bị từ chối xác thực (HTTP {p_status}): {p_trace.error or 'Unauthorized'}",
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
                status_reason=f"Probe Gemini bị chặn quyền (HTTP 403): {p_trace.error or 'Forbidden'}",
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
            status_reason=f"Probe Gemini model '{chosen_model}' thất bại: {p_trace.error or p_trace.summary}",
            detected_provider=self.provider_name,
            normalized_base_url=normalized,
            rate_limits=rate_limits,
            models=models,
            model_count=len(models),
            latency_ms=elapsed_ms_since(t_start),
            checked_at=utc_now_iso(),
            traces=traces,
        )
