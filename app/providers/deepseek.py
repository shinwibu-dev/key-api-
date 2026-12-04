"""DeepSeek API balance and models adapter."""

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


class DeepSeekProvider(BaseProvider):
    """Adapter for DeepSeek (/user/balance and /models)."""

    provider_name = "deepseek"

    @staticmethod
    def _parse_balance(json_data: Any) -> tuple[QuotaInfo | None, bool | None]:
        """Parse DeepSeek /user/balance response into (QuotaInfo, is_available)."""
        if not isinstance(json_data, dict):
            return None, None
        infos = json_data.get("balance_infos")
        if not isinstance(infos, list) or not infos:
            return None, json_data.get("is_available") if isinstance(json_data.get("is_available"), bool) else None

        valid_entries = [item for item in infos if isinstance(item, dict)]
        if not valid_entries:
            return None, None

        primary = valid_entries[0]
        for entry in valid_entries:
            bal = to_float(entry.get("total_balance"))
            if bal is not None and bal > 0:
                primary = entry
                break

        total_balance = to_float(primary.get("total_balance"))
        if total_balance is None:
            return None, None

        currency = str(primary.get("currency") or "").strip()
        granted = primary.get("granted_balance")
        topped_up = primary.get("topped_up_balance")
        is_available = json_data.get("is_available") if isinstance(json_data.get("is_available"), bool) else None

        note_parts: list[str] = []
        if granted is not None:
            note_parts.append(f"granted_balance={granted}")
        if topped_up is not None:
            note_parts.append(f"topped_up_balance={topped_up}")
        if is_available is not None:
            note_parts.append(f"is_available={str(is_available).lower()}")
        if len(valid_entries) > 1:
            others = [
                f"{e.get('total_balance')} {e.get('currency', '')}".strip()
                for e in valid_entries
                if e is not primary
            ]
            if others:
                note_parts.append(f"other_balances=[{', '.join(others)}]")

        quota = QuotaInfo(
            total=None,
            used=None,
            remaining=total_balance,
            unlimited=False,
            currency=currency,
            unit_note="; ".join(note_parts),
        )
        return quota, is_available

    async def check(
        self,
        client: httpx.AsyncClient,
        base_url: str,
        api_key: str,
        custom_config: CustomEndpointConfig | None = None,
    ) -> CheckResult:
        """Query DeepSeek /user/balance and /models."""
        t_start = time.perf_counter()
        normalized = strip_endpoint_suffix(base_url)
        root, v1_base = split_v1_root(normalized)
        headers = {"Authorization": f"Bearer {api_key}", "Accept": "application/json"}

        traces: list[EndpointTrace] = []
        rate_limits: RateLimitInfo | None = None

        # 1. GET {root}/user/balance
        b_status, b_json, b_headers, b_trace = await self.safe_request(
            client,
            "GET",
            f"{root}/user/balance",
            headers=headers,
            extra_secrets=(api_key,),
        )
        traces.append(b_trace)
        rate_limits = self.extract_rate_limits(b_headers, source=f"GET {root}/user/balance")

        if b_status == 401:
            return CheckResult(
                status="unauthorized",
                status_reason=f"DeepSeek API key không hợp lệ (HTTP 401): {b_trace.error or 'Unauthorized'}",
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
                status_reason=f"DeepSeek API key bị từ chối quyền (HTTP 403): {b_trace.error or 'Forbidden'}",
                detected_provider=self.provider_name,
                normalized_base_url=normalized,
                rate_limits=rate_limits,
                latency_ms=elapsed_ms_since(t_start),
                checked_at=utc_now_iso(),
                traces=traces,
            )

        quota: QuotaInfo | None = None
        is_available: bool | None = None
        if b_status is not None and 200 <= b_status < 300:
            quota, is_available = self._parse_balance(b_json)

        # 2. GET {v1_base}/models (fallback {root}/models)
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

        if m_status in (404, 405) and root != v1_base:
            m_status, m_json, m_headers, m_trace = await self.safe_request(
                client,
                "GET",
                f"{root}/models",
                headers=headers,
                extra_secrets=(api_key,),
            )
            traces.append(m_trace)
            if rate_limits is None:
                rate_limits = self.extract_rate_limits(m_headers, source=f"GET {root}/models")

        models_ok = m_status is not None and 200 <= m_status < 300
        models = extract_model_ids(m_json) if models_ok else []

        if quota is not None:
            reason = "Đã đọc số dư hiện tại từ DeepSeek /user/balance."
            if is_available is False:
                reason = "Đã đọc số dư DeepSeek /user/balance (is_available=false — tài khoản hết số dư hoặc tạm khóa)."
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

        if m_status == 401:
            return CheckResult(
                status="unauthorized",
                status_reason=f"DeepSeek API key không hợp lệ (HTTP 401): {m_trace.error or 'Unauthorized'}",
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
                status_reason=f"DeepSeek API key bị từ chối quyền (HTTP 403): {m_trace.error or 'Forbidden'}",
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
                status_reason=f"Lấy được {len(models)} model từ DeepSeek, nhưng không đọc được /user/balance ({b_trace.summary}).",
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
            status_reason=f"Không thể kiểm tra DeepSeek ({b_trace.error or b_trace.summary}).",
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
        """Send an opt-in minimal chat completion probe on DeepSeek."""
        normalized = strip_endpoint_suffix(base_url)
        _, v1_base = split_v1_root(normalized)
        return await self._probe_openai_chat(
            client,
            normalized,
            v1_base,
            api_key,
            model=model,
            extra_preferences=("deepseek-chat",),
        )
