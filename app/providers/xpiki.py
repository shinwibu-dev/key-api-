"""XPiki API key-status, credit quota, rate-limits, and models adapter."""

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


_XPIKI_UNITS_PER_CREDIT = 10_000.0


class XpikiProvider(BaseProvider):
    """Adapter for XPiki (/v1/models, POST /api/public/key-status, /key-status/usage)."""

    provider_name = "xpiki"

    @staticmethod
    def _parse_key_status(
        json_data: Any,
        source_url: str,
    ) -> tuple[QuotaInfo | None, RateLimitInfo | None, bool, bool, list[str]]:
        """Parse XPiki /api/public/key-status payload.

        Returns (quota, rate_limits, is_disabled_or_expired, is_ok_code, note_parts).
        """
        if not isinstance(json_data, dict) or json_data.get("code") != 0:
            return None, None, False, False, []
        data = json_data.get("data")
        if not isinstance(data, dict):
            return None, None, False, False, []

        raw_limit = to_float(data.get("quota_limit"))
        raw_used = to_float(data.get("quota_used"))
        used_today_raw = to_float(data.get("used_today"))

        unlimited = raw_limit is not None and raw_limit <= 0
        total_credits: float | None = None
        used_credits: float | None = (
            round(raw_used / _XPIKI_UNITS_PER_CREDIT, 4) if raw_used is not None else None
        )
        remaining_credits: float | None = None
        raw_avail: float | None = None

        if raw_limit is not None and not unlimited:
            total_credits = round(raw_limit / _XPIKI_UNITS_PER_CREDIT, 4)
            used_for_diff = raw_used if raw_used is not None else 0.0
            raw_avail = max(0.0, raw_limit - used_for_diff)
            remaining_credits = round(raw_avail / _XPIKI_UNITS_PER_CREDIT, 4)

        note_parts: list[str] = []
        raw_bits: list[str] = []
        if raw_limit is not None:
            raw_bits.append(f"limit={format_raw_number(raw_limit)}")
        if raw_used is not None:
            raw_bits.append(f"used={format_raw_number(raw_used)}")
        if raw_avail is not None:
            raw_bits.append(f"avail={format_raw_number(raw_avail)}")
        if raw_bits:
            note_parts.append(f"Raw units: {', '.join(raw_bits)} (÷10,000 = credits)")

        if used_today_raw is not None:
            used_today_credits = round(used_today_raw / _XPIKI_UNITS_PER_CREDIT, 4)
            note_parts.append(f"used_today={format_raw_number(used_today_credits)} credits")

        # Effective RPM / TPM are raw integer counts (<= 0 means unlimited).
        eff_rpm = to_float(data.get("effective_rpm"))
        eff_tpm = to_float(data.get("effective_tpm"))
        rpm_limit = int(eff_rpm) if (eff_rpm is not None and eff_rpm > 0) else None
        tpm_limit = int(eff_tpm) if (eff_tpm is not None and eff_tpm > 0) else None

        if eff_rpm is not None and eff_rpm <= 0:
            note_parts.append("RPM=unlimited")
        if eff_tpm is not None and eff_tpm <= 0:
            note_parts.append("TPM=unlimited")

        rate_limits: RateLimitInfo | None = None
        if rpm_limit is not None or tpm_limit is not None:
            rate_limits = RateLimitInfo(
                rpm_limit=rpm_limit,
                tpm_limit=tpm_limit,
                source=source_url,
            )

        # Optional token estimate from conversion.models[0].
        conv = data.get("conversion")
        if raw_avail is not None and isinstance(conv, dict):
            conv_models = conv.get("models")
            if isinstance(conv_models, list) and conv_models and isinstance(conv_models[0], dict):
                first_model = conv_models[0]
                input_price = to_float(first_model.get("input_price_per_1m"))
                model_label = str(
                    first_model.get("slug")
                    or first_model.get("display_name")
                    or first_model.get("model")
                    or first_model.get("id")
                    or ""
                ).strip()
                if input_price is not None and input_price > 0:
                    est_tokens = int(round((raw_avail / input_price) * 1_000_000))
                    prefix = f"est_tokens({model_label})" if model_label else "est_tokens"
                    note_parts.append(f"{prefix}≈{est_tokens:,}")

        enabled_flag = data.get("enabled")
        status_flags = data.get("status_flags")
        expired_flag = status_flags.get("expired") is True if isinstance(status_flags, dict) else False
        quota_exhausted_flag = (
            status_flags.get("quota_exhausted") is True if isinstance(status_flags, dict) else False
        )
        if quota_exhausted_flag:
            note_parts.append("quota_exhausted=true")
        is_blocked = (enabled_flag is False) or expired_flag

        expires_at = timestamp_to_iso(data.get("expires_at"))

        quota: QuotaInfo | None = None
        if unlimited or total_credits is not None or used_credits is not None:
            quota = QuotaInfo(
                total=total_credits,
                used=used_credits,
                remaining=remaining_credits,
                unlimited=unlimited,
                currency="credits",
                unit_note="; ".join(note_parts),
                expires_at=expires_at,
            )

        return quota, rate_limits, is_blocked, True, note_parts

    async def check(
        self,
        client: httpx.AsyncClient,
        base_url: str,
        api_key: str,
        custom_config: CustomEndpointConfig | None = None,
    ) -> CheckResult:
        """Query /v1/models, POST /api/public/key-status, and optional /key-status/usage."""
        t_start = time.perf_counter()
        normalized = strip_endpoint_suffix(base_url)
        root, v1_base = split_v1_root(normalized)
        headers = {"Authorization": f"Bearer {api_key}", "Accept": "application/json"}

        traces: list[EndpointTrace] = []
        models: list[str] = []
        models_ok = False
        rate_limits: RateLimitInfo | None = None

        # 1. GET {v1_base}/models
        m_status, m_json, m_headers, m_trace = await self.safe_request(
            client,
            "GET",
            f"{v1_base}/models",
            headers=headers,
            extra_secrets=(api_key,),
        )
        traces.append(m_trace)
        header_rl = self.extract_rate_limits(m_headers, source=f"GET {v1_base}/models")
        if m_status is not None and 200 <= m_status < 300:
            models_ok = True
            models = extract_model_ids(m_json)

        # 2. POST {root}/api/public/key-status (no body)
        key_status_url = f"{root}/api/public/key-status"
        k_status, k_json, k_headers, k_trace = await self.safe_request(
            client,
            "POST",
            key_status_url,
            headers=headers,
            extra_secrets=(api_key,),
        )
        traces.append(k_trace)
        if header_rl is None:
            header_rl = self.extract_rate_limits(k_headers, source=f"POST {key_status_url}")

        quota: QuotaInfo | None = None
        is_blocked = False
        ok_code = False
        note_parts: list[str] = []

        if k_status is not None and 200 <= k_status < 300:
            quota, ks_rl, is_blocked, ok_code, note_parts = self._parse_key_status(
                k_json,
                source_url=f"POST {key_status_url}",
            )
            rate_limits = ks_rl if ks_rl is not None else header_rl
        else:
            rate_limits = header_rl

        if ok_code:
            # 3. Optional GET {root}/api/public/key-status/usage?days=14&top_n=8 (non-fatal)
            u_status, u_json, _, u_trace = await self.safe_request(
                client,
                "GET",
                f"{root}/api/public/key-status/usage",
                headers=headers,
                params={"days": 14, "top_n": 8},
                extra_secrets=(api_key,),
            )
            traces.append(u_trace)
            if (
                u_status is not None
                and 200 <= u_status < 300
                and isinstance(u_json, dict)
                and u_json.get("code", 0) == 0
            ):
                u_data = u_json.get("data") if isinstance(u_json.get("data"), dict) else u_json
                overall = u_data.get("overall") if isinstance(u_data, dict) else None
                if isinstance(overall, dict) and overall.get("requests") is not None:
                    note_parts.append(f"14d_requests={overall.get('requests')}")
                    if quota is not None:
                        quota = quota.model_copy(update={"unit_note": "; ".join(note_parts)})

            if is_blocked:
                data = k_json["data"]
                reasons: list[str] = []
                if data.get("enabled") is False:
                    reasons.append("key đã bị tắt (enabled=false)")
                flags = data.get("status_flags")
                if isinstance(flags, dict) and flags.get("expired") is True:
                    reasons.append("key đã hết hạn (expired=true)")
                detail = ", ".join(reasons) or "key bị khóa"
                return CheckResult(
                    status="forbidden",
                    status_reason=f"XPiki API key không khả dụng: {detail}.",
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

            flags = k_json["data"].get("status_flags")
            quota_exhausted = isinstance(flags, dict) and flags.get("quota_exhausted") is True
            ok_reason = (
                "Đã đọc hạn mức credits XPiki: key đã dùng hết hạn mức (quota_exhausted=true)."
                if quota_exhausted
                else "Đã đọc hạn mức credits và giới hạn tốc độ từ XPiki /api/public/key-status."
            )
            return CheckResult(
                status="ok_quota",
                status_reason=ok_reason,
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

        if m_status == 401 and k_status == 401:
            return CheckResult(
                status="unauthorized",
                status_reason=f"XPiki API key không hợp lệ (HTTP 401 từ /models và /key-status).",
                detected_provider=self.provider_name,
                normalized_base_url=normalized,
                rate_limits=rate_limits,
                latency_ms=elapsed_ms_since(t_start),
                checked_at=utc_now_iso(),
                traces=traces,
            )

        if not models_ok and k_status == 401:
            return CheckResult(
                status="unauthorized",
                status_reason=f"XPiki API key bị từ chối (HTTP 401): {k_trace.error or 'Unauthorized'}",
                detected_provider=self.provider_name,
                normalized_base_url=normalized,
                rate_limits=rate_limits,
                latency_ms=elapsed_ms_since(t_start),
                checked_at=utc_now_iso(),
                traces=traces,
            )

        if not models_ok and (k_status == 403 or m_status == 403):
            return CheckResult(
                status="forbidden",
                status_reason=f"XPiki API key bị từ chối quyền truy cập (HTTP 403): {k_trace.error or m_trace.error or 'Forbidden'}",
                detected_provider=self.provider_name,
                normalized_base_url=normalized,
                rate_limits=rate_limits,
                latency_ms=elapsed_ms_since(t_start),
                checked_at=utc_now_iso(),
                traces=traces,
            )

        if models_ok:
            msg = (
                k_json.get("message")
                if isinstance(k_json, dict) and k_json.get("message")
                else (k_trace.error or k_trace.summary)
            )
            return CheckResult(
                status="ok_models_only",
                status_reason=(
                    f"Lấy được {len(models)} model từ XPiki, nhưng không đọc được /api/public/key-status ({msg})."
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
            status_reason=f"Không thể kiểm tra XPiki API key ({k_trace.error or m_trace.error or k_trace.summary}).",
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
        """Send an opt-in minimal chat completion probe on XPiki."""
        normalized = strip_endpoint_suffix(base_url)
        _, v1_base = split_v1_root(normalized)
        return await self._probe_openai_chat(
            client,
            normalized,
            v1_base,
            api_key,
            model=model,
        )
