"""Shared base provider utilities, safe HTTP execution, and rate-limit parsing."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Iterable, Mapping
from datetime import datetime, timezone
import math
import re
import time
from typing import Any
from urllib.parse import urlsplit

import httpx

from app.models import CheckResult, CustomEndpointConfig, EndpointTrace, QuotaInfo, RateLimitInfo
from app.url_utils import mask_api_key, mask_url_query_secret, strip_endpoint_suffix, to_float, truncate_json_for_trace


_NON_CHAT_MODEL_MARKERS: tuple[str, ...] = (
    "embedding",
    "embed",
    "whisper",
    "tts",
    "dall-e",
    "moderation",
    "transcribe",
    "realtime",
    "audio",
    "imagen",
    "veo",
    "rerank",
    "bge-",
    "babbage",
    "davinci",
)

_LIGHTWEIGHT_MODEL_PREFERENCES: tuple[str, ...] = (
    "gpt-4o-mini",
    "gpt-4.1-mini",
    "gpt-4.1-nano",
    "gpt-5-mini",
    "gpt-5-nano",
    "gpt-3.5-turbo",
    "deepseek-chat",
    "llama-3.1-8b-instant",
    "llama-3.2-1b",
    "llama-3.2-3b",
    "llama3-8b",
    "qwen2.5-7b",
    "qwen-turbo",
    "gemini-2.5-flash-lite",
    "gemini-2.5-flash",
    "gemini-2.0-flash-lite",
    "gemini-2.0-flash",
    "gemini-1.5-flash",
    "claude-3-5-haiku",
    "claude-3-haiku",
    "claude-haiku-4-5",
    "claude-haiku",
    "moonshot-v1-8k",
    "nano",
    "mini",
    "flash-lite",
    "flash",
    "haiku",
    "lite",
    "small",
    "8b",
    "7b",
)

# Expensive or wrong-kind models: only used when no other chat model exists at all.
_EXPENSIVE_MODEL_MARKERS: tuple[str, ...] = (
    "opus",
    "sonnet-4",
    "gpt-5-pro",
    "o1-pro",
    "o3-pro",
    "reasoner",
    "-pro",
    "pro-",
    "ultra",
    "large",
    "70b",
    "72b",
    "235b",
    "405b",
)

_SECRET_QUERY_NAMES: tuple[str, ...] = ("key", "api_key", "token", "apikey", "access_token", "secret")


def utc_now_iso() -> str:
    """Return the current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat()


def elapsed_ms_since(start_perf: float) -> int:
    """Return elapsed whole milliseconds since start_perf."""
    return max(0, int(round((time.perf_counter() - start_perf) * 1000)))


def format_raw_number(value: float | int) -> str:
    """Format a raw numeric value cleanly without unnecessary trailing zeros."""
    if isinstance(value, int) or (isinstance(value, float) and value.is_integer()):
        return str(int(value))
    return f"{value:.6f}".rstrip("0").rstrip(".")


def timestamp_to_iso(value: Any) -> str | None:
    """Convert a Unix timestamp (seconds or milliseconds) or date string to ISO-8601."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, str):
        text = value.strip()
        if not text or text in ("0", "-1"):
            return None
        if text.lstrip("-").isdigit():
            value = int(text)
        else:
            try:
                # Handle float Unix epoch strings without misinterpreting ISO dates.
                if text.replace(".", "", 1).lstrip("-").isdigit() and text.count(".") == 1:
                    value = float(text)
                else:
                    return text
            except ValueError:
                return text
    if isinstance(value, (int, float)):
        if not math.isfinite(value) or value <= 0:
            return None
        seconds = float(value)
        if seconds > 1e11:
            seconds /= 1000.0
        try:
            return datetime.fromtimestamp(seconds, tz=timezone.utc).isoformat()
        except (OverflowError, OSError, ValueError):
            return None
    return None


def _collect_secrets(
    headers: Mapping[str, str] | None,
    params: Mapping[str, Any] | None,
    extra_secrets: Iterable[str] = (),
) -> list[str]:
    """Collect candidate secret tokens from request headers, query params, and extras."""
    secrets: list[str] = []
    if headers:
        for k, v in headers.items():
            if not isinstance(v, str):
                continue
            lk = k.lower()
            if lk in ("authorization", "x-api-key", "x-goog-api-key", "api-key", "x-auth-token"):
                token = v.strip()
                if token.lower().startswith("bearer "):
                    token = token[7:].strip()
                if token:
                    secrets.append(token)
    if params:
        for k, v in params.items():
            if v is not None and k.lower() in _SECRET_QUERY_NAMES:
                token = str(v).strip()
                if token:
                    secrets.append(token)
    for item in extra_secrets:
        if isinstance(item, str) and item.strip():
            secrets.append(item.strip())

    # Deduplicate longest-first to avoid partial masking leaving tails exposed.
    unique = {s for s in secrets if len(s) >= 6}
    return sorted(unique, key=len, reverse=True)


def redact_secrets(text: str, secrets: Iterable[str]) -> str:
    """Replace any literal secret occurrences in text with masked forms."""
    if not text:
        return text
    redacted = text
    for secret in secrets:
        if secret in redacted:
            redacted = redacted.replace(secret, mask_api_key(secret))
    return redacted


def redact_secrets_in_json(data: Any, secrets: list[str], _depth: int = 0) -> Any:
    """Recursively mask any literal secret occurrences inside parsed JSON payloads."""
    if not secrets or _depth >= 32:
        return data
    if isinstance(data, str):
        return redact_secrets(data, secrets)
    if isinstance(data, dict):
        return {k: redact_secrets_in_json(v, secrets, _depth + 1) for k, v in data.items()}
    if isinstance(data, list):
        return [redact_secrets_in_json(item, secrets, _depth + 1) for item in data]
    return data


def _parse_int(value: str | None) -> int | None:
    """Parse a header integer string cleanly."""
    if value is None:
        return None
    text = value.strip()
    if not text:
        return None
    try:
        return int(text)
    except ValueError:
        try:
            f = float(text)
            if math.isfinite(f):
                return int(f)
        except ValueError:
            pass
    return None


def _extract_error_message(json_data: Any, raw_text: str = "") -> str | None:
    """Extract a concise error message from an upstream JSON or text error payload."""
    if isinstance(json_data, dict):
        err = json_data.get("error")
        if isinstance(err, dict):
            msg = err.get("message") or err.get("msg") or err.get("code")
            if msg:
                return str(msg).strip()[:300]
        elif isinstance(err, str) and err.strip():
            return err.strip()[:300]
        for key in ("message", "msg", "detail", "error_msg"):
            val = json_data.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()[:300]
    cleaned = (raw_text or "").strip()
    if cleaned:
        return cleaned[:300]
    return None


def extract_model_ids(json_data: Any) -> list[str]:
    """Extract deduplicated model IDs from OpenAI, Gemini, or list-style payloads."""
    raw_items: list[Any] = []
    if isinstance(json_data, dict):
        if isinstance(json_data.get("data"), list):
            raw_items = json_data["data"]
        elif isinstance(json_data.get("models"), list):
            raw_items = json_data["models"]
    elif isinstance(json_data, list):
        raw_items = json_data

    seen: set[str] = set()
    models: list[str] = []
    for item in raw_items:
        model_id = ""
        if isinstance(item, str):
            model_id = item.strip()
        elif isinstance(item, dict):
            raw_id = item.get("id") or item.get("name") or item.get("model")
            if isinstance(raw_id, str):
                model_id = raw_id.strip()
        if model_id.startswith("models/"):
            model_id = model_id[len("models/") :]
        if model_id and model_id not in seen:
            seen.add(model_id)
            models.append(model_id)
    return models


_REASONING_MODEL_RE = re.compile(r"^(?:o\d|gpt-5)", re.IGNORECASE)


def _probe_token_param(model: str) -> str:
    """Return the token-limit parameter name the given model accepts.

    o-series and gpt-5 reject `max_tokens` with HTTP 400, which made probes fail
    against perfectly healthy keys.
    """
    return "max_completion_tokens" if _REASONING_MODEL_RE.match(model.strip()) else "max_tokens"


def _model_token_match(candidate: str, pref_low: str) -> bool:
    """Match a preference against whole model-name tokens.

    Plain substring matching is wrong here: "mini" is a substring of "gemini-2.5-pro",
    which is how the old code ended up probing the most expensive model available.
    """
    if pref_low in candidate:
        # Faster path, then verify the match sits on a token boundary.
        start = candidate.find(pref_low)
        while start != -1:
            end = start + len(pref_low)
            left_ok = start == 0 or not candidate[start - 1].isalnum()
            right_ok = end == len(candidate) or not candidate[end].isalnum()
            if left_ok and right_ok:
                return True
            start = candidate.find(pref_low, start + 1)
    return False


def pick_lightweight_model(models: list[str], extra_preferences: tuple[str, ...] = ()) -> str | None:
    """Pick the most suitable lightweight chat model for a minimal rate-limit probe.

    Returns None when nothing suitable exists, so the caller asks the user for a model
    instead of silently probing an embedding model or an expensive flagship model.
    """
    if not models:
        return None

    chat_candidates = [
        m for m in models if not any(marker in m.lower() for marker in _NON_CHAT_MODEL_MARKERS)
    ]
    if not chat_candidates:
        return None

    def _is_expensive(name: str) -> bool:
        lowered = name.lower()
        return any(marker in lowered for marker in _EXPENSIVE_MODEL_MARKERS)

    cheap_pool = [m for m in chat_candidates if not _is_expensive(m)]
    pool = cheap_pool or chat_candidates

    preferences = tuple(extra_preferences) + _LIGHTWEIGHT_MODEL_PREFERENCES
    for pref in preferences:
        pref_low = pref.lower()
        for candidate in pool:
            if candidate.lower() == pref_low:
                return candidate
        for candidate in pool:
            if _model_token_match(candidate.lower(), pref_low):
                return candidate

    # Only fall back to an arbitrary model when it is a cheap chat model.
    return pool[0] if cheap_pool else None


class BaseProvider(ABC):
    """Abstract base class for API quota and model providers."""

    provider_name: str = "openai_compat"

    @abstractmethod
    async def check(
        self,
        client: httpx.AsyncClient,
        base_url: str,
        api_key: str,
        custom_config: CustomEndpointConfig | None = None,
    ) -> CheckResult:
        """Check key validity, available models, and quota/balance."""

    async def probe_rate_limits(
        self,
        client: httpx.AsyncClient,
        base_url: str,
        api_key: str,
        custom_config: CustomEndpointConfig | None = None,
        model: str | None = None,
    ) -> CheckResult:
        """Send an opt-in minimal generation request to read RPM/TPM headers."""
        normalized = strip_endpoint_suffix(base_url)
        return CheckResult(
            status="error",
            status_reason=f"Provider '{self.provider_name}' chưa hỗ trợ probe RPM/TPM.",
            detected_provider=self.provider_name,
            normalized_base_url=normalized,
            checked_at=utc_now_iso(),
        )

    @staticmethod
    def extract_rate_limits(headers: Mapping[str, str], source: str = "") -> RateLimitInfo | None:
        """Parse OpenAI, Anthropic, and generic rate-limit headers into RateLimitInfo."""
        if not headers:
            return None
        low = {str(k).lower(): str(v) for k, v in headers.items()}

        rpm_limit = _parse_int(
            low.get("x-ratelimit-limit-requests")
            or low.get("anthropic-ratelimit-requests-limit")
            or low.get("x-ratelimit-limit")
            or low.get("ratelimit-limit")
        )
        rpm_remaining = _parse_int(
            low.get("x-ratelimit-remaining-requests")
            or low.get("anthropic-ratelimit-requests-remaining")
            or low.get("x-ratelimit-remaining")
            or low.get("ratelimit-remaining")
        )
        tpm_limit = _parse_int(
            low.get("x-ratelimit-limit-tokens")
            or low.get("anthropic-ratelimit-tokens-limit")
            or low.get("anthropic-ratelimit-input-tokens-limit")
        )
        tpm_remaining = _parse_int(
            low.get("x-ratelimit-remaining-tokens")
            or low.get("anthropic-ratelimit-tokens-remaining")
            or low.get("anthropic-ratelimit-input-tokens-remaining")
        )
        reset_requests = (
            low.get("x-ratelimit-reset-requests")
            or low.get("anthropic-ratelimit-requests-reset")
            or low.get("x-ratelimit-reset")
            or low.get("ratelimit-reset")
        )
        reset_tokens = (
            low.get("x-ratelimit-reset-tokens")
            or low.get("anthropic-ratelimit-tokens-reset")
            or low.get("anthropic-ratelimit-input-tokens-reset")
        )

        if reset_requests is not None:
            reset_requests = reset_requests.strip() or None
        if reset_tokens is not None:
            reset_tokens = reset_tokens.strip() or None

        if all(
            val is None
            for val in (rpm_limit, rpm_remaining, tpm_limit, tpm_remaining, reset_requests, reset_tokens)
        ):
            return None

        return RateLimitInfo(
            rpm_limit=rpm_limit,
            rpm_remaining=rpm_remaining,
            tpm_limit=tpm_limit,
            tpm_remaining=tpm_remaining,
            reset_requests=reset_requests,
            reset_tokens=reset_tokens,
            source=mask_url_query_secret(source),
        )

    @staticmethod
    def extract_header_quota(
        headers: Mapping[str, str],
        default_currency: str = "tokens",
    ) -> QuotaInfo | None:
        """Parse x-quota-* response headers into QuotaInfo when present."""
        if not headers:
            return None
        low = {str(k).lower(): str(v) for k, v in headers.items()}

        total = to_float(low.get("x-quota-limit"))
        used = to_float(low.get("x-quota-used"))
        remaining = to_float(low.get("x-quota-remaining"))

        if total is None and used is None and remaining is None:
            return None

        if remaining is None and total is not None and used is not None:
            remaining = max(0.0, total - used)

        reset_raw = (low.get("x-quota-reset") or "").strip()
        expires_at = timestamp_to_iso(reset_raw) if reset_raw else None
        qos_raw = (low.get("x-qos") or "").strip()

        note_parts = ["Đọc từ HTTP headers (x-quota-*)"]
        if qos_raw:
            note_parts.append(f"x-qos={qos_raw}")
        if reset_raw:
            note_parts.append(f"x-quota-reset={reset_raw}")

        return QuotaInfo(
            total=total,
            used=used,
            remaining=remaining,
            unlimited=False,
            currency=default_currency,
            unit_note="; ".join(note_parts),
            expires_at=expires_at,
        )

    async def safe_request(
        self,
        client: httpx.AsyncClient,
        method: str,
        url: str,
        headers: dict[str, str] | None = None,
        params: dict[str, Any] | None = None,
        json_body: Any = None,
        *,
        secret_query_names: tuple[str, ...] = _SECRET_QUERY_NAMES,
        extra_secrets: Iterable[str] = (),
    ) -> tuple[int | None, Any, dict[str, str], EndpointTrace]:
        """Execute an HTTP request safely, capturing redacted EndpointTrace."""
        secrets = _collect_secrets(headers, params, extra_secrets=extra_secrets)
        method_up = method.upper().strip()

        try:
            built_url = str(httpx.URL(url, params=params))
        except Exception:
            built_url = url
        masked_url = redact_secrets(
            mask_url_query_secret(built_url, param_names=secret_query_names),
            secrets,
        )

        t0 = time.perf_counter()
        try:
            response = await client.request(
                method=method_up,
                url=url,
                headers=headers,
                params=params,
                json=json_body,
            )
            elapsed_ms = elapsed_ms_since(t0)
            resp_url = redact_secrets(
                mask_url_query_secret(str(response.url), param_names=secret_query_names),
                secrets,
            )
            headers_dict = {k.lower(): v for k, v in response.headers.items()}
            http_status = response.status_code

            json_data: Any = None
            raw_text = ""
            if response.content:
                try:
                    parsed = response.json()
                    json_data = redact_secrets_in_json(parsed, secrets)
                except ValueError:
                    raw_text = redact_secrets(response.text, secrets)

            ok = 200 <= http_status < 300
            err_msg: str | None = None
            if ok:
                summary = f"HTTP {http_status} OK"
                if json_data is None and raw_text:
                    summary = f"HTTP {http_status} OK (non-JSON response)"
            else:
                extracted = _extract_error_message(json_data, raw_text)
                if extracted:
                    err_msg = redact_secrets(extracted, secrets)
                else:
                    err_msg = f"HTTP {http_status} {response.reason_phrase or ''}".strip()
                summary = f"HTTP {http_status}"

            trace = EndpointTrace(
                method=method_up,
                url=resp_url or masked_url,
                http_status=http_status,
                elapsed_ms=elapsed_ms,
                ok=ok,
                summary=summary,
                error=err_msg,
                raw_json=truncate_json_for_trace(json_data) if json_data is not None else None,
            )
            return http_status, json_data, headers_dict, trace

        except httpx.TimeoutException as exc:
            elapsed_ms = elapsed_ms_since(t0)
            err = redact_secrets(f"Timeout ({type(exc).__name__}): {exc}", secrets)
            trace = EndpointTrace(
                method=method_up,
                url=masked_url,
                http_status=None,
                elapsed_ms=elapsed_ms,
                ok=False,
                summary="Hết thời gian chờ (Timeout)",
                error=err,
                raw_json=None,
            )
            return None, None, {}, trace

        except httpx.RequestError as exc:
            elapsed_ms = elapsed_ms_since(t0)
            err = redact_secrets(f"Lỗi kết nối ({type(exc).__name__}): {exc}", secrets)
            trace = EndpointTrace(
                method=method_up,
                url=masked_url,
                http_status=None,
                elapsed_ms=elapsed_ms,
                ok=False,
                summary="Lỗi kết nối mạng",
                error=err,
                raw_json=None,
            )
            return None, None, {}, trace

        except (httpx.InvalidURL, ValueError) as exc:
            elapsed_ms = elapsed_ms_since(t0)
            err = redact_secrets(f"URL không hợp lệ: {exc}", secrets)
            trace = EndpointTrace(
                method=method_up,
                url=masked_url,
                http_status=None,
                elapsed_ms=elapsed_ms,
                ok=False,
                summary="URL yêu cầu không hợp lệ",
                error=err,
                raw_json=None,
            )
            return None, None, {}, trace

    async def _probe_openai_chat(
        self,
        client: httpx.AsyncClient,
        normalized_base_url: str,
        v1_base: str,
        api_key: str,
        *,
        model: str | None = None,
        extra_preferences: tuple[str, ...] = (),
    ) -> CheckResult:
        """Shared opt-in probe against POST {v1_base}/chat/completions with max_tokens=1."""
        t_start = time.perf_counter()
        headers = {
            "Authorization": f"Bearer {api_key}",
            "Accept": "application/json",
            "Content-Type": "application/json",
        }
        traces: list[EndpointTrace] = []
        models: list[str] = []
        rate_limits: RateLimitInfo | None = None

        chosen_model = model.strip() if isinstance(model, str) and model.strip() else None
        if not chosen_model:
            m_status, m_json, m_headers, m_trace = await self.safe_request(
                client,
                "GET",
                f"{v1_base}/models",
                headers={"Authorization": f"Bearer {api_key}", "Accept": "application/json"},
                extra_secrets=(api_key,),
            )
            traces.append(m_trace)
            rate_limits = self.extract_rate_limits(m_headers, source=f"GET {v1_base}/models")

            if m_status == 401:
                return CheckResult(
                    status="unauthorized",
                    status_reason=f"API key không hợp lệ hoặc bị thu hồi (HTTP 401 từ {v1_base}/models).",
                    detected_provider=self.provider_name,
                    normalized_base_url=normalized_base_url,
                    rate_limits=rate_limits,
                    latency_ms=elapsed_ms_since(t_start),
                    checked_at=utc_now_iso(),
                    traces=traces,
                )
            if m_status == 403:
                return CheckResult(
                    status="forbidden",
                    status_reason=f"Truy cập bị từ chối (HTTP 403 từ {v1_base}/models).",
                    detected_provider=self.provider_name,
                    normalized_base_url=normalized_base_url,
                    rate_limits=rate_limits,
                    latency_ms=elapsed_ms_since(t_start),
                    checked_at=utc_now_iso(),
                    traces=traces,
                )
            models = extract_model_ids(m_json)
            chosen_model = pick_lightweight_model(models, extra_preferences=extra_preferences)
            if not chosen_model:
                detail = m_trace.error or m_trace.summary
                return CheckResult(
                    status="error",
                    status_reason=f"Không lấy được danh sách model để probe ({detail}). Hãy chỉ định tên model thủ công.",
                    detected_provider=self.provider_name,
                    normalized_base_url=normalized_base_url,
                    rate_limits=rate_limits,
                    models=models,
                    model_count=len(models),
                    latency_ms=elapsed_ms_since(t_start),
                    checked_at=utc_now_iso(),
                    traces=traces,
                )
        else:
            models = [chosen_model]

        probe_url = f"{v1_base}/chat/completions"
        token_param = _probe_token_param(chosen_model)
        p_status, _, p_headers, p_trace = await self.safe_request(
            client,
            "POST",
            probe_url,
            headers=headers,
            json_body={
                "model": chosen_model,
                "messages": [{"role": "user", "content": "hi"}],
                token_param: 1,
            },
            extra_secrets=(api_key,),
        )
        traces.append(p_trace)

        # Some gateways accept only one of the two names; retry once on a clear 400.
        if p_status == 400 and token_param == "max_tokens":
            param_error = f"{p_trace.error or ''} {p_trace.summary or ''}".lower()
            if "max_tokens" in param_error or "max_completion_tokens" in param_error:
                p_status, _, p_headers, p_trace = await self.safe_request(
                    client,
                    "POST",
                    probe_url,
                    headers=headers,
                    json_body={
                        "model": chosen_model,
                        "messages": [{"role": "user", "content": "hi"}],
                        "max_completion_tokens": 1,
                    },
                    extra_secrets=(api_key,),
                )
                traces.append(p_trace)

        post_rl = self.extract_rate_limits(p_headers, source=f"POST {probe_url}")
        if post_rl is not None:
            rate_limits = post_rl

        if p_status is not None and 200 <= p_status < 300:
            reason = (
                f"Đã probe model '{chosen_model}' và đọc được header RPM/TPM."
                if rate_limits is not None
                else f"Đã probe model '{chosen_model}' thành công (HTTP {p_status}), nhưng server không trả về header rate-limit."
            )
            return CheckResult(
                status="ok_models_only",
                status_reason=reason,
                detected_provider=self.provider_name,
                normalized_base_url=normalized_base_url,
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
                status_reason=f"Probe bị từ chối xác thực (HTTP 401) với model '{chosen_model}'.",
                detected_provider=self.provider_name,
                normalized_base_url=normalized_base_url,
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
                status_reason=f"Probe bị chặn quyền truy cập (HTTP 403) với model '{chosen_model}'.",
                detected_provider=self.provider_name,
                normalized_base_url=normalized_base_url,
                rate_limits=rate_limits,
                models=models,
                model_count=len(models),
                latency_ms=elapsed_ms_since(t_start),
                checked_at=utc_now_iso(),
                traces=traces,
            )

        err_detail = p_trace.error or p_trace.summary
        return CheckResult(
            status="error",
            status_reason=f"Probe model '{chosen_model}' thất bại: {err_detail}",
            detected_provider=self.provider_name,
            normalized_base_url=normalized_base_url,
            rate_limits=rate_limits,
            models=models,
            model_count=len(models),
            latency_ms=elapsed_ms_since(t_start),
            checked_at=utc_now_iso(),
            traces=traces,
        )


def validate_http_url(url: str) -> str:
    """Validate that url is an http/https URL with a valid host without mutating query/path."""
    cleaned = url.strip() if isinstance(url, str) else ""
    if not cleaned:
        raise ValueError("URL không được để trống")
    parsed = urlsplit(cleaned)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"URL không hợp lệ (cần http/https và host): {cleaned!r}")
    return cleaned
