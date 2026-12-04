"""FastAPI application factory and HTTP endpoints for API Key Quota & Token Checker."""

from __future__ import annotations

import csv
from datetime import datetime, timezone
import io
import json
import os
from pathlib import Path
import re
from typing import Any, Literal
from urllib.parse import urlsplit

from fastapi import Body, FastAPI, HTTPException, Query, Request, Response, status
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
import httpx

from app.engine import CheckEngine
from app.insights import (
    build_calendar,
    daily_usage,
    family_label,
    local_today,
    model_families,
    normalize_model_id,
)
from app.models import (
    AddKeyRequest,
    BatchCheckRequest,
    BulkImportRequest,
    CheckResult,
    CustomEndpointConfig,
    KeyRecordPublic,
    ProbeRequest,
    ProviderType,
    QuickCheckRequest,
    QuickProbeRequest,
    VaultRestoreRequest,
)
from app.url_utils import (
    BEARER_TOKEN_RE,
    SECRET_TOKEN_RE,
    URL_IN_TEXT_RE,
    mask_api_key,
    mask_secrets_in_text,
    mask_url_query_secret,
    sanitize_label,
    strip_endpoint_suffix,
)
from app.vault import VaultManager


_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
_URL_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")
_KEY_PREFIXES = ("sk-", "sk_", "rk-", "pk-", "ds-", "xai-", "csk-", "gsk_", "hf_", "aiza", "nvapi-", "ant-")
_SECRET_TOKEN_RE = SECRET_TOKEN_RE
_BEARER_TOKEN_RE = BEARER_TOKEN_RE
_URL_IN_TEXT_RE = URL_IN_TEXT_RE


_JWT_OR_B64_KEY_RE = re.compile(r"^[A-Za-z0-9_-]{10,}(?:\.[A-Za-z0-9_-]{8,}){1,2}$")
_TLD_HOST_RE = re.compile(
    r"^(?:localhost(?::\d+)?|[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,6}(?::\d+)?)(?:/.*)?$",
    re.IGNORECASE,
)

MAX_BATCH_KEYS = 200
# Host headers accepted by the app. "testserver" is what Starlette's TestClient sends,
# and allows an attacker nothing real: they cannot make DNS resolve it to your box.
_DEFAULT_ALLOWED_HOSTS = ("127.0.0.1", "localhost", "::1", "[::1]", "testserver")


def _allowed_hosts() -> set[str]:
    """Allowed Host header values, extended via QUOTA_ALLOWED_HOSTS (comma separated)."""
    hosts = {h.lower() for h in _DEFAULT_ALLOWED_HOSTS}
    extra = os.environ.get("QUOTA_ALLOWED_HOSTS", "")
    for item in extra.split(","):
        item = item.strip().lower()
        if item:
            hosts.add(item)
    return hosts


def _mask_secrets_in_text(text: str) -> str:
    """Mask URL query secrets, Bearer tokens, and recognizable API key tokens in free text."""
    return mask_secrets_in_text(text)


def _looks_like_secret_token(token: str) -> bool:
    """Return True if a token looks like an API secret rather than a URL or short label."""
    stripped = token.strip()
    if not stripped:
        return False
    lowered = stripped.lower()
    if lowered.startswith(("http://", "https://", "ftp://", "ws://", "wss://")):
        return False
    if lowered.startswith(_KEY_PREFIXES):
        return True
    if _JWT_OR_B64_KEY_RE.match(stripped) and not _TLD_HOST_RE.match(stripped):
        return True
    if not _URL_SCHEME_RE.match(stripped) and "." not in stripped and "/" not in stripped and " " not in stripped:
        return len(stripped) >= 16
    return False


def _looks_like_url_candidate(token: str, peer_token: str | None = None) -> bool:
    """Heuristically identify whether a bulk-import token was intended as a URL."""
    stripped = token.strip()
    if not stripped:
        return False
    if _URL_SCHEME_RE.match(stripped) or "://" in stripped:
        return True
    if stripped.lower().startswith(_KEY_PREFIXES):
        return False
    if stripped.lower().startswith("localhost:") or stripped.lower() == "localhost":
        return True
    if _TLD_HOST_RE.match(stripped):
        if peer_token is None:
            return True
        return _looks_like_secret_token(peer_token)
    return False


def _mask_bulk_part(part: str, is_key: bool) -> str:
    """Mask a single parsed field from a bulk-import line without exposing any secret."""
    stripped = part.strip()
    if not stripped:
        return ""
    if is_key:
        return mask_api_key(stripped)
    if stripped.lower().startswith(("http://", "https://")) or "://" in stripped:
        return mask_url_query_secret(stripped)
    if _looks_like_secret_token(stripped):
        return mask_api_key(stripped)
    return _mask_secrets_in_text(stripped)


def _format_masked_bulk_raw(
    parts: list[str],
    delim: str | None,
    key_indices: set[int],
) -> str:
    """Reconstruct a skipped bulk-import line with all key fields and secret tokens masked."""
    masked_parts = [
        _mask_bulk_part(part, is_key=(idx in key_indices))
        for idx, part in enumerate(parts)
    ]
    if delim == "\t":
        return "\t".join(masked_parts)
    if delim is not None:
        return f" {delim} ".join(masked_parts)
    return masked_parts[0] if masked_parts else ""


def _plausible_opaque_key(token: str) -> bool:
    """Heuristic for a key with no known vendor prefix: long, no spaces, not a URL."""
    stripped = token.strip()
    if len(stripped) < 20 or any(ch.isspace() for ch in stripped):
        return False
    if _looks_like_url_candidate(stripped) or _looks_like_secret_token(stripped):
        return False
    return True


def _classify_two_field_pair(
    first: str,
    second: str,
    has_default_url: bool,
) -> tuple[str, str, str] | None:
    """Decide which field of a two-part bulk line is the API key.

    Returns (url_raw, key_raw, label_raw), or None when the line is genuinely
    ambiguous. Detection is driven by what actually looks like a secret key, never
    by "does this token look like a URL" alone, because guessing wrong writes the
    real API key into the plaintext label column and then to disk.
    """
    if not second:
        # `url |` -> missing key; keep reporting it as such.
        return (first, "", "") if _looks_like_url_candidate(first) else None

    first_is_key = _looks_like_secret_token(first)
    second_is_key = _looks_like_secret_token(second)
    first_is_url = _looks_like_url_candidate(first) and not first_is_key

    if first_is_key and second_is_key:
        return None  # Both look like secrets: refuse to guess.
    if first_is_key:
        return "", first, second
    if second_is_key:
        if first_is_url:
            return first, second, ""
        return "", second, first

    # No recognizable prefix on either side: fall back to shape.
    if first_is_url:
        return first, second, ""

    first_opaque = _plausible_opaque_key(first)
    second_opaque = _plausible_opaque_key(second)
    if has_default_url:
        if second_opaque and not first_opaque:
            return "", second, first
        if first_opaque and not second_opaque:
            return "", first, second
        if first_opaque and second_opaque:
            if len(first) - len(second) >= 6:
                return "", first, second
            if len(second) - len(first) >= 6:
                return "", second, first
            return None
    if first_opaque and not second_opaque:
        return first, second, ""
    return None


def _detect_delimiter(line: str) -> str | None:
    """Select bulk-import line delimiter by precedence: pipe, tab, comma."""
    if "|" in line:
        return "|"
    if "\t" in line:
        return "\t"
    if "," in line:
        return ","
    return None


def _csv_escape_cell(value: Any) -> str:
    """Neutralize spreadsheet formula injection prefixes (=, +, -, @, \\t, \\r)."""
    if value is None:
        return ""
    text = str(value)
    if not text:
        return ""
    if text[0] in _CSV_FORMULA_PREFIXES or text.lstrip(" ")[0:1] in _CSV_FORMULA_PREFIXES:
        return f"'{text}"
    return text


def _merge_probe_result(prev: CheckResult | None, probe: CheckResult) -> CheckResult:
    """Merge a rate-limit probe result into an existing check result without losing quota/models."""
    if prev is None:
        return probe

    merged_quota = probe.quota if probe.quota is not None else prev.quota
    merged_rate_limits = probe.rate_limits if probe.rate_limits is not None else prev.rate_limits

    if prev.models and not probe.models:
        merged_models = list(prev.models)
        merged_model_count = max(prev.model_count, len(merged_models))
    elif prev.models and probe.models:
        merged_models = list(dict.fromkeys([*prev.models, *probe.models]))
        merged_model_count = max(prev.model_count, probe.model_count, len(merged_models))
    else:
        merged_models = list(probe.models)
        merged_model_count = max(probe.model_count, len(merged_models))

    merged_traces = [*prev.traces, *probe.traces][-30:]
    merged_provider = (
        probe.detected_provider
        if probe.detected_provider and probe.detected_provider != "auto"
        else prev.detected_provider
    )
    merged_base_url = probe.normalized_base_url or prev.normalized_base_url

    if probe.status in ("unauthorized", "forbidden", "error"):
        merged_status = probe.status
        merged_reason = probe.status_reason or prev.status_reason
    elif probe.status == "ok_models_only" and prev.status == "ok_quota" and merged_quota is not None:
        merged_status = "ok_quota"
        if prev.status_reason and probe.status_reason and probe.status_reason not in prev.status_reason:
            merged_reason = f"{prev.status_reason} | {probe.status_reason}"
        else:
            merged_reason = prev.status_reason or probe.status_reason
    else:
        merged_status = probe.status
        merged_reason = probe.status_reason or prev.status_reason

    return CheckResult(
        status=merged_status,
        status_reason=merged_reason,
        detected_provider=merged_provider,
        normalized_base_url=merged_base_url,
        quota=merged_quota,
        rate_limits=merged_rate_limits,
        models=merged_models,
        model_count=merged_model_count,
        latency_ms=probe.latency_ms,
        checked_at=probe.checked_at,
        traces=merged_traces,
    )


def _sanitize_validation_errors(errors: list[Any]) -> list[dict[str, Any]]:
    """Redact API key secrets from FastAPI/Pydantic 422 validation error payloads."""
    sanitized: list[dict[str, Any]] = []
    for err in errors:
        item = dict(err)
        loc = item.get("loc", ())
        if any(part == "api_key" for part in loc):
            raw_val = item.get("input")
            item["input"] = mask_api_key(raw_val) if isinstance(raw_val, str) else "***"
        elif isinstance(item.get("input"), dict) and "api_key" in item["input"]:
            redacted = dict(item["input"])
            raw_key = redacted.get("api_key")
            redacted["api_key"] = mask_api_key(raw_key) if isinstance(raw_key, str) else "***"
            item["input"] = redacted
        elif isinstance(item.get("input"), str):
            item["input"] = _mask_secrets_in_text(item["input"])
        sanitized.append(item)
    return sanitized


def _validate_base_url_or_400(raw_url: str) -> str:
    """Validate and normalize a base URL, raising HTTP 400 with masked error text on failure."""
    try:
        return strip_endpoint_suffix(raw_url)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=_mask_secrets_in_text(str(exc)),
        ) from exc


def _require_non_empty_key_or_400(api_key: str) -> str:
    """Strip and validate a non-empty API key, raising HTTP 400 when blank."""
    secret = api_key.strip() if isinstance(api_key, str) else ""
    if not secret:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="API key không được để trống.",
        )
    return secret


def _build_results_csv(records: list[KeyRecordPublic]) -> str:
    """Serialize public key records and check results to formula-safe CSV text (no secrets)."""
    buf = io.StringIO(newline="")
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow([
        "id",
        "label",
        "base_url",
        "provider",
        "detected_provider",
        "masked_key",
        "persist",
        "locked",
        "status",
        "status_reason",
        "quota_total",
        "quota_used",
        "quota_remaining",
        "quota_unlimited",
        "currency",
        "unit_note",
        "expires_at",
        "rpm_limit",
        "rpm_remaining",
        "tpm_limit",
        "tpm_remaining",
        "model_count",
        "models",
        "latency_ms",
        "checked_at",
        "created_at",
    ])

    for rec in records:
        res = rec.last_result
        quota = res.quota if res else None
        rl = res.rate_limits if res else None
        row = [
            rec.id,
            rec.label,
            rec.base_url,
            rec.provider.value,
            res.detected_provider if res else "",
            rec.masked_key,
            rec.persist,
            rec.locked,
            res.status if res else "unchecked",
            res.status_reason if res else "",
            quota.total if quota else "",
            quota.used if quota else "",
            quota.remaining if quota else "",
            quota.unlimited if quota else "",
            quota.currency if quota else "",
            quota.unit_note if quota else "",
            quota.expires_at if quota and quota.expires_at else "",
            rl.rpm_limit if rl and rl.rpm_limit is not None else "",
            rl.rpm_remaining if rl and rl.rpm_remaining is not None else "",
            rl.tpm_limit if rl and rl.tpm_limit is not None else "",
            rl.tpm_remaining if rl and rl.tpm_remaining is not None else "",
            res.model_count if res else "",
            ", ".join(res.models) if res and res.models else "",
            res.latency_ms if res else "",
            res.checked_at if res else "",
            rec.created_at,
        ]
        writer.writerow([_csv_escape_cell(cell) for cell in row])

    return buf.getvalue()


def _strip_trace_raw_json(result: CheckResult | None) -> CheckResult | None:
    """Drop raw_json bodies from traces for list responses (kept for /api/keys/{id})."""
    if result is None:
        return None
    traces = [
        t.model_copy(update={"raw_json": None}) if t.raw_json is not None else t
        for t in result.traces
    ]
    return result.model_copy(update={"traces": traces})


def _summarize_records(records: list[KeyRecordPublic]) -> dict[str, Any]:
    """Aggregate the KPI numbers for a whole record set (not just one page)."""
    counts = {"ok_quota": 0, "ok_models_only": 0, "unauthorized": 0, "forbidden": 0, "error": 0}
    unchecked = 0
    locked = 0
    unlimited = 0
    balances: dict[str, float] = {}

    for rec in records:
        if rec.locked:
            locked += 1
        res = rec.last_result
        if res is None:
            unchecked += 1
            continue
        if res.status in counts:
            counts[res.status] += 1

        quota = res.quota
        if quota is None:
            continue
        if quota.unlimited:
            unlimited += 1
            continue
        remaining = quota.remaining
        if remaining is None and quota.total is not None and quota.used is not None:
            remaining = max(0.0, float(quota.total) - float(quota.used))
        if isinstance(remaining, (int, float)):
            cur = (quota.currency or "N/A").strip().upper() or "N/A"
            balances[cur] = balances.get(cur, 0.0) + float(remaining)

    return {
        "total": len(records),
        "ok_quota": counts["ok_quota"],
        "ok_models_only": counts["ok_models_only"],
        "unauthorized": counts["unauthorized"],
        "forbidden": counts["forbidden"],
        "error": counts["error"],
        "unchecked": unchecked,
        "locked": locked,
        "unlimited": unlimited,
        "balances": [
            {"currency": cur, "remaining": round(val, 6)}
            for cur, val in sorted(balances.items(), key=lambda kv: -kv[1])
        ],
    }


def _origin_is_local(origin: str | None) -> bool:
    """Return True when an Origin header points at the local UI (or is absent)."""
    if not origin:
        return True
    parsed = urlsplit(origin)
    host = (parsed.hostname or "").lower()
    if parsed.scheme in ("file", ""):
        return True
    return host in ("127.0.0.1", "localhost", "::1")


def create_app(
    data_dir: Path | str | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
) -> FastAPI:
    """Create an isolated FastAPI instance with its own VaultManager and CheckEngine."""
    app = FastAPI(title="API Key Quota & Token Checker", version="1.1.0")
    vault = VaultManager(data_dir=data_dir)
    engine = CheckEngine(transport=transport)
    app.state.vault = vault
    app.state.engine = engine

    static_dir = Path(__file__).resolve().parent.parent / "static"
    if static_dir.is_dir():
        app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")

    @app.middleware("http")
    async def _security_headers(request: Request, call_next):
        """Block cross-origin browser writes and add hardening headers to every response."""
        if request.method not in ("GET", "HEAD", "OPTIONS"):
            origin = request.headers.get("origin")
            if origin and not _origin_is_local(origin):
                return JSONResponse(
                    status_code=status.HTTP_403_FORBIDDEN,
                    content={"detail": "Origin không được phép (chống CSRF/DNS-rebinding)."},
                )

        # Host validation runs for every method: DNS-rebinding reads (GET /api/keys)
        # leak just as much as writes do.
        host = (request.headers.get("host") or "").split(":")[0].strip().strip("[]").lower()
        if host and host not in _allowed_hosts():
            return JSONResponse(
                status_code=status.HTTP_403_FORBIDDEN,
                content={"detail": "Host header không hợp lệ (chống DNS-rebinding)."},
            )

        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
            "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
        )
        response.headers.setdefault("Cache-Control", "no-store")
        return response

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        del request
        safe_errors = _sanitize_validation_errors(list(exc.errors()))
        return JSONResponse(
            status_code=422,
            content={"detail": jsonable_encoder(safe_errors)},
        )

    @app.get("/", include_in_schema=False)
    async def index() -> FileResponse:
        index_path = static_dir / "index.html"
        if not index_path.is_file():
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="UI not found")
        return FileResponse(index_path)

    @app.get("/api/health")
    async def health() -> dict[str, Any]:
        vs = vault.vault_status()
        return {
            "ok": True,
            "version": app.version,
            "vault_file": vs.vault_file,
            "key_fingerprint": vs.key_fingerprint,
            "total_count": vs.total_count,
            "locked_count": vs.locked_count,
            "load_warning": vault.last_load_warning,
        }

    @app.get("/api/keys")
    async def list_keys(
        include_traces: bool = Query(default=False, alias="traces"),
        family: str | None = Query(default=None),
        page: int = Query(default=1, ge=1),
        page_size: int = Query(default=25, ge=1, le=200),
        q: str = Query(default=""),
        status_filter: str = Query(default="all", alias="status"),
        persist_filter: str = Query(default="all", alias="persist"),
    ) -> dict[str, Any]:
        """Paginated key list, optionally filtered to one model family.

        `family` matches any family a key serves (not just its primary one), so
        filtering by "Claude Haiku" finds gateways that expose haiku models even
        when their headline model is something else.
        """
        records = vault.list_public()

        family_counts: dict[str, int] = {}
        for rec in records:
            for slug in rec.model_families:
                family_counts[slug] = family_counts.get(slug, 0) + 1

        filtered = records
        if family and family != "all":
            filtered = [rec for rec in filtered if family in rec.model_families]
        # KPI cards describe the family tab as a whole, so they stay stable while
        # the user types in the search box or flips through pages.
        scope = filtered

        if status_filter != "all":
            if status_filter == "locked":
                filtered = [rec for rec in filtered if rec.locked]
            elif status_filter == "unchecked":
                filtered = [rec for rec in filtered if rec.last_result is None]
            else:
                filtered = [
                    rec
                    for rec in filtered
                    if (rec.last_result.status if rec.last_result else None) == status_filter
                ]

        if persist_filter == "fernet":
            filtered = [rec for rec in filtered if rec.persist]
        elif persist_filter == "ram":
            filtered = [rec for rec in filtered if not rec.persist]

        needle = q.strip().lower()
        if needle:
            def _matches(rec: KeyRecordPublic) -> bool:
                models = rec.last_result.models if rec.last_result else []
                haystack = " ".join(
                    str(part)
                    for part in (
                        rec.label,
                        rec.base_url,
                        rec.masked_key,
                        rec.provider.value,
                        rec.last_result.detected_provider if rec.last_result else "",
                        rec.last_result.status_reason if rec.last_result else "",
                        " ".join(rec.model_families),
                        " ".join(models[:60]),
                    )
                    if part
                ).lower()
                return needle in haystack

            filtered = [rec for rec in filtered if _matches(rec)]

        total = len(filtered)
        total_pages = max(1, (total + page_size - 1) // page_size)
        safe_page = min(page, total_pages)
        start = (safe_page - 1) * page_size
        window = filtered[start : start + page_size]

        if not include_traces:
            # raw_json bodies were ~6.7 MB per response for 200 keys; the Inspector
            # fetches them lazily from /api/keys/{id} instead.
            window = [
                rec.model_copy(update={"last_result": _strip_trace_raw_json(rec.last_result)})
                for rec in window
            ]

        families = [
            {"slug": slug, "label": family_label(slug), "count": count}
            for slug, count in sorted(family_counts.items(), key=lambda kv: (-kv[1], kv[0]))
        ]

        # KPI cards must describe the whole family scope, not just the visible page,
        # otherwise "Có Quota" would read 0 whenever page 2 happens to hold errors.
        summary = _summarize_records(scope)

        return {
            "keys": window,
            "vault": vault.vault_status(),
            "pagination": {
                "page": safe_page,
                "page_size": page_size,
                "total": total,
                "total_pages": total_pages,
                "has_prev": safe_page > 1,
                "has_next": safe_page < total_pages,
            },
            "families": families,
            "summary": summary,
            "total_keys": len(records),
        }

    @app.get("/api/keys/{key_id}")
    async def get_key_detail(key_id: str) -> dict[str, Any]:
        try:
            return {"key": vault.get_public(key_id)}
        except KeyError as exc:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail=f"Key not found: {key_id}"
            ) from exc

    @app.post("/api/keys", status_code=status.HTTP_201_CREATED)
    async def add_key(req: AddKeyRequest) -> dict[str, KeyRecordPublic]:
        normalized_url = _validate_base_url_or_400(req.base_url)
        secret = _require_non_empty_key_or_400(req.api_key)
        try:
            record = vault.add_key(
                base_url=normalized_url,
                api_key=secret,
                label=req.label,
                provider=req.provider,
                persist=req.persist,
                custom_config=req.custom_config,
            )
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=_mask_secrets_in_text(str(exc)),
            ) from exc
        except RuntimeError as exc:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=str(exc),
            ) from exc
        return {"key": record}

    @app.post("/api/keys/bulk")
    async def bulk_import_keys(req: BulkImportRequest) -> dict[str, Any]:
        added: list[KeyRecordPublic] = []
        skipped: list[dict[str, Any]] = []
        pending: list[dict[str, Any]] = []
        pending_meta: list[tuple[int | str, str]] = []

        default_url_raw = req.default_base_url.strip()
        default_url_normalized: str | None = None
        default_url_error: str | None = None
        if default_url_raw:
            try:
                default_url_normalized = strip_endpoint_suffix(default_url_raw)
            except ValueError as exc:
                default_url_error = _mask_secrets_in_text(str(exc))

        def _resolve_url(raw_url: str) -> tuple[str | None, str | None]:
            """Return (normalized_url, error_reason)."""
            if raw_url:
                try:
                    return strip_endpoint_suffix(raw_url), None
                except ValueError as exc:
                    return None, _mask_secrets_in_text(str(exc))
            if default_url_normalized is not None:
                return default_url_normalized, None
            if default_url_error is not None:
                return None, f"default_base_url không hợp lệ: {default_url_error}"
            return None, "Thiếu Base URL (và không có default_base_url)"

        # 1) Structured items list
        for idx, item in enumerate(req.items, start=1):
            raw_url = item.base_url.strip()
            raw_key = item.api_key.strip() if isinstance(item.api_key, str) else ""
            raw_label = sanitize_label(item.label)
            provider = (
                item.provider
                if "provider" in item.model_fields_set
                else req.default_provider
            )

            masked_parts = [_mask_bulk_part(raw_url or default_url_raw, is_key=False), mask_api_key(raw_key)]
            if raw_label:
                masked_parts.append(raw_label)
            masked_raw = " | ".join(part for part in masked_parts if part != "")

            if not raw_key:
                skipped.append({"line": idx, "raw": masked_raw, "reason": "Thiếu API key"})
                continue

            normalized_url, url_error = _resolve_url(raw_url)
            if url_error is not None or normalized_url is None:
                skipped.append({"line": idx, "raw": masked_raw, "reason": url_error or "Base URL không hợp lệ"})
                continue

            pending.append({
                "base_url": normalized_url,
                "api_key": raw_key,
                "label": raw_label,
                "provider": provider,
                "persist": req.persist,
                "custom_config": item.custom_config,
            })
            pending_meta.append((idx, masked_raw))

        # 2) Multiline text input
        for line_no, raw_line in enumerate(req.text.splitlines(), start=1):
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#"):
                continue

            delim = _detect_delimiter(stripped)
            if delim is None:
                parts = [stripped]
                if _looks_like_url_candidate(stripped):
                    skipped.append({
                        "line": line_no,
                        "raw": _format_masked_bulk_raw(parts, None, set()),
                        "reason": "Thiếu API key",
                    })
                    continue
                url_raw = ""
                key_raw = stripped
                label_raw = ""
                key_indices = {0}
            else:
                parts = [p.strip() for p in stripped.split(delim)]
                if any(part == "" for part in parts[:2]) and len(parts) == 2:
                    parts = [p for p in parts]

                if len(parts) >= 3:
                    url_raw = parts[0]
                    key_raw = parts[1]
                    joiner = "\t" if delim == "\t" else f" {delim} "
                    label_raw = joiner.join(parts[2:]).strip()
                    key_indices = {1}
                else:
                    pair = _classify_two_field_pair(parts[0], parts[1], bool(default_url_raw))
                    if pair is None:
                        skipped.append({
                            "line": line_no,
                            "raw": _format_masked_bulk_raw(parts, delim, set()),
                            "reason": (
                                "Không xác định được đâu là API key (dòng nhập nhằng). "
                                "Dùng định dạng 'url | key | label' hoặc đặt default_base_url."
                            ),
                        })
                        continue
                    url_raw, key_raw, label_raw = pair
                    key_index = 0 if key_raw and parts[0] == key_raw else 1
                    key_indices = {key_index}

            masked_raw = _format_masked_bulk_raw(parts, delim, key_indices)

            if not key_raw:
                skipped.append({"line": line_no, "raw": masked_raw, "reason": "Thiếu API key"})
                continue

            normalized_url, url_error = _resolve_url(url_raw)
            if url_error is not None or normalized_url is None:
                skipped.append({"line": line_no, "raw": masked_raw, "reason": url_error or "Base URL không hợp lệ"})
                continue

            pending.append({
                "base_url": normalized_url,
                "api_key": key_raw,
                "label": sanitize_label(label_raw),
                "provider": req.default_provider,
                "persist": req.persist,
                "custom_config": None,
            })
            pending_meta.append((line_no, masked_raw))

        if pending:
            records, errors = vault.add_keys_bulk(pending, skip_duplicates=req.skip_duplicates)
            error_map = {idx: reason for idx, reason in errors}
            added = records
            for meta_idx, (line_no, masked_raw) in enumerate(pending_meta):
                if meta_idx in error_map:
                    skipped.append({
                        "line": line_no,
                        "raw": masked_raw,
                        "reason": _mask_secrets_in_text(error_map[meta_idx]),
                    })

        skipped.sort(key=lambda item: item.get("line") or 0)
        return {"added": added, "skipped": skipped}

    @app.delete("/api/keys/{key_id}")
    async def delete_key(key_id: str) -> dict[str, Any]:
        if not vault.delete_key(key_id):
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Key not found: {key_id}")
        return {"deleted": True, "id": key_id}

    @app.post("/api/check/quick")
    async def quick_check(req: QuickCheckRequest) -> dict[str, Any]:
        normalized_url = _validate_base_url_or_400(req.base_url)
        secret = _require_non_empty_key_or_400(req.api_key)
        result = await engine.check_one(
            base_url=normalized_url,
            api_key=secret,
            provider=req.provider,
            custom_config=req.custom_config,
        )
        return {
            "masked_key": mask_api_key(secret),
            "result": result,
        }

    @app.post("/api/check/batch")
    async def batch_check(
        req: BatchCheckRequest | None = Body(default=None),
    ) -> dict[str, Any]:
        if req is None or req.ids is None:
            # No body, or `{"ids": null}` -> check every stored key.
            target_ids = [rec.id for rec in vault.list_public()]
        else:
            # An explicit empty list means "nothing to do" — never "check everything",
            # otherwise a bug in the client silently fires a request for every key.
            target_ids = list(dict.fromkeys(req.ids))

        if len(target_ids) > MAX_BATCH_KEYS:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=(
                    f"Batch quá lớn ({len(target_ids)} key). Giới hạn hiện tại là {MAX_BATCH_KEYS} key "
                    "mỗi lần để tránh request treo. Hãy chia nhỏ hoặc kiểm tra theo từng nhóm."
                ),
            )

        items_to_check: list[tuple[str, str, str, ProviderType, CustomEndpointConfig | None]] = []
        skipped: list[dict[str, str]] = []

        for key_id in target_ids:
            try:
                pub = vault.get_public(key_id)
            except KeyError:
                skipped.append({
                    "id": key_id,
                    "label": "",
                    "reason": "Không tìm thấy key trong Vault",
                })
                continue

            if pub.locked:
                skipped.append({
                    "id": key_id,
                    "label": pub.label,
                    "reason": "Key đang bị khóa (sai hoặc thiếu .vault.key)",
                })
                continue

            try:
                secret = vault.get_secret(key_id)
            except KeyError:
                skipped.append({
                    "id": key_id,
                    "label": pub.label,
                    "reason": "Không tìm thấy key trong Vault",
                })
                continue
            except PermissionError:
                skipped.append({
                    "id": key_id,
                    "label": pub.label,
                    "reason": "Key đang bị khóa (sai hoặc thiếu .vault.key)",
                })
                continue

            items_to_check.append((pub.id, pub.base_url, secret, pub.provider, pub.custom_config))

        check_map = await engine.check_many(items_to_check) if items_to_check else {}
        results: list[dict[str, Any]] = []

        # One disk write for the whole batch instead of one per key.
        updated_map = vault.update_last_results(check_map) if check_map else {}

        for item_id, *_ in items_to_check:
            res = check_map.get(item_id)
            if res is None:
                skipped.append({
                    "id": item_id,
                    "label": "",
                    "reason": "Không nhận được kết quả từ engine",
                })
                continue
            updated_key = updated_map.get(item_id)
            if updated_key is None:
                skipped.append({
                    "id": item_id,
                    "label": "",
                    "reason": "Key đã bị xóa trong khi kiểm tra",
                })
                continue
            results.append({
                "id": item_id,
                "key": updated_key,
                "result": res,
            })

        return {"results": results, "skipped": skipped}

    @app.post("/api/check/{key_id}")
    async def check_saved_key(key_id: str) -> dict[str, Any]:
        try:
            pub = vault.get_public(key_id)
        except KeyError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Key not found: {key_id}") from exc

        if pub.locked:
            raise HTTPException(
                status_code=status.HTTP_423_LOCKED,
                detail="Key đang bị khóa và không thể giải mã.",
            )

        try:
            secret = vault.get_secret(key_id)
        except KeyError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Key not found: {key_id}") from exc
        except PermissionError as exc:
            raise HTTPException(
                status_code=status.HTTP_423_LOCKED,
                detail="Key đang bị khóa và không thể giải mã.",
            ) from exc

        result = await engine.check_one(
            base_url=pub.base_url,
            api_key=secret,
            provider=pub.provider,
            custom_config=pub.custom_config,
        )

        try:
            updated_key = vault.update_last_result(key_id, result)
        except KeyError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Key not found: {key_id}") from exc

        return {"key": updated_key, "result": result}

    @app.post("/api/probe/quick")
    async def probe_quick(req: QuickProbeRequest) -> dict[str, Any]:
        if req.confirm_spend is not True:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Probe tốn token cần confirm_spend=true để xác nhận.",
            )
        normalized_url = _validate_base_url_or_400(req.base_url)
        secret = _require_non_empty_key_or_400(req.api_key)
        result = await engine.probe_rate_limits(
            base_url=normalized_url,
            api_key=secret,
            provider=req.provider,
            custom_config=req.custom_config,
            model=req.model,
        )
        return {
            "masked_key": mask_api_key(secret),
            "result": result,
        }

    @app.post("/api/probe/{key_id}")
    async def probe_saved_key(key_id: str, req: ProbeRequest) -> dict[str, Any]:
        if req.confirm_spend is not True:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Probe tốn token cần confirm_spend=true để xác nhận.",
            )

        try:
            pub = vault.get_public(key_id)
        except KeyError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Key not found: {key_id}") from exc

        if pub.locked:
            raise HTTPException(
                status_code=status.HTTP_423_LOCKED,
                detail="Key đang bị khóa và không thể giải mã.",
            )

        try:
            secret = vault.get_secret(key_id)
        except KeyError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Key not found: {key_id}") from exc
        except PermissionError as exc:
            raise HTTPException(
                status_code=status.HTTP_423_LOCKED,
                detail="Key đang bị khóa và không thể giải mã.",
            ) from exc

        probe_result = await engine.probe_rate_limits(
            base_url=pub.base_url,
            api_key=secret,
            provider=pub.provider,
            custom_config=pub.custom_config,
            model=req.model,
        )

        # Refresh pub.last_result before merging in case it changed while probing.
        try:
            latest_pub = vault.get_public(key_id)
            prev_result = latest_pub.last_result
        except KeyError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Key not found: {key_id}") from exc

        merged_result = _merge_probe_result(prev_result, probe_result)
        try:
            updated_key = vault.update_last_result(key_id, merged_result)
        except KeyError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Key not found: {key_id}") from exc

        return {"key": updated_key, "result": merged_result}

    @app.get("/api/insights")
    async def get_insights(
        days: int = Query(default=120, ge=7, le=370),
        family: str | None = Query(default=None),
    ) -> dict[str, Any]:
        """Aggregate quota ring, token estimates and a GitHub-style usage calendar.

        Everything is derived from data already stored locally; no provider call.
        """
        records = vault.list_public()
        if family and family != "all":
            records = [rec for rec in records if family in rec.model_families]

        today = local_today()
        calendar = build_calendar(days)
        day_totals: dict[str, float] = {}

        # Quota lives in different units per provider (credits, USD, CNY, tokens).
        # Summing them together would be meaningless, so aggregate per currency and
        # let the ring show the dominant one.
        by_currency: dict[str, dict[str, float]] = {}
        per_key: list[dict[str, Any]] = []
        quota_key_count = 0
        unlimited_count = 0

        # Rate-limit based estimates, summed across keys that reported them.
        rpm_limit = 0
        tpm_limit = 0
        rpm_remaining = 0
        tpm_remaining = 0
        rate_key_count = 0

        for rec in records:
            res = rec.last_result
            quota = res.quota if res else None
            if quota is not None:
                total = quota.total if isinstance(quota.total, (int, float)) else None
                used = quota.used if isinstance(quota.used, (int, float)) else None
                remaining = quota.remaining if isinstance(quota.remaining, (int, float)) else None
                if remaining is None and total is not None and used is not None:
                    remaining = max(0.0, total - used)

                currency = (quota.currency or "").upper()
                if quota.unlimited:
                    unlimited_count += 1
                elif total:
                    quota_key_count += 1
                    bucket = by_currency.setdefault(
                        currency or "?", {"total": 0.0, "used": 0.0, "remaining": 0.0, "keys": 0}
                    )
                    bucket["total"] += float(total)
                    bucket["used"] += float(used or 0.0)
                    bucket["remaining"] += float(remaining or 0.0)
                    bucket["keys"] += 1

            if res and res.rate_limits:
                rl = res.rate_limits
                if rl.rpm_limit or rl.tpm_limit:
                    rate_key_count += 1
                    rpm_limit += int(rl.rpm_limit or 0)
                    tpm_limit += int(rl.tpm_limit or 0)
                    rpm_remaining += int(rl.rpm_remaining or 0)
                    tpm_remaining += int(rl.tpm_remaining or 0)

            # Fold this key's history into the global calendar.
            for point in daily_usage(rec.usage_history):
                day = point["d"]
                day_totals[day] = day_totals.get(day, 0.0) + float(point["used"])

            per_key.append(
                {
                    "id": rec.id,
                    "label": rec.label,
                    "masked_key": rec.masked_key,
                    "primary_family": rec.primary_family,
                    "model_families": rec.model_families,
                    "history_days": len(rec.usage_history),
                }
            )

        # Per-currency rings: each provider reports its own unit, so a single
        # blended percentage would mix credits with USD and tokens.
        rings: list[dict[str, Any]] = []
        for cur, vals in sorted(by_currency.items(), key=lambda kv: -kv[1]["total"]):
            total_v = vals["total"]
            pct = round(vals["remaining"] / total_v * 100, 2) if total_v > 0 else None
            rings.append(
                {
                    "currency": cur,
                    "total": round(total_v, 6),
                    "used": round(vals["used"], 6),
                    "remaining": round(vals["remaining"], 6),
                    "keys": int(vals["keys"]),
                    "percent_remaining": pct,
                }
            )

        # The dominant ring (largest total) is what the headline donut shows.
        ring_total = dict(rings[0]) if rings else {
            "currency": "",
            "total": 0.0,
            "used": 0.0,
            "remaining": 0.0,
            "keys": 0,
            "percent_remaining": None,
        }
        ring_total["keys_with_quota"] = quota_key_count
        ring_total["keys_unlimited"] = unlimited_count

        # Token-side ring, built from the TPM ceilings providers expose. Most
        # providers report a limit but no live remaining count, so a missing
        # `tpm_remaining` must stay unknown rather than masquerading as 0%.
        has_tpm_remaining = bool(tpm_limit) and tpm_remaining > 0
        token_ring = {
            "total": tpm_limit or None,
            "remaining": tpm_remaining if has_tpm_remaining else None,
            "used": (
                max(0, tpm_limit - tpm_remaining) if has_tpm_remaining else None
            ),
            "percent_remaining": (
                round(tpm_remaining / tpm_limit * 100, 2) if has_tpm_remaining else None
            ),
            "keys_reporting": rate_key_count,
        }

        cells: list[dict[str, Any]] = []
        for week in calendar:
            for day in week:
                cells.append(
                    {
                        "d": day,
                        "used": round(day_totals.get(day, 0.0), 6),
                        "future": day > today,
                    }
                )

        values = [c["used"] for c in cells if c["used"] > 0]
        peak = max(values) if values else 0.0

        # Cumulative counters give no daily rate from a single reading, so a vault
        # with only one tracked day legitimately shows no deltas yet. Report that
        # separately instead of letting the chart look broken.
        tracked_days = len(day_totals)

        return {
            "generated_at": local_today(),
            "ring": ring_total,
            "rings": rings,
            "token_ring": token_ring,
            "by_currency": [
                {"currency": cur, **vals}
                for cur, vals in sorted(by_currency.items(), key=lambda kv: -kv[1]["total"])
            ],
            "rate_estimates": {
                "keys_reporting": rate_key_count,
                "rpm_limit": rpm_limit or None,
                "rpm_remaining": rpm_remaining or None,
                "tpm_limit": tpm_limit or None,
                "tpm_remaining": tpm_remaining or None,
                # Tokens per second at the reported TPM ceiling.
                "tokens_per_second": round(tpm_limit / 60, 2) if tpm_limit else None,
                "requests_per_second": round(rpm_limit / 60, 2) if rpm_limit else None,
            },
            "calendar": {
                "weeks": calendar,
                "cells": cells,
                "peak": peak,
                "total_used": round(sum(values), 6),
                "active_days": len(values),
                "tracked_days": tracked_days,
                "days": days,
            },
            "keys": per_key,
            "key_count": len(records),
        }

    @app.get("/api/export/results")
    async def export_results(
        export_format: Literal["json", "csv"] = Query(default="json", alias="format"),
    ) -> Response:
        records = vault.list_public()
        if export_format == "csv":
            csv_content = _build_results_csv(records)
            return Response(
                content=csv_content.encode("utf-8"),
                media_type="text/csv; charset=utf-8",
                headers={"Content-Disposition": 'attachment; filename="results.csv"'},
            )

        payload = {
            "exported_at": datetime.now(timezone.utc).isoformat(),
            "vault": vault.vault_status().model_dump(mode="json"),
            "keys": [rec.model_dump(mode="json") for rec in records],
        }
        return Response(
            content=json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8"),
            media_type="application/json",
            headers={"Content-Disposition": 'attachment; filename="results.json"'},
        )

    @app.get("/api/vault/backup")
    async def vault_backup() -> Response:
        backup = vault.export_backup()
        return Response(
            content=json.dumps(backup, ensure_ascii=False, indent=2).encode("utf-8"),
            media_type="application/json",
            headers={"Content-Disposition": 'attachment; filename="vault-backup.json"'},
        )

    @app.post("/api/vault/restore")
    async def vault_restore(req: VaultRestoreRequest) -> dict[str, Any]:
        try:
            return vault.restore_backup(req.backup, mode=req.mode)
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=str(exc),
            ) from exc

    return app


app = create_app()
