"""URL normalization, secret masking, and JSON inspection helpers."""

from __future__ import annotations

from decimal import Decimal
import ipaddress
import math
import re
from typing import Any
from urllib.parse import parse_qsl, quote, urlsplit, urlunsplit


# Ordered longest-first so compound paths match before bare leaf names.
_ENDPOINT_SUFFIXES: tuple[str, ...] = (
    "/v1/audio/transcriptions",
    "/v1/audio/translations",
    "/v1/images/generations",
    "/v1/chat/completions",
    "/v1/completions",
    "/v1/embeddings",
    "/v1/moderations",
    "/v1/responses",
    "/v1/messages",
    "/v1/models",
    "/v1beta/models",
    "/v1alpha/models",
    "/chat/completions",
    "/completions",
    "/embeddings",
    "/responses",
    "/messages",
    "/models",
)

_GEMINI_MODEL_LEAF_RE = re.compile(
    r"/v1(?:beta|alpha)?/models/[^/]+(?::[a-zA-Z0-9_]+)?$",
    re.IGNORECASE,
)
_BRACKET_INDEX_RE = re.compile(r"\[(\d+)\]")

# A single source of truth for "this looks like an API secret" across the codebase.
SECRET_TOKEN_RE = re.compile(
    r"(?:"
    r"\b(?:sk|rk|pk|ds|xai|csk|nvapi|ant)-[A-Za-z0-9._-]{4,}"
    r"|\b(?:sk|gsk|hf)_[A-Za-z0-9._-]{4,}"
    r"|\bAIza[0-9A-Za-z_-]{6,}"
    r")"
)
BEARER_TOKEN_RE = re.compile(r"(?i)\b(Bearer\s+)([^\s|,;\"']+)")
URL_IN_TEXT_RE = re.compile(r"https?://[^\s|,;\"']+")
CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")

MAX_LABEL_LENGTH = 120


def _parse_http_url(raw_url: str) -> tuple[str, str, str]:
    """Validate an http/https URL and return (scheme, netloc, collapsed_path)."""
    if not isinstance(raw_url, str):
        raise ValueError("URL must be a string")
    cleaned = raw_url.strip()
    if not cleaned:
        raise ValueError("URL must not be empty")
    if any(ch.isspace() for ch in cleaned):
        raise ValueError("URL must not contain internal whitespace")

    parsed = urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"Unsupported URL scheme: {parsed.scheme!r} (expected http or https)")

    try:
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"Invalid host or port in URL: {raw_url!r}") from exc

    if not parsed.netloc or not hostname:
        raise ValueError(f"URL is missing a valid host: {raw_url!r}")

    netloc = parsed.netloc
    # Lowercase hostname while preserving any IPv6 brackets and explicit non-default port.
    host_part = f"[{hostname}]" if ":" in hostname else hostname.lower()
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("URL must not contain embedded credentials")
    if port is not None:
        if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
            netloc = host_part
        else:
            netloc = f"{host_part}:{port}"
    else:
        netloc = host_part

    path = re.sub(r"/+", "/", parsed.path or "").rstrip("/")
    return scheme, netloc, path


def strip_endpoint_suffix(raw_url: str) -> str:
    """Validate http/https URL and strip accidental pasted leaf endpoints."""
    scheme, netloc, path = _parse_http_url(raw_url)

    if path:
        gem_match = _GEMINI_MODEL_LEAF_RE.search(path)
        if gem_match:
            path = path[: gem_match.start()]
        else:
            lowered_path = path.lower()
            for suffix in _ENDPOINT_SUFFIXES:
                if lowered_path.endswith(suffix):
                    path = path[: len(path) - len(suffix)]
                    break

    path = path.rstrip("/")
    return urlunsplit((scheme, netloc, path, "", "")).rstrip("/")


def split_v1_root(clean_url: str) -> tuple[str, str]:
    """Return (root_without_v1, v1_base) from a cleaned base URL."""
    scheme, netloc, path = _parse_http_url(clean_url)
    lowered_path = path.lower()

    if lowered_path == "/v1" or lowered_path.endswith("/v1"):
        root_path = path[:-3].rstrip("/")
        root_without_v1 = urlunsplit((scheme, netloc, root_path, "", "")).rstrip("/")
        v1_base = urlunsplit((scheme, netloc, path, "", "")).rstrip("/")
        return root_without_v1, v1_base

    root_without_v1 = urlunsplit((scheme, netloc, path, "", "")).rstrip("/")
    v1_base = f"{root_without_v1}/v1"
    return root_without_v1, v1_base


def normalize_base_url(raw_url: str) -> str:
    """Normalize a user-provided API base URL."""
    return strip_endpoint_suffix(raw_url)


_BLOCKED_HOSTNAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "metadata",
        "metadata.google.internal",
        "metadata.goog",
        "instance-data",
        "169.254.169.254.nip.io",
    }
)
_BLOCKED_HOST_SUFFIXES = (".localhost", ".local", ".internal", ".localdomain", ".home.arpa")


def _is_blocked_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True for addresses that must never be reachable from the checker."""
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return bool(
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
    )


def assert_url_allowed(url: str, allow_private: bool = False) -> None:
    """Reject URLs that target loopback, private, link-local, or cloud-metadata hosts.

    This is a static (DNS-free) check so it stays deterministic offline; it runs before any
    outbound request in order to block SSRF against the user's own machine or cloud metadata.
    """
    if allow_private:
        return
    parsed = urlsplit(url.strip() if isinstance(url, str) else "")
    if parsed.scheme.lower() not in ("http", "https"):
        return
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise ValueError("URL không có host hợp lệ")

    if host in _BLOCKED_HOSTNAMES or host.endswith(_BLOCKED_HOST_SUFFIXES):
        raise ValueError(
            f"Chặn yêu cầu tới host nội bộ ({host}). "
            "Bỏ chặn bằng biến môi trường QUOTA_ALLOW_PRIVATE_HOSTS=1 nếu thực sự cần."
        )

    try:
        ip = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return  # Hostname: allow (cannot resolve without a network call).
    if _is_blocked_ip(ip):
        raise ValueError(
            f"Chặn yêu cầu tới địa chỉ IP nội bộ ({host}). "
            "Bỏ chặn bằng biến môi trường QUOTA_ALLOW_PRIVATE_HOSTS=1 nếu thực sự cần."
        )


def mask_api_key(api_key: str) -> str:
    """Return a safely masked API key that never exposes the full secret."""
    if not api_key:
        return ""
    key = api_key.strip()
    length = len(key)
    if length == 0:
        return ""
    if length <= 6:
        return "*" * length
    if length <= 12:
        return f"{key[:2]}...{key[-2:]}"
    return f"{key[:6]}...{key[-4:]}"


def mask_url_query_secret(
    url: str,
    param_names: tuple[str, ...] = ("key", "api_key", "token", "apikey"),
) -> str:
    """Mask sensitive query parameter values in a URL before logging or display."""
    if not url:
        return url
    parts = urlsplit(url)
    if not parts.query:
        return url

    secret_params = {name.lower() for name in param_names}
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    rendered_pairs: list[str] = []

    for param_key, param_val in pairs:
        encoded_key = quote(param_key, safe="")
        if param_key.lower() in secret_params:
            masked = mask_api_key(param_val) if param_val else "***"
            rendered_pairs.append(f"{encoded_key}={quote(masked, safe='*.')}")
        else:
            rendered_pairs.append(f"{encoded_key}={quote(param_val, safe='')}")

    return urlunsplit((parts.scheme, parts.netloc, parts.path, "&".join(rendered_pairs), parts.fragment))


def mask_secrets_in_text(text: str) -> str:
    """Mask URL query secrets, Bearer tokens, and recognizable API key tokens in free text."""
    if not text:
        return text
    masked = URL_IN_TEXT_RE.sub(lambda m: mask_url_query_secret(m.group(0)), text)
    masked = BEARER_TOKEN_RE.sub(lambda m: f"{m.group(1)}{mask_api_key(m.group(2))}", masked)
    return SECRET_TOKEN_RE.sub(lambda m: mask_api_key(m.group(0)), masked)


def sanitize_label(label: Any, max_length: int = MAX_LABEL_LENGTH) -> str:
    """Normalize a user-supplied label: strip control chars, redact secrets, cap length.

    Labels are stored in plaintext inside vault.json and exported to CSV/JSON, so a secret
    pasted into the label field must be masked before it ever reaches disk.
    """
    if label is None:
        return ""
    if not isinstance(label, str):
        label = str(label)
    cleaned = CONTROL_CHARS_RE.sub(" ", label).strip()
    if not cleaned:
        return ""
    cleaned = mask_secrets_in_text(cleaned).strip()
    if len(cleaned) > max_length:
        cleaned = cleaned[: max_length - 1].rstrip() + "…"
    return cleaned


def extract_json_path(data: Any, dot_path: str) -> Any:
    """Extract a nested dict/list value using dot notation (e.g. 'items.0.balance')."""
    if data is None or not isinstance(dot_path, str):
        return None
    cleaned = dot_path.strip().strip(".")
    if not cleaned:
        return None

    normalized = _BRACKET_INDEX_RE.sub(r".\1", cleaned)
    parts = [part for part in normalized.split(".") if part != ""]
    if not parts:
        return None

    current: Any = data
    for part in parts:
        if isinstance(current, dict):
            if part not in current:
                return None
            current = current[part]
        elif isinstance(current, (list, tuple)):
            if not part.isdigit():
                return None
            idx = int(part)
            if idx < 0 or idx >= len(current):
                return None
            current = current[idx]
        else:
            return None

    return current


def to_float(value: Any) -> float | None:
    """Convert a JSON value to a finite float, returning None if invalid or boolean."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float, Decimal)):
        try:
            f = float(value)
        except (ValueError, OverflowError):
            return None
        return f if math.isfinite(f) else None
    if isinstance(value, str):
        text = value.strip().replace(",", "")
        if not text:
            return None
        try:
            f = float(text)
        except ValueError:
            return None
        return f if math.isfinite(f) else None
    return None


def truncate_json_for_trace(
    data: Any,
    max_list_items: int = 50,
    max_str_len: int = 2000,
    _depth: int = 0,
) -> Any:
    """Recursively truncate long strings and large lists for safe trace inspection."""
    if _depth >= 32:
        return "[max depth]"

    if data is None or isinstance(data, (bool, int)):
        return data
    if isinstance(data, float):
        return data if math.isfinite(data) else None
    if isinstance(data, str):
        if max_str_len < 0:
            return data
        if len(data) <= max_str_len:
            return data
        if max_str_len >= 4:
            return data[: max_str_len - 3] + "..."
        return data[:max_str_len]
    if isinstance(data, dict):
        return {
            str(k): truncate_json_for_trace(v, max_list_items=max_list_items, max_str_len=max_str_len, _depth=_depth + 1)
            for k, v in data.items()
        }
    if isinstance(data, (list, tuple)):
        limit = max(0, max_list_items)
        return [
            truncate_json_for_trace(item, max_list_items=max_list_items, max_str_len=max_str_len, _depth=_depth + 1)
            for item in list(data)[:limit]
        ]

    return truncate_json_for_trace(str(data), max_list_items=max_list_items, max_str_len=max_str_len, _depth=_depth + 1)
