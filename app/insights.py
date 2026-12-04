"""Derived views over check results: model families and quota usage history.

Nothing here talks to the network. These helpers turn the raw `models` list and
the per-day `used` snapshots into the shapes the dashboard charts need.
"""

from __future__ import annotations

from datetime import date, datetime, timedelta, timezone
import re
from typing import Any, Iterable

# Ordered: the first rule that matches wins, so keep specific patterns first.
# `slug` is what the API and UI use; `label` is what a human reads.
_FAMILY_RULES: tuple[tuple[re.Pattern[str], str, str], ...] = tuple(
    (re.compile(pattern), slug, label)
    for pattern, slug, label in (
        (r"^gpt-5", "gpt-5", "GPT-5"),
        (r"^gpt-4\.1", "gpt-4.1", "GPT-4.1"),
        (r"^gpt-4o", "gpt-4o", "GPT-4o"),
        (r"^gpt-4", "gpt-4", "GPT-4"),
        (r"^gpt-3\.5", "gpt-3.5", "GPT-3.5"),
        (r"^chatgpt", "gpt-4", "GPT-4"),
        (r"^o[1-9](?:[-_]|$)", "o-series", "o-series"),
        (r"opus", "claude-opus", "Claude Opus"),
        (r"sonnet", "claude-sonnet", "Claude Sonnet"),
        (r"haiku", "claude-haiku", "Claude Haiku"),
        (r"^claude", "claude-khac", "Claude khác"),
        (r"^gemini", "gemini", "Gemini"),
        (r"^gemma", "gemma", "Gemma"),
        (r"^deepseek", "deepseek", "DeepSeek"),
        (r"^qwen|^qwq", "qwen", "Qwen"),
        (r"^llama", "llama", "Llama"),
        (r"^moonshot|^kimi", "moonshot", "Moonshot / Kimi"),
        (r"^glm", "glm", "GLM"),
        (r"^mistral|^mixtral|^codestral", "mistral", "Mistral"),
        (r"^grok", "grok", "Grok"),
        (r"^ernie", "ernie", "ERNIE"),
        (r"^doubao", "doubao", "Doubao"),
        (r"^hunyuan", "hunyuan", "Hunyuan"),
        (r"^yi[-_]|^yi$", "yi", "Yi"),
        (r"^minimax|^abab", "minimax", "MiniMax"),
        (r"^spark", "spark", "Spark"),
        (r"^command", "cohere", "Cohere"),
        (r"^phi-", "phi", "Phi"),
        (r"embed|bge-|gte-", "embedding", "Embedding"),
        (r"rerank", "rerank", "Rerank"),
        (r"whisper|tts|audio|speech", "audio", "Audio"),
        (r"dall-e|flux|sdxl|stable-diffusion|^image", "image", "Image"),
        (r"moderation", "moderation", "Moderation"),
    )
)

# Which family to show as "the" family of a key that serves many. Higher wins.
_FAMILY_PRIORITY: dict[str, int] = {
    "claude-opus": 100,
    "gpt-5": 95,
    "o-series": 90,
    "claude-sonnet": 85,
    "gpt-4.1": 80,
    "gpt-4o": 75,
    "gpt-4": 70,
    "gemini": 65,
    "deepseek": 60,
    "claude-haiku": 55,
    "grok": 52,
    "qwen": 50,
    "llama": 48,
    "glm": 46,
    "moonshot": 44,
    "mistral": 42,
    "gpt-3.5": 40,
    "gemma": 38,
    "yi": 36,
    "minimax": 34,
    "ernie": 32,
    "doubao": 30,
    "hunyuan": 28,
    "spark": 26,
    "cohere": 24,
    "phi": 22,
    "claude-khac": 20,
}

OTHER_SLUG = "khac"
OTHER_LABEL = "Khác"


def normalize_model_id(model: str) -> str:
    """Lowercase a model id and drop any vendor prefix (`openai/gpt-4o` -> `gpt-4o`)."""
    text = (model or "").strip().lower()
    if not text:
        return ""
    # OpenRouter style "vendor/model"; also "models/gemini-1.5-pro" from Gemini.
    if "/" in text:
        text = text.rsplit("/", 1)[-1]
    # Some gateways append a tag: "gpt-4o:free", "claude-3-haiku@20240307".
    text = text.split(":", 1)[0].split("@", 1)[0]
    return text.strip()


def classify_model_family(model: str) -> tuple[str, str]:
    """Return `(slug, label)` for a model id; unknown ids fall into 'khac'."""
    normalized = normalize_model_id(model)
    if not normalized:
        return OTHER_SLUG, OTHER_LABEL
    for pattern, slug, label in _FAMILY_RULES:
        if pattern.search(normalized):
            return slug, label
    return OTHER_SLUG, OTHER_LABEL


def model_families(models: Iterable[str] | None) -> list[str]:
    """Ordered, de-duplicated family slugs served by a key (most notable first)."""
    seen: list[str] = []
    for model in models or ():
        slug, _ = classify_model_family(model)
        if slug not in seen:
            seen.append(slug)
    seen.sort(key=lambda slug: (-_FAMILY_PRIORITY.get(slug, 0), slug))
    return seen


def primary_family(models: Iterable[str] | None) -> str | None:
    """The single family a key is filed under, or None when it serves no models."""
    families = model_families(models)
    return families[0] if families else None


def family_label(slug: str) -> str:
    """Human label for a family slug."""
    if slug == OTHER_SLUG:
        return OTHER_LABEL
    for _, rule_slug, label in _FAMILY_RULES:
        if rule_slug == slug:
            return label
    return slug


def local_today() -> str:
    """Today's date in the machine's local timezone (heatmap days are local days)."""
    return datetime.now().astimezone().date().isoformat()


def _parse_day(value: Any) -> date | None:
    try:
        return date.fromisoformat(str(value))
    except (TypeError, ValueError):
        return None


def normalize_usage_history(raw: Any, keep_days: int = 180) -> list[dict[str, Any]]:
    """Sanitize a persisted usage history into `[{"d": "YYYY-MM-DD", "u": float}]`."""
    if not isinstance(raw, list):
        return []
    by_day: dict[str, float] = {}
    for item in raw:
        if not isinstance(item, dict):
            continue
        day = item.get("d")
        if _parse_day(day) is None:
            continue
        try:
            used = float(item.get("u"))
        except (TypeError, ValueError):
            continue
        if used < 0 or used != used:  # NaN guard
            continue
        key = str(day)
        # Usage only grows within a day; keep the largest snapshot.
        by_day[key] = max(by_day.get(key, 0.0), used)
    ordered = sorted(by_day.items())
    if keep_days > 0:
        ordered = ordered[-keep_days:]
    return [{"d": day, "u": used} for day, used in ordered]


def record_usage_point(history: list[dict[str, Any]], day: str, used: float) -> list[dict[str, Any]]:
    """Return a new history with today's snapshot merged in (max per day)."""
    if used < 0 or used != used:
        return history
    updated = [dict(item) for item in history]
    for item in updated:
        if item.get("d") == day:
            item["u"] = max(float(item.get("u") or 0.0), float(used))
            return normalize_usage_history(updated)
    updated.append({"d": day, "u": float(used)})
    return normalize_usage_history(updated)


def daily_usage(history: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Convert cumulative snapshots into per-day deltas.

    Quota counters are cumulative, so the usage on a given day is the difference
    between that day's snapshot and the previous one. A decrease means the quota
    window reset, in which case the day's own value is the usage since the reset.
    """
    points = normalize_usage_history(history)
    out: list[dict[str, Any]] = []
    previous: float | None = None
    for item in points:
        used = float(item["u"])
        if previous is None:
            delta = 0.0
        elif used >= previous:
            delta = used - previous
        else:
            delta = used  # counter reset
        out.append({"d": item["d"], "used": round(delta, 6)})
        previous = used
    return out


def build_calendar(days: int = 120, today: date | None = None) -> list[list[str]]:
    """Return weeks (columns) of 7 ISO day strings, ending on the current week."""
    end = today or datetime.now().astimezone().date()
    # Pad so the grid starts on a Monday and ends on a Sunday.
    start = end - timedelta(days=days - 1)
    start -= timedelta(days=start.weekday())
    end += timedelta(days=6 - end.weekday())
    weeks: list[list[str]] = []
    cursor = start
    while cursor <= end:
        week = [(cursor + timedelta(days=i)).isoformat() for i in range(7)]
        weeks.append(week)
        cursor += timedelta(days=7)
    return weeks


def utc_now_iso() -> str:
    """ISO timestamp helper kept here so callers don't import datetime."""
    return datetime.now(timezone.utc).isoformat()
