"""Provider registry and URL-based provider auto-detection."""

from __future__ import annotations

from urllib.parse import urlsplit

from app.models import ProviderType
from app.providers.anthropic import AnthropicProvider
from app.providers.base import BaseProvider
from app.providers.custom import CustomProvider
from app.providers.deepseek import DeepSeekProvider
from app.providers.gemini import GeminiProvider
from app.providers.milionseek import MilionseekProvider
from app.providers.moonshot import MoonshotProvider
from app.providers.openai_compat import OpenAICompatProvider
from app.providers.openrouter import OpenRouterProvider
from app.providers.siliconflow import SiliconFlowProvider
from app.providers.xpiki import XpikiProvider


_PROVIDER_REGISTRY: dict[ProviderType, BaseProvider] = {
    ProviderType.openai_compat: OpenAICompatProvider(),
    ProviderType.openrouter: OpenRouterProvider(),
    ProviderType.deepseek: DeepSeekProvider(),
    ProviderType.siliconflow: SiliconFlowProvider(),
    ProviderType.moonshot: MoonshotProvider(),
    ProviderType.anthropic: AnthropicProvider(),
    ProviderType.gemini: GeminiProvider(),
    ProviderType.xpiki: XpikiProvider(),
    ProviderType.milionseek: MilionseekProvider(),
    ProviderType.custom: CustomProvider(),
}


def detect_provider(base_url: str) -> ProviderType:
    """Infer concrete ProviderType from a normalized or raw API base URL."""
    if not isinstance(base_url, str) or not base_url.strip():
        return ProviderType.openai_compat

    parsed = urlsplit(base_url.strip())
    host = (parsed.hostname or "").lower()

    if host == "openrouter.ai" or host.endswith(".openrouter.ai"):
        return ProviderType.openrouter
    if host == "deepseek.com" or host.endswith(".deepseek.com"):
        return ProviderType.deepseek
    if host.endswith(".siliconflow.cn") or host.endswith(".siliconflow.com") or host in (
        "siliconflow.cn",
        "siliconflow.com",
    ):
        return ProviderType.siliconflow
    if host.endswith(".moonshot.cn") or host.endswith(".moonshot.ai") or host in (
        "moonshot.cn",
        "moonshot.ai",
    ):
        return ProviderType.moonshot
    if host == "anthropic.com" or host.endswith(".anthropic.com"):
        return ProviderType.anthropic
    if host == "generativelanguage.googleapis.com" or host.endswith(".generativelanguage.googleapis.com"):
        return ProviderType.gemini
    if host == "xpiki.com" or host.endswith(".xpiki.com"):
        return ProviderType.xpiki
    if host == "100milionseek.top" or host.endswith(".100milionseek.top"):
        return ProviderType.milionseek

    return ProviderType.openai_compat


def get_provider(provider: ProviderType | str) -> BaseProvider:
    """Return the singleton provider adapter instance for a concrete ProviderType."""
    prov = provider if isinstance(provider, ProviderType) else ProviderType(provider)
    if prov == ProviderType.auto:
        raise ValueError("Cannot resolve ProviderType.auto directly; call detect_provider() first.")
    adapter = _PROVIDER_REGISTRY.get(prov)
    if adapter is None:
        raise ValueError(f"Unsupported provider: {prov!r}")
    return adapter


__all__ = [
    "BaseProvider",
    "OpenAICompatProvider",
    "OpenRouterProvider",
    "DeepSeekProvider",
    "SiliconFlowProvider",
    "MoonshotProvider",
    "AnthropicProvider",
    "GeminiProvider",
    "XpikiProvider",
    "MilionseekProvider",
    "CustomProvider",
    "detect_provider",
    "get_provider",
]
