"""Asynchronous execution engine for single, batch, and rate-limit probe checks."""

from __future__ import annotations

import asyncio
import os
import httpx

from app.models import CheckResult, CustomEndpointConfig, ProviderType
from app.providers import detect_provider, get_provider
from app.providers.base import redact_secrets, utc_now_iso
from app.url_utils import assert_url_allowed, strip_endpoint_suffix


def _private_hosts_allowed() -> bool:
    return os.environ.get("QUOTA_ALLOW_PRIVATE_HOSTS", "").strip().lower() in ("1", "true", "yes")


class CheckEngine:
    """Orchestrates provider resolution, concurrency limits, and safe HTTP checks."""

    def __init__(
        self,
        transport: httpx.AsyncBaseTransport | None = None,
        timeout_seconds: float = 15.0,
        max_concurrency: int = 5,
    ) -> None:
        self.transport = transport
        self.timeout_seconds = float(timeout_seconds)
        self.max_concurrency = max(1, int(max_concurrency))

    def _build_client(self) -> httpx.AsyncClient:
        kwargs: dict[str, object] = {
            "timeout": httpx.Timeout(self.timeout_seconds),
            "follow_redirects": False,
        }
        if self.transport is not None:
            kwargs["transport"] = self.transport
        return httpx.AsyncClient(**kwargs)  # type: ignore[arg-type]

    @staticmethod
    def _resolve_provider(
        normalized_url: str,
        provider: ProviderType | str,
        custom_config: CustomEndpointConfig | None,
    ) -> ProviderType:
        prov = provider if isinstance(provider, ProviderType) else ProviderType(provider)
        if prov == ProviderType.auto:
            if custom_config is not None and custom_config.quota_url.strip():
                return ProviderType.custom
            return detect_provider(normalized_url)
        return prov

    async def _run_check_with_client(
        self,
        client: httpx.AsyncClient,
        base_url: str,
        api_key: str,
        provider: ProviderType = ProviderType.auto,
        custom_config: CustomEndpointConfig | None = None,
    ) -> CheckResult:
        secret = api_key.strip() if isinstance(api_key, str) else ""
        try:
            normalized = strip_endpoint_suffix(base_url)
        except ValueError as exc:
            return CheckResult(
                status="error",
                status_reason=redact_secrets(f"Base URL không hợp lệ: {exc}", (secret,)),
                detected_provider=provider.value if isinstance(provider, ProviderType) else str(provider),
                normalized_base_url=base_url.strip() if isinstance(base_url, str) else "",
                checked_at=utc_now_iso(),
            )

        try:
            resolved = self._resolve_provider(normalized, provider, custom_config)
        except ValueError as exc:
            return CheckResult(
                status="error",
                status_reason=redact_secrets(f"Provider không hợp lệ: {exc}", (secret,)),
                detected_provider=str(provider),
                normalized_base_url=normalized,
                checked_at=utc_now_iso(),
            )

        if not secret:
            return CheckResult(
                status="error",
                status_reason="API key không được để trống.",
                detected_provider=resolved.value,
                normalized_base_url=normalized,
                checked_at=utc_now_iso(),
            )

        try:
            assert_url_allowed(normalized, allow_private=_private_hosts_allowed())
            if custom_config is not None and custom_config.quota_url.strip():
                assert_url_allowed(custom_config.quota_url, allow_private=_private_hosts_allowed())
        except ValueError as exc:
            return CheckResult(
                status="error",
                status_reason=redact_secrets(str(exc), (secret,)),
                detected_provider=resolved.value,
                normalized_base_url=normalized,
                checked_at=utc_now_iso(),
            )

        adapter = get_provider(resolved)
        try:
            return await adapter.check(
                client=client,
                base_url=normalized,
                api_key=secret,
                custom_config=custom_config,
            )
        except Exception as exc:
            return CheckResult(
                status="error",
                status_reason=redact_secrets(f"Lỗi thực thi kiểm tra ({type(exc).__name__}): {exc}", (secret,)),
                detected_provider=resolved.value,
                normalized_base_url=normalized,
                checked_at=utc_now_iso(),
            )

    async def check_one(
        self,
        base_url: str,
        api_key: str,
        provider: ProviderType = ProviderType.auto,
        custom_config: CustomEndpointConfig | None = None,
    ) -> CheckResult:
        """Check a single API key against its resolved provider."""
        async with self._build_client() as client:
            return await self._run_check_with_client(
                client=client,
                base_url=base_url,
                api_key=api_key,
                provider=provider,
                custom_config=custom_config,
            )

    async def check_many(
        self,
        items: list[tuple[str, str, str, ProviderType, CustomEndpointConfig | None]],
    ) -> dict[str, CheckResult]:
        """Check multiple (key_id, base_url, api_key, provider, custom_config) items concurrently."""
        if not items:
            return {}

        semaphore = asyncio.Semaphore(self.max_concurrency)
        async with self._build_client() as client:
            async def _worker(
                item: tuple[str, str, str, ProviderType, CustomEndpointConfig | None],
            ) -> tuple[str, CheckResult]:
                key_id, base_url, api_key, provider, custom_config = item
                async with semaphore:
                    result = await self._run_check_with_client(
                        client=client,
                        base_url=base_url,
                        api_key=api_key,
                        provider=provider,
                        custom_config=custom_config,
                    )
                    return key_id, result

            pairs = await asyncio.gather(*(_worker(it) for it in items))
        return dict(pairs)

    async def probe_rate_limits(
        self,
        base_url: str,
        api_key: str,
        provider: ProviderType = ProviderType.auto,
        custom_config: CustomEndpointConfig | None = None,
        model: str | None = None,
    ) -> CheckResult:
        """Send an opt-in minimal generation request to read RPM/TPM headers."""
        secret = api_key.strip() if isinstance(api_key, str) else ""
        try:
            normalized = strip_endpoint_suffix(base_url)
        except ValueError as exc:
            return CheckResult(
                status="error",
                status_reason=redact_secrets(f"Base URL không hợp lệ: {exc}", (secret,)),
                detected_provider=provider.value if isinstance(provider, ProviderType) else str(provider),
                normalized_base_url=base_url.strip() if isinstance(base_url, str) else "",
                checked_at=utc_now_iso(),
            )

        try:
            resolved = self._resolve_provider(normalized, provider, custom_config)
        except ValueError as exc:
            return CheckResult(
                status="error",
                status_reason=redact_secrets(f"Provider không hợp lệ: {exc}", (secret,)),
                detected_provider=str(provider),
                normalized_base_url=normalized,
                checked_at=utc_now_iso(),
            )

        if not secret:
            return CheckResult(
                status="error",
                status_reason="API key không được để trống.",
                detected_provider=resolved.value,
                normalized_base_url=normalized,
                checked_at=utc_now_iso(),
            )

        try:
            assert_url_allowed(normalized, allow_private=_private_hosts_allowed())
            if custom_config is not None and custom_config.quota_url.strip():
                assert_url_allowed(custom_config.quota_url, allow_private=_private_hosts_allowed())
        except ValueError as exc:
            return CheckResult(
                status="error",
                status_reason=redact_secrets(str(exc), (secret,)),
                detected_provider=resolved.value,
                normalized_base_url=normalized,
                checked_at=utc_now_iso(),
            )

        adapter = get_provider(resolved)
        async with self._build_client() as client:
            try:
                return await adapter.probe_rate_limits(
                    client=client,
                    base_url=normalized,
                    api_key=secret,
                    custom_config=custom_config,
                    model=model,
                )
            except Exception as exc:
                return CheckResult(
                    status="error",
                    status_reason=redact_secrets(f"Lỗi thực thi probe ({type(exc).__name__}): {exc}", (secret,)),
                    detected_provider=resolved.value,
                    normalized_base_url=normalized,
                    checked_at=utc_now_iso(),
                )
