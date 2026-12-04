"""Pydantic v2 models for API Key Quota & Token Checker."""

from __future__ import annotations

from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator


class ProviderType(str, Enum):
    """Supported API provider identifiers."""

    auto = "auto"
    openai_compat = "openai_compat"
    openrouter = "openrouter"
    deepseek = "deepseek"
    siliconflow = "siliconflow"
    moonshot = "moonshot"
    anthropic = "anthropic"
    gemini = "gemini"
    xpiki = "xpiki"
    milionseek = "milionseek"
    custom = "custom"

    def __str__(self) -> str:
        return self.value


class CustomEndpointConfig(BaseModel):
    """Configuration for querying a custom quota endpoint."""

    quota_url: str
    http_method: Literal["GET", "POST"] = "GET"
    auth_mode: Literal["bearer", "x-api-key", "header", "query"] = "bearer"
    auth_name: str = "Authorization"
    total_path: str = ""
    used_path: str = ""
    remaining_path: str = ""
    currency_path: str = ""
    unit_divisor: float = Field(default=1.0, gt=0)

    @field_validator("http_method", mode="before")
    @classmethod
    def _normalize_http_method(cls, v: Any) -> Any:
        if v is None:
            return "GET"
        if isinstance(v, str):
            stripped = v.strip().upper()
            return stripped if stripped else "GET"
        return v


class QuotaInfo(BaseModel):
    """Normalized quota and credit balance information."""

    total: float | None = None
    used: float | None = None
    remaining: float | None = None
    unlimited: bool = False
    currency: str = ""
    unit_note: str = ""
    expires_at: str | None = None


class RateLimitInfo(BaseModel):
    """Normalized RPM/TPM rate-limit header data."""

    rpm_limit: int | None = None
    rpm_remaining: int | None = None
    tpm_limit: int | None = None
    tpm_remaining: int | None = None
    reset_requests: str | None = None
    reset_tokens: str | None = None
    source: str = ""


class EndpointTrace(BaseModel):
    """Single HTTP request/response trace collected during a check."""

    method: str
    url: str
    http_status: int | None = None
    elapsed_ms: int = 0
    ok: bool = False
    summary: str = ""
    error: str | None = None
    raw_json: Any = None


class CheckResult(BaseModel):
    """Full result of checking or probing an API key."""

    status: Literal["ok_quota", "ok_models_only", "unauthorized", "forbidden", "error"]
    status_reason: str = ""
    detected_provider: str
    normalized_base_url: str
    quota: QuotaInfo | None = None
    rate_limits: RateLimitInfo | None = None
    models: list[str] = Field(default_factory=list)
    model_count: int = 0
    latency_ms: int = 0
    checked_at: str
    traces: list[EndpointTrace] = Field(default_factory=list)


class KeyRecordPublic(BaseModel):
    """Public representation of a stored key without secret material."""

    id: str
    label: str
    base_url: str
    provider: ProviderType
    masked_key: str
    persist: bool
    locked: bool = False
    custom_config: CustomEndpointConfig | None = None
    created_at: str
    last_result: CheckResult | None = None
    # Model families this key serves (ordered, most notable first) plus the single
    # family it is filed under in the dashboard.
    model_families: list[str] = Field(default_factory=list)
    primary_family: str | None = None
    # Per-day cumulative `used` snapshots: [{"d": "YYYY-MM-DD", "u": 123.4}]
    usage_history: list[dict[str, Any]] = Field(default_factory=list)


class AddKeyRequest(BaseModel):
    """Request payload for adding a single key to the vault."""

    label: str = ""
    base_url: str
    api_key: str
    provider: ProviderType = ProviderType.auto
    persist: bool = False
    custom_config: CustomEndpointConfig | None = None

    @field_validator("label", mode="before")
    @classmethod
    def _coerce_label(cls, v: Any) -> str:
        return "" if v is None else str(v)


class BulkImportItem(BaseModel):
    """Single structured key entry for bulk import."""

    label: str = ""
    base_url: str = ""
    api_key: str
    provider: ProviderType = ProviderType.auto
    custom_config: CustomEndpointConfig | None = None

    @field_validator("label", "base_url", mode="before")
    @classmethod
    def _coerce_str(cls, v: Any) -> str:
        return "" if v is None else str(v)


class BulkImportRequest(BaseModel):
    """Request payload for bulk importing keys from text or structured items."""

    text: str = ""
    default_base_url: str = ""
    default_provider: ProviderType = ProviderType.auto
    persist: bool = False
    skip_duplicates: bool = True
    items: list[BulkImportItem] = Field(default_factory=list)

    @field_validator("text", "default_base_url", mode="before")
    @classmethod
    def _coerce_str(cls, v: Any) -> Any:
        return "" if v is None else str(v)


class QuickCheckRequest(BaseModel):
    """Request payload for checking a key without storing it."""

    label: str = ""
    base_url: str
    api_key: str
    provider: ProviderType = ProviderType.auto
    custom_config: CustomEndpointConfig | None = None

    @field_validator("label", mode="before")
    @classmethod
    def _coerce_label(cls, v: Any) -> str:
        return "" if v is None else str(v)


class BatchCheckRequest(BaseModel):
    """Request payload for checking multiple stored keys."""

    ids: list[str] | None = None


class ProbeRequest(BaseModel):
    """Request payload for rate-limit probing an existing stored key."""

    confirm_spend: bool = False
    model: str | None = None


class QuickProbeRequest(BaseModel):
    """Request payload for rate-limit probing an unsaved key."""

    base_url: str
    api_key: str
    provider: ProviderType = ProviderType.auto
    custom_config: CustomEndpointConfig | None = None
    confirm_spend: bool = False
    model: str | None = None


class VaultStatus(BaseModel):
    """Summary status of the key vault."""

    key_fingerprint: str | None = None
    vault_file: str
    total_count: int = 0
    persisted_count: int = 0
    ram_count: int = 0
    locked_count: int = 0


class VaultRestoreRequest(BaseModel):
    """Request payload for restoring an encrypted vault backup."""

    backup: dict[str, Any]
    mode: Literal["merge", "replace"] = "merge"
