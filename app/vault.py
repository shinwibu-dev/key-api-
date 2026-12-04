"""Encrypted and RAM-only API key vault management."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import json
import logging
import os
from pathlib import Path
import threading
from typing import Any, Literal
import uuid

from cryptography.fernet import Fernet, InvalidToken

from app.insights import (
    local_today,
    model_families,
    normalize_usage_history,
    primary_family,
    record_usage_point,
)
from app.models import (
    CheckResult,
    CustomEndpointConfig,
    KeyRecordPublic,
    ProviderType,
    VaultStatus,
)
from app.url_utils import mask_api_key, mask_url_query_secret, normalize_base_url, sanitize_label


_DEFAULT_DATA_DIR = Path(__file__).resolve().parent.parent / "data"

# Persisted traces keep the URL/status/latency story but never the full response body,
# otherwise every /v1/models payload is written to disk on every check.
_PERSISTED_TRACE_LIMIT = 8
_PERSISTED_MODEL_LIMIT = 500

logger = logging.getLogger("quota.vault")


def _compact_custom_config(cfg: CustomEndpointConfig | None) -> dict[str, Any] | None:
    """Persist custom config with query-string secrets masked out of quota_url."""
    if cfg is None:
        return None
    data = cfg.model_dump(mode="json")
    quota_url = data.get("quota_url")
    if isinstance(quota_url, str) and quota_url:
        data["quota_url"] = mask_url_query_secret(quota_url)
    return data


def _compact_result_for_disk(result: CheckResult | None) -> dict[str, Any] | None:
    """Drop bulky raw_json bodies and cap trace/model lists before writing to disk."""
    if result is None:
        return None
    data = result.model_dump(mode="json")
    models = data.get("models") or []
    if len(models) > _PERSISTED_MODEL_LIMIT:
        data["models"] = models[:_PERSISTED_MODEL_LIMIT]
    traces = data.get("traces") or []
    if len(traces) > _PERSISTED_TRACE_LIMIT:
        traces = traces[-_PERSISTED_TRACE_LIMIT:]
    for trace in traces:
        if isinstance(trace, dict):
            trace.pop("raw_json", None)
    data["traces"] = traces
    return data


@dataclass
class _VaultEntry:
    id: str
    label: str
    base_url: str
    provider: ProviderType
    masked_key: str
    persist: bool
    locked: bool
    custom_config: CustomEndpointConfig | None
    created_at: str
    last_result: CheckResult | None
    plaintext_key: str | None = None
    api_key_enc: str | None = None
    # Per-day cumulative `used` snapshots, newest last.
    usage_history: list[dict[str, Any]] = field(default_factory=list)

    def to_public(self) -> KeyRecordPublic:
        models = self.last_result.models if self.last_result else []
        return KeyRecordPublic(
            id=self.id,
            label=self.label,
            base_url=self.base_url,
            provider=self.provider,
            masked_key=self.masked_key,
            persist=self.persist,
            locked=self.locked,
            custom_config=self.custom_config,
            created_at=self.created_at,
            last_result=self.last_result,
            model_families=model_families(models),
            primary_family=primary_family(models),
            usage_history=self.usage_history,
        )

    def to_persisted_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "label": self.label,
            "base_url": self.base_url,
            "provider": self.provider.value,
            "masked_key": self.masked_key,
            "api_key_enc": self.api_key_enc or "",
            "custom_config": _compact_custom_config(self.custom_config),
            "created_at": self.created_at,
            "last_result": _compact_result_for_disk(self.last_result),
            "usage_history": normalize_usage_history(self.usage_history),
        }


class VaultManager:
    """Thread-safe key vault supporting RAM-only and Fernet-encrypted persisted keys."""

    def __init__(self, data_dir: Path | str | None = None) -> None:
        self.data_dir = Path(data_dir) if data_dir is not None else _DEFAULT_DATA_DIR
        self.vault_file = self.data_dir / "vault.json"
        self.key_file = self.data_dir / ".vault.key"
        self._lock = threading.RLock()
        self._records: dict[str, _VaultEntry] = {}
        self._fernet: Fernet | None = None
        self._key_fingerprint: str | None = None
        self.last_load_warning: str | None = None

        self._load_existing_state()

    @staticmethod
    def _compute_fingerprint(key_bytes: bytes) -> str:
        return hashlib.sha256(key_bytes).hexdigest()[:16]

    @staticmethod
    def _atomic_write_bytes(target: Path, data: bytes) -> None:
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = target.parent / f".{target.name}.{uuid.uuid4().hex}.tmp"
        try:
            with open(tmp_path, "wb") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_path, target)
        except Exception:
            try:
                if tmp_path.exists():
                    tmp_path.unlink()
            except OSError:
                pass
            raise

    @classmethod
    def _atomic_write_json(cls, target: Path, payload: dict[str, Any]) -> None:
        encoded = json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")
        cls._atomic_write_bytes(target, encoded)

    def _try_load_key_file(self) -> None:
        if not self.key_file.exists():
            self._fernet = None
            self._key_fingerprint = None
            return

        raw_bytes = self.key_file.read_bytes()
        if not raw_bytes:
            self._fernet = None
            self._key_fingerprint = None
            return

        self._key_fingerprint = self._compute_fingerprint(raw_bytes)
        try:
            self._fernet = Fernet(raw_bytes.strip())
        except Exception:
            # Keep fingerprint visible for diagnostics while preventing unsafe overwrite.
            self._fernet = None

    def _ensure_fernet(self) -> Fernet:
        if self._fernet is not None:
            return self._fernet

        if self.key_file.exists():
            self._try_load_key_file()
            if self._fernet is not None:
                return self._fernet
            raise RuntimeError(
                f"Existing vault key file is invalid or unreadable: {self.key_file}"
            )

        key_bytes = Fernet.generate_key()
        self._atomic_write_bytes(self.key_file, key_bytes)
        if os.name != "nt":
            try:
                os.chmod(self.key_file, 0o600)
            except OSError:
                pass
        self._fernet = Fernet(key_bytes)
        self._key_fingerprint = self._compute_fingerprint(key_bytes)
        return self._fernet

    @staticmethod
    def _parse_custom_config(raw: Any) -> CustomEndpointConfig | None:
        if raw is None:
            return None
        return CustomEndpointConfig.model_validate(raw)

    @staticmethod
    def _parse_last_result(raw: Any) -> CheckResult | None:
        if raw is None:
            return None
        return CheckResult.model_validate(raw)

    def _decrypt_token(self, token: str) -> tuple[str | None, bool]:
        """Decrypt token with active Fernet key; return (plaintext, locked)."""
        if not token or self._fernet is None:
            return None, True
        try:
            plaintext = self._fernet.decrypt(token.encode("utf-8")).decode("utf-8")
            return plaintext, False
        except (InvalidToken, ValueError, UnicodeDecodeError):
            return None, True

    def _quarantine_corrupt_vault(self, exc: Exception) -> None:
        """Move a corrupt vault.json aside instead of crashing or silently dropping keys."""
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        backup_path = self.vault_file.with_name(f"{self.vault_file.name}.corrupt-{timestamp}")
        message = f"vault.json không đọc được ({type(exc).__name__}: {exc})"
        try:
            os.replace(self.vault_file, backup_path)
            message += f"; đã chuyển sang {backup_path.name} và khởi động với vault rỗng"
        except OSError as move_exc:
            message += f"; không thể di chuyển file hỏng ({move_exc})"
        self.last_load_warning = message
        logger.warning(message)

    def _load_existing_state(self) -> None:
        self._try_load_key_file()
        if not self.vault_file.exists():
            return

        try:
            text = self.vault_file.read_text(encoding="utf-8")
            data = json.loads(text)
        except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
            self._quarantine_corrupt_vault(exc)
            return

        raw_records = data.get("records", []) if isinstance(data, dict) else data
        if not isinstance(raw_records, list):
            self._quarantine_corrupt_vault(
                ValueError(f"'records' phải là list, nhận được {type(raw_records).__name__}")
            )
            return

        for item in raw_records:
            if not isinstance(item, dict):
                continue
            record_id = str(item.get("id") or uuid.uuid4().hex[:12])
            api_key_enc = item.get("api_key_enc")
            api_key_enc_str = api_key_enc if isinstance(api_key_enc, str) else ""

            plaintext, locked = self._decrypt_token(api_key_enc_str)
            masked = str(item.get("masked_key") or "")
            if plaintext and not masked:
                masked = mask_api_key(plaintext)

            try:
                provider = ProviderType(item.get("provider", ProviderType.auto.value))
            except ValueError:
                provider = ProviderType.auto

            try:
                custom_cfg = self._parse_custom_config(item.get("custom_config"))
            except Exception:
                custom_cfg = None

            try:
                last_res = self._parse_last_result(item.get("last_result"))
            except Exception:
                last_res = None

            history = normalize_usage_history(item.get("usage_history"))
            if not history and last_res is not None:
                # Vaults written before usage tracking existed have no history, so
                # the heatmap would stay blank forever. Seed it with the usage
                # snapshot already stored on the record (dated by checked_at).
                history = self._seed_history_from_result(last_res)

            entry = _VaultEntry(
                id=record_id,
                label=sanitize_label(item.get("label")),
                base_url=str(item.get("base_url") or ""),
                provider=provider,
                masked_key=masked,
                persist=True,
                locked=locked,
                custom_config=custom_cfg,
                created_at=str(item.get("created_at") or datetime.now(timezone.utc).isoformat()),
                last_result=last_res,
                plaintext_key=plaintext,
                api_key_enc=api_key_enc_str,
                usage_history=history,
            )
            self._records[entry.id] = entry

    @staticmethod
    def _seed_history_from_result(result: CheckResult) -> list[dict[str, Any]]:
        """Derive a single usage point from a stored result (legacy vault upgrade)."""
        quota = result.quota
        if quota is None:
            return []
        used = quota.used
        if not isinstance(used, (int, float)) or used < 0:
            return []
        # Prefer the real check timestamp; fall back to today when it is unusable.
        day = local_today()
        try:
            checked = datetime.fromisoformat(str(result.checked_at).replace("Z", "+00:00"))
            day = checked.astimezone().date().isoformat()
        except (TypeError, ValueError):
            pass
        return record_usage_point([], day, float(used))

    def _save_persisted(self) -> None:
        persisted_entries = [entry for entry in self._records.values() if entry.persist]
        if not persisted_entries and not self.vault_file.exists():
            return

        payload = {
            "version": 2,
            "key_fingerprint": self._key_fingerprint,
            "updated_at": datetime.now(timezone.utc).isoformat(),
            "records": [entry.to_persisted_dict() for entry in persisted_entries],
        }
        self._atomic_write_json(self.vault_file, payload)

    @staticmethod
    def _key_fingerprint_for(base_url: str, api_key: str) -> str:
        """Stable dedupe fingerprint for a (base_url, api_key) pair; never exposes the key."""
        return hashlib.sha256(f"{base_url}\x00{api_key}".encode("utf-8")).hexdigest()

    def find_duplicate(self, base_url: str, api_key: str) -> KeyRecordPublic | None:
        """Return an existing record with the same base_url + api_key, if any."""
        secret = api_key.strip() if isinstance(api_key, str) else ""
        if not secret:
            return None
        try:
            normalized = normalize_base_url(base_url)
        except ValueError:
            return None
        target = self._key_fingerprint_for(normalized, secret)
        with self._lock:
            for entry in self._records.values():
                if entry.plaintext_key is None:
                    continue
                if self._key_fingerprint_for(entry.base_url, entry.plaintext_key) == target:
                    return entry.to_public()
        return None

    def add_keys_bulk(
        self,
        items: list[dict[str, Any]],
        *,
        skip_duplicates: bool = True,
    ) -> tuple[list[KeyRecordPublic], list[tuple[int, str]]]:
        """Add many keys with a single disk write.

        Each item accepts base_url/api_key/label/provider/persist/custom_config.
        Returns (added_records, [(index, reason)] for rejected items).
        """
        added: list[KeyRecordPublic] = []
        errors: list[tuple[int, str]] = []

        with self._lock:
            seen: set[str] = {
                self._key_fingerprint_for(e.base_url, e.plaintext_key)
                for e in self._records.values()
                if e.plaintext_key is not None
            }
            created_entries: list[_VaultEntry] = []

            for idx, item in enumerate(items):
                try:
                    normalized_url = normalize_base_url(str(item.get("base_url") or ""))
                except ValueError as exc:
                    errors.append((idx, str(exc)))
                    continue
                secret = str(item.get("api_key") or "").strip()
                if not secret:
                    errors.append((idx, "API key must not be empty"))
                    continue

                fingerprint = self._key_fingerprint_for(normalized_url, secret)
                if skip_duplicates and fingerprint in seen:
                    errors.append((idx, "Key trùng: đã có cùng Base URL + API key trong Vault"))
                    continue
                seen.add(fingerprint)

                try:
                    prov = ProviderType(item.get("provider") or ProviderType.auto)
                except ValueError:
                    prov = ProviderType.auto
                try:
                    custom_cfg = self._parse_custom_config(item.get("custom_config"))
                except Exception:
                    custom_cfg = None

                persist = bool(item.get("persist"))
                api_key_enc: str | None = None
                if persist:
                    try:
                        fernet = self._ensure_fernet()
                    except RuntimeError as exc:
                        errors.append((idx, str(exc)))
                        continue
                    api_key_enc = fernet.encrypt(secret.encode("utf-8")).decode("utf-8")

                entry = _VaultEntry(
                    id=uuid.uuid4().hex[:12],
                    label=sanitize_label(item.get("label")),
                    base_url=normalized_url,
                    provider=prov,
                    masked_key=mask_api_key(secret),
                    persist=persist,
                    locked=False,
                    custom_config=custom_cfg,
                    created_at=datetime.now(timezone.utc).isoformat(),
                    last_result=None,
                    plaintext_key=secret,
                    api_key_enc=api_key_enc,
                )
                created_entries.append(entry)

            for entry in created_entries:
                self._records[entry.id] = entry
            if any(entry.persist for entry in created_entries):
                self._save_persisted()
            added = [entry.to_public() for entry in created_entries]

        return added, errors

    def list_public(self) -> list[KeyRecordPublic]:
        """Return public views of all stored keys without secret values."""
        with self._lock:
            return [entry.to_public() for entry in self._records.values()]

    def get_public(self, key_id: str) -> KeyRecordPublic:
        """Return public view for a single key ID or raise KeyError."""
        with self._lock:
            entry = self._records.get(key_id)
            if entry is None:
                raise KeyError(f"Key not found: {key_id}")
            return entry.to_public()

    def get_secret(self, key_id: str) -> str:
        """Return decrypted API key for key_id, raising KeyError or PermissionError."""
        with self._lock:
            entry = self._records.get(key_id)
            if entry is None:
                raise KeyError(f"Key not found: {key_id}")
            if entry.locked or entry.plaintext_key is None:
                raise PermissionError(f"Key is locked and cannot be decrypted: {key_id}")
            return entry.plaintext_key

    def add_key(
        self,
        base_url: str,
        api_key: str,
        label: str = "",
        provider: ProviderType | str = ProviderType.auto,
        persist: bool = False,
        custom_config: CustomEndpointConfig | dict[str, Any] | None = None,
    ) -> KeyRecordPublic:
        """Add a RAM-only or Fernet-persisted key to the vault."""
        normalized_url = normalize_base_url(base_url)
        secret = api_key.strip() if isinstance(api_key, str) else ""
        if not secret:
            raise ValueError("API key must not be empty")

        prov = provider if isinstance(provider, ProviderType) else ProviderType(provider)
        custom_cfg = self._parse_custom_config(custom_config)
        masked = mask_api_key(secret)
        clean_label = sanitize_label(label)

        with self._lock:
            api_key_enc: str | None = None
            if persist:
                fernet = self._ensure_fernet()
                api_key_enc = fernet.encrypt(secret.encode("utf-8")).decode("utf-8")

            entry = _VaultEntry(
                id=uuid.uuid4().hex[:12],
                label=clean_label,
                base_url=normalized_url,
                provider=prov,
                masked_key=masked,
                persist=bool(persist),
                locked=False,
                custom_config=custom_cfg,
                created_at=datetime.now(timezone.utc).isoformat(),
                last_result=None,
                plaintext_key=secret,
                api_key_enc=api_key_enc,
            )
            self._records[entry.id] = entry
            if entry.persist:
                self._save_persisted()
            return entry.to_public()

    def delete_key(self, key_id: str) -> bool:
        """Delete a key by ID; return True if removed, False if not found."""
        with self._lock:
            entry = self._records.pop(key_id, None)
            if entry is None:
                return False
            if entry.persist:
                self._save_persisted()
            return True

    @staticmethod
    def _apply_result(entry: "_VaultEntry", result: CheckResult) -> None:
        """Store a result and, when it carries `used`, add today's usage snapshot."""
        entry.last_result = result
        used = result.quota.used if result.quota else None
        if isinstance(used, (int, float)) and used >= 0:
            entry.usage_history = record_usage_point(
                entry.usage_history, local_today(), float(used)
            )

    def update_last_result(self, key_id: str, result: CheckResult) -> KeyRecordPublic:
        """Attach the latest CheckResult to a stored key and persist if needed."""
        with self._lock:
            entry = self._records.get(key_id)
            if entry is None:
                raise KeyError(f"Key not found: {key_id}")
            self._apply_result(entry, result)
            if entry.persist:
                self._save_persisted()
            return entry.to_public()

    def update_last_results(
        self, results: dict[str, CheckResult]
    ) -> dict[str, KeyRecordPublic]:
        """Attach many results and write the vault once instead of once per key."""
        updated: dict[str, KeyRecordPublic] = {}
        if not results:
            return updated
        with self._lock:
            needs_save = False
            for key_id, result in results.items():
                entry = self._records.get(key_id)
                if entry is None:
                    continue
                self._apply_result(entry, result)
                if entry.persist:
                    needs_save = True
                updated[key_id] = entry.to_public()
            if needs_save:
                self._save_persisted()
        return updated

    def vault_status(self) -> VaultStatus:
        """Return counts and key fingerprint metadata for the current vault."""
        with self._lock:
            entries = list(self._records.values())
            persisted_count = sum(1 for e in entries if e.persist)
            ram_count = sum(1 for e in entries if not e.persist)
            locked_count = sum(1 for e in entries if e.locked)
            return VaultStatus(
                key_fingerprint=self._key_fingerprint,
                vault_file=str(self.vault_file),
                total_count=len(entries),
                persisted_count=persisted_count,
                ram_count=ram_count,
                locked_count=locked_count,
            )

    def export_backup(self) -> dict[str, Any]:
        """Export encrypted persisted records without ever exposing plaintext or .vault.key."""
        with self._lock:
            persisted_entries = [entry for entry in self._records.values() if entry.persist]
            return {
                "version": 1,
                "exported_at": datetime.now(timezone.utc).isoformat(),
                "key_fingerprint": self._key_fingerprint,
                "records": [entry.to_persisted_dict() for entry in persisted_entries],
            }

    def restore_backup(
        self,
        backup_dict: dict[str, Any],
        mode: Literal["merge", "replace"] = "merge",
    ) -> dict[str, Any]:
        """Restore persisted records from an encrypted backup dictionary."""
        if mode not in ("merge", "replace"):
            raise ValueError(f"Unsupported restore mode: {mode!r}")
        if not isinstance(backup_dict, dict):
            raise ValueError("Backup payload must be a JSON object")

        raw_records = backup_dict.get("records")
        if not isinstance(raw_records, list):
            raise ValueError("Backup payload must contain a 'records' list")

        backup_fp = backup_dict.get("key_fingerprint")

        with self._lock:
            fingerprint_matches = (
                self._key_fingerprint is not None
                and self._fernet is not None
                and isinstance(backup_fp, str)
                and backup_fp == self._key_fingerprint
            )

            imported_entries: list[_VaultEntry] = []
            skipped_count = 0
            locked_count = 0

            existing_ids = set(self._records.keys()) if mode == "merge" else {
                k for k, v in self._records.items() if not v.persist
            }
            seen_import_ids: set[str] = set()

            for raw_item in raw_records:
                if not isinstance(raw_item, dict):
                    skipped_count += 1
                    continue

                raw_enc = raw_item.get("api_key_enc")
                raw_url = raw_item.get("base_url")
                if not isinstance(raw_enc, str) or not raw_enc.strip() or not isinstance(raw_url, str):
                    skipped_count += 1
                    continue

                try:
                    normalized_url = normalize_base_url(raw_url)
                except ValueError:
                    skipped_count += 1
                    continue

                rec_id = str(raw_item.get("id") or "").strip() or uuid.uuid4().hex[:12]
                if rec_id in existing_ids or rec_id in seen_import_ids:
                    skipped_count += 1
                    continue
                seen_import_ids.add(rec_id)

                if fingerprint_matches:
                    plaintext, locked = self._decrypt_token(raw_enc)
                else:
                    plaintext, locked = None, True

                if locked:
                    locked_count += 1

                masked = str(raw_item.get("masked_key") or "")
                if plaintext and not masked:
                    masked = mask_api_key(plaintext)

                try:
                    provider = ProviderType(raw_item.get("provider", ProviderType.auto.value))
                except ValueError:
                    provider = ProviderType.auto

                try:
                    custom_cfg = self._parse_custom_config(raw_item.get("custom_config"))
                except Exception:
                    custom_cfg = None

                try:
                    last_res = self._parse_last_result(raw_item.get("last_result"))
                except Exception:
                    last_res = None

                imported_entries.append(
                    _VaultEntry(
                        id=rec_id,
                        label=sanitize_label(raw_item.get("label")),
                        base_url=normalized_url,
                        provider=provider,
                        masked_key=masked,
                        persist=True,
                        locked=locked,
                        custom_config=custom_cfg,
                        created_at=str(
                            raw_item.get("created_at") or datetime.now(timezone.utc).isoformat()
                        ),
                        last_result=last_res,
                        plaintext_key=plaintext,
                        api_key_enc=raw_enc,
                    )
                )

            if mode == "replace":
                # Keep RAM-only keys; replace all persisted keys.
                self._records = {
                    k: v for k, v in self._records.items() if not v.persist
                }

            for entry in imported_entries:
                self._records[entry.id] = entry

            if imported_entries or mode == "replace":
                self._save_persisted()

            warning = ""
            if locked_count > 0:
                if self._key_fingerprint is None:
                    warning = (
                        f"Không có file .vault.key cục bộ; {locked_count} key được khôi phục "
                        "ở trạng thái locked (giữ nguyên api_key_enc)."
                    )
                elif not fingerprint_matches:
                    warning = (
                        f"Sai key_fingerprint (backup={backup_fp!r}, local={self._key_fingerprint!r}); "
                        f"{locked_count} key bị đánh dấu locked (giữ nguyên api_key_enc)."
                    )
                else:
                    warning = f"{locked_count} key không thể giải mã và bị đánh dấu locked."

            return {
                "imported_count": len(imported_entries),
                "locked_count": locked_count,
                "skipped_count": skipped_count,
                "warning": warning,
            }
