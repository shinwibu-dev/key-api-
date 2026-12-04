"""Unit tests for app.vault."""

from __future__ import annotations

import json
from pathlib import Path

from cryptography.fernet import Fernet
import pytest

from app.models import CheckResult, CustomEndpointConfig, ProviderType, QuotaInfo
from app.vault import VaultManager


def _sample_result(status: str = "ok_quota") -> CheckResult:
    return CheckResult(
        status=status,  # type: ignore[arg-type]
        status_reason="Quota available",
        detected_provider="openrouter",
        normalized_base_url="https://openrouter.ai/api/v1",
        quota=QuotaInfo(total=10.0, used=2.5, remaining=7.5, currency="USD"),
        models=["openai/gpt-4o-mini"],
        model_count=1,
        latency_ms=42,
        checked_at="2026-12-04T12:00:00+00:00",
    )


class TestRamOnlyKeys:
    def test_ram_only_keys_never_create_disk_artifacts(self, tmp_path: Path) -> None:
        data_dir = tmp_path / "vault_data"
        vault = VaultManager(data_dir=data_dir)
        secret = "sk-ram-only-secret-1234567890"

        rec = vault.add_key(
            base_url="https://api.openai.com/v1/chat/completions",
            api_key=secret,
            label="RAM Key",
            provider=ProviderType.openai_compat,
            persist=False,
        )

        assert rec.persist is False
        assert rec.locked is False
        assert rec.base_url == "https://api.openai.com"
        assert secret not in rec.masked_key
        assert secret not in rec.model_dump_json()

        assert not (data_dir / "vault.json").exists()
        assert not (data_dir / ".vault.key").exists()
        assert not data_dir.exists()

        assert vault.get_secret(rec.id) == secret
        updated = vault.update_last_result(rec.id, _sample_result())
        assert updated.last_result is not None
        assert updated.last_result.model_count == 1
        assert not (data_dir / "vault.json").exists()
        assert not (data_dir / ".vault.key").exists()

        status = vault.vault_status()
        assert status.total_count == 1
        assert status.ram_count == 1
        assert status.persisted_count == 0
        assert status.locked_count == 0
        assert status.key_fingerprint is None

        # A fresh VaultManager sees no persisted records.
        reloaded = VaultManager(data_dir=data_dir)
        assert reloaded.list_public() == []

        assert vault.delete_key(rec.id) is True
        assert vault.delete_key(rec.id) is False
        assert not (data_dir / "vault.json").exists()
        assert not (data_dir / ".vault.key").exists()


class TestPersistedEncryption:
    def test_persisted_keys_encrypt_cleanly_and_reload(self, tmp_path: Path) -> None:
        data_dir = tmp_path / "vault_data"
        vault = VaultManager(data_dir=data_dir)
        secret = "sk-persist-secret-abcdefgh1234"
        custom_cfg = CustomEndpointConfig(
            quota_url="https://custom.example/quota",
            auth_mode="x-api-key",
            auth_name="X-Custom-Key",
            remaining_path="data.remaining",
            unit_divisor=100.0,
        )

        rec = vault.add_key(
            base_url="https://custom.example/v1/models",
            api_key=secret,
            label="Persisted Key",
            provider=ProviderType.custom,
            persist=True,
            custom_config=custom_cfg,
        )

        assert rec.persist is True
        assert rec.locked is False
        assert vault.vault_file.exists()
        assert vault.key_file.exists()

        raw_vault_text = vault.vault_file.read_text(encoding="utf-8")
        assert secret not in raw_vault_text
        raw_vault_json = json.loads(raw_vault_text)
        assert len(raw_vault_json["records"]) == 1
        assert raw_vault_json["records"][0]["api_key_enc"]
        assert raw_vault_json["records"][0]["api_key_enc"] != secret

        status = vault.vault_status()
        assert status.persisted_count == 1
        assert status.ram_count == 0
        assert status.locked_count == 0
        assert status.key_fingerprint is not None and len(status.key_fingerprint) == 16

        # Reload with the same data_dir and verify decryption.
        reloaded = VaultManager(data_dir=data_dir)
        items = reloaded.list_public()
        assert len(items) == 1
        assert items[0].id == rec.id
        assert items[0].locked is False
        assert items[0].custom_config is not None
        assert items[0].custom_config.unit_divisor == 100.0
        assert reloaded.get_secret(rec.id) == secret


class TestLockedVaultSafety:
    def test_wrong_key_locks_record_and_never_overwrites_api_key_enc(self, tmp_path: Path) -> None:
        data_dir = tmp_path / "vault_data"
        vault = VaultManager(data_dir=data_dir)
        secret_a = "sk-locked-key-A-secret-9999"
        secret_c = "sk-delete-key-C-secret-8888"

        rec_a = vault.add_key("https://api.deepseek.com", secret_a, label="Key A", persist=True)
        rec_c = vault.add_key("https://api.moonshot.cn", secret_c, label="Key C", persist=True)

        original_key_bytes = vault.key_file.read_bytes()
        original_vault_data = json.loads(vault.vault_file.read_text(encoding="utf-8"))
        original_enc_a = next(
            r["api_key_enc"] for r in original_vault_data["records"] if r["id"] == rec_a.id
        )
        assert original_enc_a

        # Replace .vault.key with a different valid Fernet key -> InvalidToken on decrypt.
        wrong_key = Fernet.generate_key()
        vault.key_file.write_bytes(wrong_key)

        locked_vault = VaultManager(data_dir=data_dir)
        pub_a = locked_vault.get_public(rec_a.id)
        assert pub_a.locked is True
        assert locked_vault.vault_status().locked_count == 2
        with pytest.raises(PermissionError):
            locked_vault.get_secret(rec_a.id)

        # Mutate the vault: add another persisted key, update last_result, and delete rec_c.
        secret_b = "sk-new-key-B-secret-7777"
        rec_b = locked_vault.add_key("https://openrouter.ai/api/v1", secret_b, label="Key B", persist=True)
        locked_vault.update_last_result(rec_b.id, _sample_result())
        assert locked_vault.delete_key(rec_c.id) is True

        # Verify locked record A kept its exact original ciphertext (never overwritten with "").
        after_data = json.loads(locked_vault.vault_file.read_text(encoding="utf-8"))
        enc_by_id = {r["id"]: r["api_key_enc"] for r in after_data["records"]}
        assert rec_a.id in enc_by_id
        assert enc_by_id[rec_a.id] == original_enc_a
        assert enc_by_id[rec_a.id] != ""
        assert rec_c.id not in enc_by_id
        assert locked_vault.get_secret(rec_b.id) == secret_b

        # Restore original .vault.key -> Key A unlocks with exact original plaintext.
        vault.key_file.write_bytes(original_key_bytes)
        unlocked_again = VaultManager(data_dir=data_dir)
        assert unlocked_again.get_public(rec_a.id).locked is False
        assert unlocked_again.get_secret(rec_a.id) == secret_a
        assert unlocked_again.get_public(rec_b.id).locked is True

    def test_missing_key_file_locks_record_and_preserves_ciphertext(self, tmp_path: Path) -> None:
        data_dir = tmp_path / "vault_data"
        vault = VaultManager(data_dir=data_dir)
        secret_a = "sk-missing-key-file-secret-1111"
        rec_a = vault.add_key("https://api.openai.com", secret_a, label="Key A", persist=True)

        original_key_bytes = vault.key_file.read_bytes()
        original_vault_data = json.loads(vault.vault_file.read_text(encoding="utf-8"))
        original_enc_a = original_vault_data["records"][0]["api_key_enc"]

        # Remove .vault.key entirely.
        vault.key_file.unlink()

        locked_vault = VaultManager(data_dir=data_dir)
        assert locked_vault.get_public(rec_a.id).locked is True
        assert locked_vault.vault_status().key_fingerprint is None
        with pytest.raises(PermissionError):
            locked_vault.get_secret(rec_a.id)

        # Adding a RAM-only key must not touch vault.json or .vault.key.
        ram_rec = locked_vault.add_key("https://api.openai.com", "sk-ram-only-temp-2222", persist=False)
        assert not locked_vault.key_file.exists()
        assert locked_vault.get_secret(ram_rec.id) == "sk-ram-only-temp-2222"

        # Adding a new persisted key creates a new .vault.key, yet MUST preserve rec_a's api_key_enc.
        rec_b = locked_vault.add_key("https://api.deepseek.com", "sk-fresh-key-B-3333", persist=True)
        after_data = json.loads(locked_vault.vault_file.read_text(encoding="utf-8"))
        enc_by_id = {r["id"]: r["api_key_enc"] for r in after_data["records"]}
        assert enc_by_id[rec_a.id] == original_enc_a
        assert enc_by_id[rec_a.id] != ""
        assert locked_vault.get_public(rec_a.id).locked is True
        assert locked_vault.get_public(rec_b.id).locked is False

        # Putting the original key file back recovers rec_a cleanly.
        locked_vault.key_file.write_bytes(original_key_bytes)
        recovered = VaultManager(data_dir=data_dir)
        assert recovered.get_public(rec_a.id).locked is False
        assert recovered.get_secret(rec_a.id) == secret_a

    def test_corrupt_key_file_locks_and_blocks_overwrite(self, tmp_path: Path) -> None:
        data_dir = tmp_path / "vault_data"
        vault = VaultManager(data_dir=data_dir)
        secret_a = "sk-corrupt-key-file-secret-4444"
        rec_a = vault.add_key("https://api.openai.com", secret_a, persist=True)
        original_enc_a = json.loads(vault.vault_file.read_text(encoding="utf-8"))["records"][0]["api_key_enc"]

        vault.key_file.write_bytes(b"corrupted-not-fernet")
        locked_vault = VaultManager(data_dir=data_dir)
        assert locked_vault.get_public(rec_a.id).locked is True
        with pytest.raises(PermissionError):
            locked_vault.get_secret(rec_a.id)
        with pytest.raises(RuntimeError):
            locked_vault.add_key("https://api.openai.com", "sk-should-fail-5555", persist=True)

        after_enc_a = json.loads(locked_vault.vault_file.read_text(encoding="utf-8"))["records"][0]["api_key_enc"]
        assert after_enc_a == original_enc_a


class TestBackupAndRestore:
    def test_export_backup_contains_no_key_file_or_plaintext(self, tmp_path: Path) -> None:
        vault = VaultManager(data_dir=tmp_path / "src_vault")
        persisted_secret = "sk-backup-persisted-secret-123456"
        ram_secret = "sk-backup-ram-secret-654321"

        p_rec = vault.add_key("https://api.deepseek.com", persisted_secret, label="Persisted", persist=True)
        vault.add_key("https://api.openai.com", ram_secret, label="RAM Only", persist=False)

        key_material = vault.key_file.read_text(encoding="utf-8").strip()
        backup = vault.export_backup()
        serialized = json.dumps(backup, ensure_ascii=False)

        assert persisted_secret not in serialized
        assert ram_secret not in serialized
        assert key_material not in serialized
        assert "vault_key" not in backup
        assert backup["key_fingerprint"] == vault.vault_status().key_fingerprint
        assert len(backup["records"]) == 1
        assert backup["records"][0]["id"] == p_rec.id
        assert backup["records"][0]["api_key_enc"]

    def test_restore_backup_matching_fingerprint_merge_and_replace(self, tmp_path: Path) -> None:
        src_dir = tmp_path / "src_vault"
        vault = VaultManager(data_dir=src_dir)
        s1 = "sk-restore-match-1-abcdef"
        s2 = "sk-restore-match-2-ghijkl"

        r1 = vault.add_key("https://api.deepseek.com", s1, label="One", persist=True)
        r2 = vault.add_key("https://openrouter.ai/api/v1", s2, label="Two", persist=True)
        backup = vault.export_backup()

        # Delete r1 and add a RAM key, then merge-restore -> r1 restored, r2 skipped, RAM preserved.
        assert vault.delete_key(r1.id) is True
        ram = vault.add_key("https://api.openai.com", "sk-ram-keep-9999", label="RAM", persist=False)

        merge_summary = vault.restore_backup(backup, mode="merge")
        assert merge_summary["imported_count"] == 1
        assert merge_summary["locked_count"] == 0
        assert merge_summary["skipped_count"] == 1
        assert merge_summary["warning"] == ""
        assert vault.get_secret(r1.id) == s1
        assert vault.get_secret(r2.id) == s2
        assert vault.get_secret(ram.id) == "sk-ram-keep-9999"

        # Add an extra persisted key and test replace mode -> replaces persisted, keeps RAM.
        extra = vault.add_key("https://api.moonshot.cn", "sk-extra-remove-0000", label="Extra", persist=True)
        replace_summary = vault.restore_backup(backup, mode="replace")
        assert replace_summary["imported_count"] == 2
        assert replace_summary["locked_count"] == 0
        assert replace_summary["skipped_count"] == 0
        assert replace_summary["warning"] == ""

        with pytest.raises(KeyError):
            vault.get_public(extra.id)
        assert vault.get_secret(r1.id) == s1
        assert vault.get_secret(r2.id) == s2
        assert vault.get_secret(ram.id) == "sk-ram-keep-9999"

    def test_restore_backup_mismatched_fingerprint_marks_locked_and_preserves_ciphertext(
        self, tmp_path: Path
    ) -> None:
        src_vault = VaultManager(data_dir=tmp_path / "src_vault")
        secret = "sk-cross-machine-secret-987654"
        rec = src_vault.add_key("https://api.siliconflow.cn/v1", secret, label="Silicon", persist=True)
        backup = src_vault.export_backup()
        src_enc = backup["records"][0]["api_key_enc"]

        # Destination vault has a different .vault.key -> mismatched key_fingerprint.
        dst_dir = tmp_path / "dst_vault"
        dst_vault = VaultManager(data_dir=dst_dir)
        local_secret = "sk-local-dest-secret-112233"
        local_rec = dst_vault.add_key("https://api.openai.com", local_secret, label="Local", persist=True)
        assert dst_vault.vault_status().key_fingerprint != backup["key_fingerprint"]

        summary = dst_vault.restore_backup(backup, mode="merge")
        assert summary["imported_count"] == 1
        assert summary["locked_count"] == 1
        assert summary["skipped_count"] == 0
        assert summary["warning"]

        restored_pub = dst_vault.get_public(rec.id)
        assert restored_pub.locked is True
        with pytest.raises(PermissionError):
            dst_vault.get_secret(rec.id)
        assert dst_vault.get_secret(local_rec.id) == local_secret

        # Verify api_key_enc is preserved on disk and in subsequent backups.
        disk_data = json.loads(dst_vault.vault_file.read_text(encoding="utf-8"))
        enc_by_id = {r["id"]: r["api_key_enc"] for r in disk_data["records"]}
        assert enc_by_id[rec.id] == src_enc

        # Also test restoring into a completely empty vault with no .vault.key.
        empty_vault = VaultManager(data_dir=tmp_path / "empty_vault")
        empty_summary = empty_vault.restore_backup(backup, mode="merge")
        assert empty_summary["imported_count"] == 1
        assert empty_summary["locked_count"] == 1
        assert empty_summary["warning"]
        assert empty_vault.get_public(rec.id).locked is True
        with pytest.raises(PermissionError):
            empty_vault.get_secret(rec.id)

    def test_restore_backup_validation_and_bad_records(self, tmp_path: Path) -> None:
        vault = VaultManager(data_dir=tmp_path / "v")
        with pytest.raises(ValueError):
            vault.restore_backup({}, mode="merge")
        with pytest.raises(ValueError):
            vault.restore_backup({"records": []}, mode="invalid")  # type: ignore[arg-type]

        res = vault.restore_backup(
            {
                "key_fingerprint": "deadbeef00000000",
                "records": [
                    "not-a-dict",
                    {"id": "bad1", "base_url": "https://api.openai.com", "api_key_enc": ""},
                    {"id": "bad2", "base_url": "ftp://bad.host", "api_key_enc": "token"},
                ],
            },
            mode="merge",
        )
        assert res["imported_count"] == 0
        assert res["skipped_count"] == 3
