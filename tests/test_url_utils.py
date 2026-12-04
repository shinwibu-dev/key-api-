"""Unit tests for app.url_utils."""

from __future__ import annotations

from decimal import Decimal
import math

import pytest

from app.url_utils import (
    extract_json_path,
    mask_api_key,
    mask_url_query_secret,
    normalize_base_url,
    split_v1_root,
    strip_endpoint_suffix,
    to_float,
    truncate_json_for_trace,
)


class TestStripEndpointSuffix:
    @pytest.mark.parametrize(
        ("raw_url", "expected"),
        [
            ("https://api.openai.com", "https://api.openai.com"),
            ("https://api.openai.com/", "https://api.openai.com"),
            ("  https://API.OpenAI.com/v1/  ", "https://api.openai.com/v1"),
            ("https://api.openai.com/v1/chat/completions", "https://api.openai.com"),
            ("https://api.openai.com/v1/completions", "https://api.openai.com"),
            ("https://api.openai.com/v1/embeddings", "https://api.openai.com"),
            ("https://api.openai.com/v1/responses", "https://api.openai.com"),
            ("https://api.openai.com/v1/models", "https://api.openai.com"),
            ("https://api.openai.com/v1/audio/transcriptions", "https://api.openai.com"),
            ("https://api.openai.com/v1/audio/translations", "https://api.openai.com"),
            ("https://api.openai.com/v1/images/generations", "https://api.openai.com"),
            ("https://api.openai.com/v1/moderations", "https://api.openai.com"),
            ("https://api.anthropic.com/v1/messages", "https://api.anthropic.com"),
            ("https://api.anthropic.com/messages", "https://api.anthropic.com"),
            ("https://example.com/chat/completions", "https://example.com"),
            ("https://example.com/completions", "https://example.com"),
            ("https://example.com/embeddings", "https://example.com"),
            ("https://example.com/responses", "https://example.com"),
            ("https://example.com/models", "https://example.com"),
            ("https://generativelanguage.googleapis.com/v1beta/models", "https://generativelanguage.googleapis.com"),
            ("https://generativelanguage.googleapis.com/v1alpha/models", "https://generativelanguage.googleapis.com"),
            (
                "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:generateContent",
                "https://generativelanguage.googleapis.com",
            ),
            ("https://example.com/proxy/v1", "https://example.com/proxy/v1"),
            ("https://example.com/proxy/v1/", "https://example.com/proxy/v1"),
            ("https://example.com/proxy/v1/chat/completions", "https://example.com/proxy"),
            ("https://example.com/proxy/chat/completions", "https://example.com/proxy"),
            ("http://127.0.0.1:8080/v1/models/", "http://127.0.0.1:8080"),
            ("http://localhost:80//proxy///v1/messages", "http://localhost/proxy"),
            ("https://api.openai.com:443/v1/models?x=1#frag", "https://api.openai.com"),
            ("https://[::1]:8443/proxy/v1/", "https://[::1]:8443/proxy/v1"),
        ],
    )
    def test_valid_urls_and_suffix_stripping(self, raw_url: str, expected: str) -> None:
        assert strip_endpoint_suffix(raw_url) == expected
        assert normalize_base_url(raw_url) == expected

    @pytest.mark.parametrize(
        "bad_url",
        [
            "",
            "   ",
            "api.openai.com",
            "ftp://api.openai.com",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "https://",
            "http:///v1/models",
            "https://api.openai.com/v1 /models",
            "https://user:pass@api.openai.com/v1",
            "https://api.openai.com:notaport/v1",
            "https://api.openai.com:99999/v1",
        ],
    )
    def test_invalid_urls_raise_value_error(self, bad_url: str) -> None:
        with pytest.raises(ValueError):
            strip_endpoint_suffix(bad_url)
        with pytest.raises(ValueError):
            normalize_base_url(bad_url)

    def test_non_string_raises_value_error(self) -> None:
        with pytest.raises(ValueError):
            strip_endpoint_suffix(None)  # type: ignore[arg-type]


class TestSplitV1Root:
    @pytest.mark.parametrize(
        ("clean_url", "expected"),
        [
            ("https://host/v1", ("https://host", "https://host/v1")),
            ("https://host/proxy/v1", ("https://host/proxy", "https://host/proxy/v1")),
            ("https://host/proxy/V1", ("https://host/proxy", "https://host/proxy/V1")),
            ("https://host", ("https://host", "https://host/v1")),
            ("https://host/proxy", ("https://host/proxy", "https://host/proxy/v1")),
            ("https://host/v1alpha", ("https://host/v1alpha", "https://host/v1alpha/v1")),
            ("http://127.0.0.1:3000/sub/v1/", ("http://127.0.0.1:3000/sub", "http://127.0.0.1:3000/sub/v1")),
        ],
    )
    def test_split_v1_root(self, clean_url: str, expected: tuple[str, str]) -> None:
        assert split_v1_root(clean_url) == expected

    def test_split_v1_root_rejects_invalid_url(self) -> None:
        with pytest.raises(ValueError):
            split_v1_root("not-a-url")


class TestMasking:
    def test_mask_api_key_lengths(self) -> None:
        assert mask_api_key("") == ""
        assert mask_api_key("   ") == ""
        assert mask_api_key("abc") == "***"
        assert mask_api_key("123456") == "******"
        assert mask_api_key("sk-1234") == "sk...34"
        assert mask_api_key("123456789012") == "12...12"

        long_secret = "sk-proj-supersecret-9876"
        masked = mask_api_key(f"  {long_secret}  ")
        assert masked == "sk-pro...9876"
        assert long_secret not in masked

    def test_mask_url_query_secret(self) -> None:
        assert mask_url_query_secret("") == ""
        plain_url = "https://example.com/v1/models"
        assert mask_url_query_secret(plain_url) == plain_url

        secret = "AIzaSySecretTokenValue9999"
        url = f"https://generativelanguage.googleapis.com/v1beta/models?key={secret}&pageSize=10#top"
        masked_url = mask_url_query_secret(url)
        assert secret not in masked_url
        assert "key=AIzaSy...9999" in masked_url
        assert "pageSize=10" in masked_url
        assert masked_url.endswith("#top")

        empty_secret_url = "https://example.com/quota?API_KEY=&token=short&other=ok"
        masked_empty = mask_url_query_secret(empty_secret_url)
        assert "API_KEY=***" in masked_empty
        assert "token=*****" in masked_empty
        assert "other=ok" in masked_empty


class TestExtractJsonPath:
    def test_nested_dicts_and_list_indices(self) -> None:
        payload = {
            "is_available": True,
            "balance_infos": [
                {
                    "currency": "CNY",
                    "total_balance": "123.45",
                    "granted_balance": 0,
                    "flag": False,
                    "empty": "",
                },
                {
                    "currency": "USD",
                    "total_balance": "10.00",
                },
            ],
            "nested": {"items": [{"val": 42}]},
        }

        assert extract_json_path(payload, "balance_infos.0.total_balance") == "123.45"
        assert extract_json_path(payload, "balance_infos[0].currency") == "CNY"
        assert extract_json_path(payload, "balance_infos.1.total_balance") == "10.00"
        assert extract_json_path(payload, " .nested.items[0].val. ") == 42
        # Falsy leaf values must be returned verbatim rather than treated as missing.
        assert extract_json_path(payload, "balance_infos.0.granted_balance") == 0
        assert extract_json_path(payload, "balance_infos.0.flag") is False
        assert extract_json_path(payload, "balance_infos.0.empty") == ""

    def test_missing_and_invalid_paths_return_none(self) -> None:
        payload = {"balance_infos": [{"total_balance": 5}], "scalar": "abc"}
        assert extract_json_path(None, "a.b") is None
        assert extract_json_path(payload, "") is None
        assert extract_json_path(payload, "   ") is None
        assert extract_json_path(payload, None) is None  # type: ignore[arg-type]
        assert extract_json_path(payload, "missing") is None
        assert extract_json_path(payload, "balance_infos.99.total_balance") is None
        assert extract_json_path(payload, "balance_infos.not_an_index.total_balance") is None
        assert extract_json_path(payload, "scalar.child") is None


class TestToFloat:
    @pytest.mark.parametrize(
        ("raw", "expected"),
        [
            (0, 0.0),
            (42, 42.0),
            (3.14, 3.14),
            (Decimal("12.50"), 12.5),
            ("100", 100.0),
            ("  1,234.56  ", 1234.56),
            ("-0.25", -0.25),
        ],
    )
    def test_valid_conversions(self, raw: object, expected: float) -> None:
        assert to_float(raw) == pytest.approx(expected)

    @pytest.mark.parametrize(
        "raw",
        [
            None,
            True,
            False,
            "",
            "   ",
            "abc",
            "nan",
            "inf",
            "-inf",
            math.nan,
            math.inf,
            -math.inf,
            [],
            {},
        ],
    )
    def test_invalid_conversions_return_none(self, raw: object) -> None:
        assert to_float(raw) is None


class TestTruncateJsonForTrace:
    def test_truncates_strings_lists_nonfinite_and_depth(self) -> None:
        long_str = "a" * 50
        payload = {
            123: long_str,
            "items": list(range(10)),
            "nan_val": math.nan,
            "inf_val": math.inf,
            "ok_bool": True,
            "tuple_val": ("hello", "x" * 25),
        }
        truncated = truncate_json_for_trace(payload, max_list_items=3, max_str_len=10)
        assert truncated["123"] == "aaaaaaa..."
        assert truncated["items"] == [0, 1, 2]
        assert truncated["nan_val"] is None
        assert truncated["inf_val"] is None
        assert truncated["ok_bool"] is True
        assert truncated["tuple_val"] == ["hello", "xxxxxxx..."]

        # Verify depth guard stops cleanly at depth 32.
        deep: dict[str, object] = {}
        cur = deep
        for i in range(40):
            nxt: dict[str, object] = {}
            cur[f"k{i}"] = nxt
            cur = nxt
        res = truncate_json_for_trace(deep)
        node: object = res
        for i in range(32):
            assert isinstance(node, dict)
            node = node[f"k{i}"]
        assert node == "[max depth]"
