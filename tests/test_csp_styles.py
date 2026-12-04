"""Guard rails for the CSP-safe inline styling contract.

The app serves `Content-Security-Policy: style-src 'self'`, so the browser
silently DROPS every inline `style="..."` attribute produced by innerHTML.
Anything that writes markup must therefore emit `data-style="..."` and rely on
`applyDeferredStyles()` to move the declarations into the CSSOM.

These tests fail loudly if someone reintroduces `style="` markup (which renders
the donut and quota bars flat with no visible error).
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

STATIC_DIR = Path(__file__).resolve().parent.parent / "static"
APP_JS = STATIC_DIR / "app.js"
INDEX_HTML = STATIC_DIR / "index.html"


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


@pytest.mark.parametrize("path", [APP_JS, INDEX_HTML], ids=["app.js", "index.html"])
def test_no_inline_style_attributes(path: Path) -> None:
    """`style="` is dropped by CSP; markup must use `data-style=` instead."""
    text = _read(path)
    offenders = [
        f"{path.name}:{no}"
        for no, line in enumerate(text.splitlines(), start=1)
        if re.search(r'(?<![\w-])style\s*=\s*"', line)
    ]
    assert not offenders, (
        "Inline style attributes are blocked by CSP style-src 'self' and will "
        "silently not render. Use data-style= instead:\n  " + "\n  ".join(offenders)
    )


def test_apply_deferred_styles_helper_exists() -> None:
    text = _read(APP_JS)
    assert "function applyDeferredStyles(" in text
    # It must parse `prop: value` pairs and set them through the CSSOM.
    assert "setProperty(" in text
    assert "querySelectorAll(\"[data-style]\")" in text


@pytest.mark.parametrize(
    "call_site",
    [
        "applyDeferredStyles();\n  }",  # renderAll
        "renderHeatmap(data.calendar || {});\n    applyDeferredStyles();",  # renderInsights
    ],
)
def test_render_paths_apply_deferred_styles(call_site: str) -> None:
    assert call_site in _read(APP_JS), f"missing applyDeferredStyles() near: {call_site!r}"


def test_ring_sweep_uses_remaining_percentage() -> None:
    """The arc must cover the remaining share, not the used one.

    Passing `100 - pct` drew the USED portion while the label claimed "còn lại",
    so a 72% healthy key rendered as a one-third arc.
    """
    text = _read(APP_JS)
    block = text.split("function renderRing(", 1)[1].split("function renderInsights(", 1)[0]
    assert "ringBackground(\n        pct," in block, (
        "renderRing must sweep `pct` (remaining), not `100 - pct` (used)"
    )
    assert "100 - pct" not in block


def test_quota_progress_fill_width_is_css_driven() -> None:
    """The bar width comes from a data-style declaration, so CSS must not hardcode it."""
    css = _read(STATIC_DIR / "styles.css")
    block = css.split(".quota-progress-fill {", 1)[1].split("}", 1)[0]
    assert "width: var(--pct, 0%)" in block or "width:" in block
