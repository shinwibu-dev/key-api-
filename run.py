"""Local launcher for API Key Quota & Token Checker (binds strictly to 127.0.0.1)."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys
import threading
import webbrowser

_PROJECT_ROOT = Path(__file__).resolve().parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

import uvicorn  # noqa: E402
from app.main import app  # noqa: E402


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse launcher command-line arguments."""
    parser = argparse.ArgumentParser(
        description="Run API Key Quota & Token Checker locally on 127.0.0.1.",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8787,
        help="Local TCP port to bind on 127.0.0.1 (default: 8787).",
    )
    parser.add_argument(
        "--no-browser",
        action="store_true",
        help="Do not automatically open the web UI in the default browser.",
    )
    args = parser.parse_args(argv)
    if args.port < 1 or args.port > 65535:
        parser.error("--port must be between 1 and 65535")
    return args


def main(argv: list[str] | None = None) -> None:
    """Start the local FastAPI server and optionally open the browser."""
    args = parse_args(argv)
    host = "127.0.0.1"
    url = f"http://{host}:{args.port}"

    timer: threading.Timer | None = None
    if not args.no_browser:
        timer = threading.Timer(0.8, webbrowser.open, args=(url,))
        timer.daemon = True
        timer.start()

    try:
        uvicorn.run(app, host=host, port=args.port, log_level="info")
    finally:
        if timer is not None:
            timer.cancel()


if __name__ == "__main__":
    main()
