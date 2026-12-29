"""Loopback entry points for ReleaseGuard."""

import argparse
import os
import sys
from importlib.util import find_spec
from pathlib import Path

import uvicorn

from .api import create_app
from .demo import DEMO_ENVIRONMENTS


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="releaseguard", description=__doc__)
    subcommands = parser.add_subparsers(dest="command", required=True)
    serve = subcommands.add_parser("serve", help="Start the local REST API")
    serve.add_argument("--root", required=True, action="append", type=Path)
    state = Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local" / "state")
    serve.add_argument("--db", type=Path, default=state / "releaseguard" / "history.sqlite3")
    serve.add_argument("--port", type=int, default=8765)
    serve.add_argument("--allow-live-audit", action="store_true")
    serve.add_argument(
        "--demo-root", type=Path, help="Use synthetic versions for shipped fixture directories"
    )
    dashboard = subcommands.add_parser("dashboard", help="Start the local Streamlit dashboard")
    dashboard.add_argument("--port", type=int, default=8501)
    dashboard.add_argument("--api-port", type=int, default=8765)
    args = parser.parse_args(argv)
    if args.command == "serve":
        try:
            roots = tuple(path.absolute() for path in args.root)
            examples = None
            if args.demo_root:
                demo = args.demo_root.absolute()
                if ".." in demo.parts or not any(demo.is_relative_to(root) for root in roots):
                    raise ValueError("Demo root must be within an authorized root")
                examples = {demo / name: versions for name, versions in DEMO_ENVIRONMENTS.items()}
            args.db.parent.mkdir(parents=True, exist_ok=True)
            app = create_app(
                args.db,
                roots,
                permit_live=args.allow_live_audit,
                demo_environments=examples,
            )
        except (OSError, ValueError) as exc:
            parser.error(str(exc))
        uvicorn.run(app, host="127.0.0.1", port=args.port)
        return

    if not find_spec("streamlit"):
        parser.error("Install the optional ReleaseGuard UI dependencies")
    script = Path(__file__).with_name("dashboard.py")
    os.environ["RELEASEGUARD_API_PORT"] = str(args.api_port)
    os.execv(
        sys.executable,
        [
            sys.executable,
            "-I",
            "-m",
            "streamlit",
            "run",
            str(script),
            "--server.address=127.0.0.1",
            f"--server.port={args.port}",
            "--server.headless=true",
            "--server.fileWatcherType=none",
            "--browser.gatherUsageStats=false",
            "--theme.base=dark",
            "--theme.primaryColor=#A78BFA",
            "--theme.backgroundColor=#0B0F19",
            "--theme.secondaryBackgroundColor=#182235",
            "--theme.textColor=#F8FAFC",
        ],
    )


if __name__ == "__main__":
    main()
