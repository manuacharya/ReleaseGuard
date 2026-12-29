"""Loopback entry points for ReleaseGuard."""

import argparse
from pathlib import Path

import uvicorn

from .api import create_app


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="releaseguard", description=__doc__)
    subcommands = parser.add_subparsers(dest="command", required=True)
    serve = subcommands.add_parser("serve", help="Start the local REST API")
    serve.add_argument("--root", required=True, action="append", type=Path)
    serve.add_argument("--db", type=Path, default=Path("releaseguard.sqlite3"))
    serve.add_argument("--port", type=int, default=8765)
    serve.add_argument("--allow-live-audit", action="store_true")
    args = parser.parse_args(argv)
    if args.command == "serve":
        try:
            app = create_app(
                args.db,
                tuple(path.absolute() for path in args.root),
                permit_live=args.allow_live_audit,
            )
        except (OSError, ValueError) as exc:
            parser.error(str(exc))
        uvicorn.run(app, host="127.0.0.1", port=args.port)


if __name__ == "__main__":
    main()
