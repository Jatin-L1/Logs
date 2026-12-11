"""Command-line entry points."""

import argparse
import json
import logging
import sys
from pathlib import Path

from .engine import ScanOptions, scan
from .patches import apply, rollback
from .reports import render
from .repository import RepositoryError, repository


def main():
    parser = argparse.ArgumentParser(
        prog="logguard", description="Review logging coverage on failure paths."
    )
    parser.add_argument("--version", action="version", version="LogGuard 1.0.0")
    parser.add_argument("--verbose", action="store_true", help="emit structured operational logs on stderr")
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("scan", "report", "suggest", "fix"):
        command = commands.add_parser(name)
        command.add_argument("repository", help="directory or HTTPS GitHub repository")
        command.add_argument("--no-cache", action="store_true")
        command.add_argument("--include-tests", action="store_true")
        command.add_argument("--max-files", type=int, default=5000)
        if name == "fix":
            command.add_argument(
                "--approve",
                action="append",
                default=[],
                metavar="FINDING_ID",
                help="repeat for each approved patch from suggest",
            )
        else:
            command.add_argument(
                "--format",
                choices=("text", "json", "markdown"),
                default="markdown" if name == "report" else "text",
            )
            command.add_argument("--no-ai", action="store_true")
            command.add_argument(
                "--fail-on",
                choices=("high", "medium", "low"),
                help="return exit status 3 if any finding meets this severity",
            )
    undo = commands.add_parser("rollback")
    undo.add_argument("repository")
    undo.add_argument("transaction")
    web = commands.add_parser("serve")
    web.add_argument("--host", default="127.0.0.1")
    web.add_argument("--port", type=int, default=3000)
    web.add_argument(
        "--root", type=Path, default=Path.cwd(), help="allow local directories under this root"
    )
    web.add_argument(
        "--allow-fixes", action="store_true", help="enable approved edits under the allowed root"
    )
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO if args.verbose else logging.WARNING, format="%(message)s")
    try:
        if args.command == "serve":
            import uvicorn

            from .web import create_app

            uvicorn.run(
                create_app(args.root, args.allow_fixes), host=args.host, port=args.port, access_log=False
            )
            return 0
        if args.command == "rollback":
            with repository(args.repository, allow_remote=False) as (root, _):
                print(json.dumps(rollback(root, args.transaction), indent=2))
            return 0
        if args.command == "fix":
            if not args.approve:
                parser.error("fix requires one or more --approve FINDING_ID arguments from suggest")
            with repository(args.repository, allow_remote=False) as (root, _):
                report = scan(
                    str(root),
                    ScanOptions(
                        "suggest",
                        not args.no_cache,
                        False,
                        args.max_files,
                        include_tests=args.include_tests,
                    ),
                )
                print(json.dumps(apply(root, report["issues"], args.approve), indent=2))
            return 0
        mode = "suggest" if args.command == "suggest" else "audit"
        report = scan(
            args.repository,
            ScanOptions(
                mode, not args.no_cache, not args.no_ai, args.max_files, include_tests=args.include_tests
            ),
        )
        sys.stdout.write(render(report, args.format))
        severity = {"high": 3, "medium": 2, "low": 1}
        if args.fail_on and any(
            severity[issue["severity"]] >= severity[args.fail_on] for issue in report["issues"]
        ):
            return 3
        return 0
    except BrokenPipeError:
        return 0
    except (RepositoryError, ValueError, OSError) as exc:
        message = str(exc) if isinstance(exc, (RepositoryError, ValueError)) else "File operation failed."
        print("logguard: " + message, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
