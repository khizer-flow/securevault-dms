#!/usr/bin/env python3
"""Unified entry point for SecureVault DMS v2.0.

Usage:
    python main.py api        # Launch FastAPI server + interactive web dashboard on :8000
    python main.py cli        # Launch interactive zero-trust CLI
    python main.py benchmark  # Run empirical benchmarks & generate plots
"""

import argparse
import sys


def main() -> None:
    parser = argparse.ArgumentParser(description="SecureVault DMS v2.0")
    parser.add_argument(
        "mode",
        nargs="?",
        default="api",
        choices=["api", "cli", "benchmark"],
        help="Execution mode (default: api)",
    )
    parser.add_argument("--host", default="127.0.0.1", help="API host")
    parser.add_argument("--port", type=int, default=8000, help="API port")
    args = parser.parse_args()

    if args.mode == "api":
        import uvicorn
        from securevault.api.app import create_app

        print(f"Starting SecureVault DMS v2.0 Dashboard & API at http://{args.host}:{args.port}")
        uvicorn.run(create_app(), host=args.host, port=args.port)
    elif args.mode == "cli":
        from securevault.cli.main import run_cli

        run_cli()
    elif args.mode == "benchmark":
        from benchmarks.run_benchmarks import run_all_benchmarks

        run_all_benchmarks()


if __name__ == "__main__":
    main()
