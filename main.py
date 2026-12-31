#!/usr/bin/env python3
"""Unified entry point for AegisLedger v2.3.

Usage:
    python main.py api                           # Launch FastAPI server + interactive web dashboard on :8000
    python main.py cli                           # Launch interactive zero-trust CLI
    python main.py benchmark                     # Run empirical benchmarks & generate plots
    python main.py verify-proof <bundle.json>    # Offline trustless verification of .aegisproof.json
"""

import argparse
import json
from pathlib import Path
import sys


def main() -> None:
    parser = argparse.ArgumentParser(description="AegisLedger v2.3")
    parser.add_argument(
        "mode",
        nargs="?",
        default="api",
        choices=["api", "cli", "benchmark", "verify-proof"],
        help="Execution mode (default: api)",
    )
    parser.add_argument("bundle_path", nargs="?", default=None, help="Path to .aegisproof.json (for verify-proof)")
    parser.add_argument("--rpc", default=None, help="Optional EVM RPC URL for live on-chain verification")
    parser.add_argument("--host", default="127.0.0.1", help="API host")
    parser.add_argument("--port", type=int, default=8000, help="API port")
    args = parser.parse_args()

    if args.mode == "api":
        import uvicorn
        from securevault.api.app import create_app

        print(f"Starting AegisLedger v2.3 Dashboard & API at http://{args.host}:{args.port}")
        uvicorn.run(create_app(), host=args.host, port=args.port)
    elif args.mode == "cli":
        from securevault.cli.main import run_cli

        run_cli()
    elif args.mode == "benchmark":
        from benchmarks.run_benchmarks import run_all_benchmarks

        run_all_benchmarks()
    elif args.mode == "verify-proof":
        from securevault.ledger.proof_bundle import verify_proof_bundle

        if not args.bundle_path:
            print("Usage: python main.py verify-proof <path/to/bundle.aegisproof.json> [--rpc <EVM_RPC_URL>]")
            sys.exit(1)
        bundle = json.loads(Path(args.bundle_path).read_text(encoding="utf-8"))
        report = verify_proof_bundle(bundle, rpc_url=args.rpc)
        print(json.dumps(report, indent=2))
        sys.exit(0 if report["valid"] else 2)


if __name__ == "__main__":
    main()
