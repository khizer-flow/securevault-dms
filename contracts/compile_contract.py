"""Compile contracts/AuditAnchor.sol into real EVM bytecode & ABI (contracts/AuditAnchor.json)."""

from __future__ import annotations

import json
from pathlib import Path

import solcx

SOLC_VERSION = "0.8.20"
CONTRACTS_DIR = Path(__file__).resolve().parent
SOL_PATH = CONTRACTS_DIR / "AuditAnchor.sol"
ARTIFACT_PATH = CONTRACTS_DIR / "AuditAnchor.json"


def compile_audit_anchor() -> dict:
    """Install solc 0.8.20 if needed and compile AuditAnchor.sol to ABI + EVM bytecode."""
    installed = [str(v) for v in solcx.get_installed_solc_versions()]
    if SOLC_VERSION not in installed:
        solcx.install_solc(SOLC_VERSION)
    solcx.set_solc_version(SOLC_VERSION)

    source = SOL_PATH.read_text(encoding="utf-8")
    compiled = solcx.compile_standard(
        {
            "language": "Solidity",
            "sources": {"AuditAnchor.sol": {"content": source}},
            "settings": {
                "optimizer": {"enabled": True, "runs": 200},
                "outputSelection": {
                    "*": {
                        "*": ["abi", "evm.bytecode.object"]
                    }
                },
            },
        },
        solc_version=SOLC_VERSION,
    )

    contract_data = compiled["contracts"]["AuditAnchor.sol"]["AuditAnchor"]
    artifact = {
        "contractName": "AuditAnchor",
        "solcVersion": SOLC_VERSION,
        "abi": contract_data["abi"],
        "bytecode": "0x" + contract_data["evm"]["bytecode"]["object"],
    }
    ARTIFACT_PATH.write_text(json.dumps(artifact, indent=2), encoding="utf-8")
    return artifact


if __name__ == "__main__":
    art = compile_audit_anchor()
    print(f"Compiled {art['contractName']} (solc {art['solcVersion']})")
    print(f"Bytecode size: {(len(art['bytecode']) - 2) // 2} bytes -> {ARTIFACT_PATH}")
