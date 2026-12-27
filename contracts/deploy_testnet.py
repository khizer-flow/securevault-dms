"""1-Command Public Testnet Deployer for AegisLedger AuditAnchor.sol (BSC Testnet / Sepolia).

Usage (PowerShell):
    # Example: Deploy to BNB Smart Chain Testnet (free tBNB from faucet)
    $env:DEPLOY_RPC_URL="https://data-seed-prebsc-1-s1.binance.org:8545"
    $env:DEPLOY_PRIVATE_KEY="0xYOUR_METAMASK_TESTNET_PRIVATE_KEY"
    python contracts/deploy_testnet.py

Once deployed, set these 3 env vars before running `python main.py api` so every
anchor transaction appears live on BscScan / Etherscan:
    SECUREVAULT_EVM_RPC_URL
    SECUREVAULT_EVM_PRIVATE_KEY
    SECUREVAULT_EVM_CONTRACT_ADDRESS
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from web3 import Web3

ROOT = Path(__file__).resolve().parent.parent
ARTIFACT_PATH = ROOT / "contracts" / "AuditAnchor.json"

EXPLORERS = {
    97: ("BSC Testnet", "https://testnet.bscscan.com"),
    56: ("BNB Smart Chain", "https://bscscan.com"),
    11155111: ("Ethereum Sepolia", "https://sepolia.etherscan.io"),
}


def deploy() -> None:
    rpc_url = os.getenv("DEPLOY_RPC_URL")
    priv_key = os.getenv("DEPLOY_PRIVATE_KEY")
    if not rpc_url or not priv_key:
        print("Set DEPLOY_RPC_URL and DEPLOY_PRIVATE_KEY environment variables first.")
        sys.exit(1)

    if not ARTIFACT_PATH.exists():
        from contracts.compile_contract import compile_audit_anchor
        compile_audit_anchor()

    artifact = json.loads(ARTIFACT_PATH.read_text(encoding="utf-8"))
    w3 = Web3(Web3.HTTPProvider(rpc_url))
    if not w3.is_connected():
        print(f"Failed to connect to RPC: {rpc_url}")
        sys.exit(1)

    acct = w3.eth.account.from_key(priv_key)
    chain_id = w3.eth.chain_id
    chain_label, explorer = EXPLORERS.get(chain_id, (f"Chain {chain_id}", ""))

    contract = w3.eth.contract(abi=artifact["abi"], bytecode=artifact["bytecode"])
    tx = contract.constructor().build_transaction({
        "from": acct.address,
        "nonce": w3.eth.get_transaction_count(acct.address),
        "chainId": chain_id,
        "gasPrice": w3.eth.gas_price,
    })
    signed = acct.sign_transaction(tx)
    tx_hash = w3.eth.send_raw_transaction(signed.raw_transaction)
    print(f"Broadcasting deployment tx to {chain_label}: 0x{tx_hash.hex().removeprefix('0x')}")
    receipt = w3.eth.wait_for_transaction_receipt(tx_hash)

    print("\n=== DEPLOYMENT CONFIRMED ===")
    print(f"Contract Address : {receipt.contractAddress}")
    print(f"Block Number     : {receipt.blockNumber}")
    print(f"Gas Used         : {receipt.gasUsed}")
    if explorer:
        print(f"Explorer URL     : {explorer}/address/{receipt.contractAddress}")
        print(f"Tx URL           : {explorer}/tx/0x{tx_hash.hex().removeprefix('0x')}")


if __name__ == "__main__":
    deploy()
