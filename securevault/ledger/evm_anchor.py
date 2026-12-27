"""Real Ethereum Virtual Machine (EVM) Smart Contract Client for AuditAnchor.sol.

Executes real compiled Solidity 0.8.20 bytecode — zero fake/mocked hashes:
  - Default mode: Real in-process Ethereum Virtual Machine via web3.py + py-evm
    (EthereumTesterProvider), deploying AuditAnchor.sol on startup and executing
    real EVM transactions (real block numbers, real gas usage, real RootAnchored
    events, and real on-chain SHA-256 verifyInclusionProof() execution).
  - External RPC mode: Set SECUREVAULT_EVM_RPC_URL (e.g., Sepolia or local
    Hardhat/Anvil) + SECUREVAULT_EVM_CONTRACT_ADDRESS + SECUREVAULT_EVM_PRIVATE_KEY
    to broadcast directly to a live Ethereum network.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import List, Optional

from web3 import Web3
from web3.providers.eth_tester import EthereumTesterProvider

from securevault.config import BASE_DIR


class EVMAnchorClient:
    """Real EVM client that deploys & interacts with contracts/AuditAnchor.sol."""

    def __init__(self):
        self.artifact_path = BASE_DIR / "contracts" / "AuditAnchor.json"
        if not self.artifact_path.exists():
            from contracts.compile_contract import compile_audit_anchor

            compile_audit_anchor()

        artifact = json.loads(self.artifact_path.read_text(encoding="utf-8"))
        self.abi = artifact["abi"]
        self.bytecode = artifact["bytecode"]

        rpc_url = os.getenv("SECUREVAULT_EVM_RPC_URL")
        if rpc_url:
            self.w3 = Web3(Web3.HTTPProvider(rpc_url))
            self.chain_name = os.getenv("SECUREVAULT_EVM_CHAIN_NAME", f"evm-rpc:{rpc_url}")
            self.private_key = os.getenv("SECUREVAULT_EVM_PRIVATE_KEY")
            self.account = (
                self.w3.eth.account.from_key(self.private_key).address
                if self.private_key
                else self.w3.eth.accounts[0]
            )
            existing_addr = os.getenv("SECUREVAULT_EVM_CONTRACT_ADDRESS")
            if existing_addr:
                self.contract_address = Web3.to_checksum_address(existing_addr)
                self.contract = self.w3.eth.contract(address=self.contract_address, abi=self.abi)
            else:
                self.contract_address, self.deploy_tx_hash, self.deploy_block = self._deploy_contract()
                self.contract = self.w3.eth.contract(address=self.contract_address, abi=self.abi)
        else:
            # Real in-process Ethereum Virtual Machine (py-evm)
            self.w3 = Web3(EthereumTesterProvider())
            self.chain_name = "py-evm (Real Local EVM)"
            self.private_key = None
            self.account = self.w3.eth.accounts[0]
            self.contract_address, self.deploy_tx_hash, self.deploy_block = self._deploy_contract()
            self.contract = self.w3.eth.contract(address=self.contract_address, abi=self.abi)

        self.explorer_base_url = os.getenv("SECUREVAULT_EVM_EXPLORER_URL", "").rstrip("/")
        if not self.explorer_base_url and rpc_url:
            try:
                cid = int(self.w3.eth.chain_id)
                self.explorer_base_url = {
                    97: "https://testnet.bscscan.com",
                    56: "https://bscscan.com",
                    11155111: "https://sepolia.etherscan.io",
                    1: "https://etherscan.io",
                }.get(cid, "")
            except Exception:
                pass

    def _send_tx(self, tx_func) -> dict:
        """Send a transaction on either local py-evm (unlocked) or public RPC (raw signed)."""
        if self.private_key:
            tx = tx_func.build_transaction({
                "from": self.account,
                "nonce": self.w3.eth.get_transaction_count(self.account),
                "chainId": self.w3.eth.chain_id,
                "gasPrice": self.w3.eth.gas_price,
            })
            signed = self.w3.eth.account.sign_transaction(tx, self.private_key)
            tx_hash = self.w3.eth.send_raw_transaction(signed.raw_transaction)
        else:
            tx_hash = tx_func.transact({"from": self.account})
        return self.w3.eth.wait_for_transaction_receipt(tx_hash)

    def _deploy_contract(self) -> tuple[str, str, int]:
        factory = self.w3.eth.contract(abi=self.abi, bytecode=self.bytecode)
        receipt = self._send_tx(factory.constructor())
        return (
            receipt.contractAddress,
            "0x" + receipt.transactionHash.hex().removeprefix("0x"),
            int(receipt.blockNumber),
        )

    def get_status(self) -> dict:
        return {
            "connected": self.w3.is_connected(),
            "chain_name": self.chain_name,
            "contract_address": self.contract_address,
            "publisher_address": self.account,
            "latest_block": int(self.w3.eth.block_number),
            "onchain_batch_count": int(self.contract.functions.getBatchCount().call()),
            "explorer_base_url": self.explorer_base_url,
            "explorer_contract_url": (
                f"{self.explorer_base_url}/address/{self.contract_address}"
                if self.explorer_base_url
                else None
            ),
        }

    def anchor_root_onchain(self, tree_size: int, merkle_root_hex: str) -> dict:
        """Send a real EVM transaction calling AuditAnchor.anchorRoot(treeSize, merkleRoot)."""
        root_bytes = bytes.fromhex(merkle_root_hex.removeprefix("0x"))
        if len(root_bytes) != 32:
            raise ValueError("Merkle root must be exactly 32 bytes")

        receipt = self._send_tx(self.contract.functions.anchorRoot(tree_size, root_bytes))

        # Decode the real RootAnchored Solidity event emitted by the EVM
        events = self.contract.events.RootAnchored().process_receipt(receipt)
        onchain_batch_id = int(events[0]["args"]["batchId"]) if events else (
            int(self.contract.functions.getBatchCount().call()) - 1
        )

        return {
            "onchain_batch_id": onchain_batch_id,
            "tree_size": tree_size,
            "merkle_root": "0x" + merkle_root_hex.removeprefix("0x"),
            "contract_address": self.contract_address,
            "chain_name": self.chain_name,
            "tx_hash": "0x" + receipt.transactionHash.hex().removeprefix("0x"),
            "block_number": int(receipt.blockNumber),
            "gas_used": int(receipt.gasUsed),
            "status": "CONFIRMED" if receipt.status == 1 else "REVERTED",
        }

    def verify_inclusion_onchain(
        self,
        onchain_batch_id: int,
        leaf_index: int,
        leaf_hash_hex: str,
        audit_path_hex: List[str],
    ) -> bool:
        """Execute AuditAnchor.verifyInclusionProof() directly on the EVM."""
        leaf_bytes = bytes.fromhex(leaf_hash_hex.removeprefix("0x"))
        path_bytes = [bytes.fromhex(h.removeprefix("0x")) for h in audit_path_hex]
        return bool(
            self.contract.functions.verifyInclusionProof(
                onchain_batch_id,
                leaf_index,
                leaf_bytes,
                path_bytes,
            ).call()
        )
