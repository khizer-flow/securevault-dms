# On-Chain Merkle Root Anchoring (`AuditAnchor.sol`)

`AuditAnchor.sol` provides an immutable EVM anchor for SecureVault DMS's off-chain RFC 6962 Merkle transparency log.

## Why Off-Chain Log + On-Chain Root?
- **Privacy**: Zero document contents, filenames, or user identifiers touch the blockchain.
- **Scalability**: $O(1)$ gas per checkpoint regardless of whether 10 or 100,000 audit events occurred.
- **Cryptographic Verifiability**: `verifyInclusionProof()` implements the exact same RFC 6962 domain-separated SHA-256 (`0x00 || leaf`, `0x01 || left || right`) as [`securevault/ledger/merkle.py`](../securevault/ledger/merkle.py), allowing trustless on-chain verification of any audit event.

## Deploying with Foundry (Local Anvil or Sepolia)
```bash
# 1. Start local EVM node
anvil

# 2. Deploy AuditAnchor.sol
forge create contracts/AuditAnchor.sol:AuditAnchor \
  --rpc-url http://127.0.0.1:8545 \
  --private-key <ANVIL_PRIVATE_KEY>

# 3. Anchor a Merkle root exported by SecureVault API (/api/ledger/anchor)
cast send <CONTRACT_ADDRESS> "anchorRoot(uint256,bytes32)" <TREE_SIZE> <0xMERKLE_ROOT> \
  --rpc-url http://127.0.0.1:8545 \
  --private-key <ANVIL_PRIVATE_KEY>
```
