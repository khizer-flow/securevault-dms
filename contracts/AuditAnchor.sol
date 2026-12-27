// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * @title AuditAnchor
 * @author Khizer Jahangir Khan (SecureVault DMS)
 * @notice On-chain immutable Merkle Root anchor for SecureVault's off-chain
 *         RFC 6962 append-only transparency log.
 *
 * Architecture Rationale:
 *   Storing encrypted documents or individual audit logs directly on Ethereum is
 *   cost-prohibitive and leaks metadata. Instead, SecureVault maintains an
 *   off-chain Ed25519-signed RFC 6962 Merkle transparency log and periodically
 *   commits its 32-byte Merkle root here. Any third-party auditor can verify an
 *   O(log N) inclusion proof directly on-chain against an immutable checkpoint.
 */
contract AuditAnchor {
    struct AnchorBatch {
        uint256 treeSize;
        bytes32 merkleRoot;
        uint256 timestamp;
        address publisher;
    }

    address public owner;
    mapping(address => bool) public authorizedPublishers;
    AnchorBatch[] public batches;

    event RootAnchored(
        uint256 indexed batchId,
        uint256 indexed treeSize,
        bytes32 indexed merkleRoot,
        address publisher,
        uint256 timestamp
    );

    event PublisherUpdated(address indexed publisher, bool authorized);

    error Unauthorized();
    error NonMonotonicTreeSize(uint256 provided, uint256 previous);
    error InvalidBatchId(uint256 batchId);
    error EmptyRoot();

    modifier onlyOwner() {
        if (msg.sender != owner) revert Unauthorized();
        _;
    }

    modifier onlyPublisher() {
        if (!authorizedPublishers[msg.sender] && msg.sender != owner) {
            revert Unauthorized();
        }
        _;
    }

    constructor() {
        owner = msg.sender;
        authorizedPublishers[msg.sender] = true;
    }

    function setPublisher(address publisher, bool authorized) external onlyOwner {
        authorizedPublishers[publisher] = authorized;
        emit PublisherUpdated(publisher, authorized);
    }

    /**
     * @notice Anchor a new Merkle root checkpoint. Enforces strictly monotonic
     *         tree sizes to prevent rollback attacks.
     */
    function anchorRoot(uint256 treeSize, bytes32 merkleRoot)
        external
        onlyPublisher
        returns (uint256 batchId)
    {
        if (merkleRoot == bytes32(0)) revert EmptyRoot();
        if (batches.length > 0) {
            uint256 prevSize = batches[batches.length - 1].treeSize;
            if (treeSize <= prevSize) {
                revert NonMonotonicTreeSize(treeSize, prevSize);
            }
        } else if (treeSize == 0) {
            revert NonMonotonicTreeSize(0, 0);
        }

        batchId = batches.length;
        batches.push(
            AnchorBatch({
                treeSize: treeSize,
                merkleRoot: merkleRoot,
                timestamp: block.timestamp,
                publisher: msg.sender
            })
        );

        emit RootAnchored(batchId, treeSize, merkleRoot, msg.sender, block.timestamp);
    }

    function getBatchCount() external view returns (uint256) {
        return batches.length;
    }

    function getLatestBatch() external view returns (AnchorBatch memory) {
        if (batches.length == 0) revert InvalidBatchId(0);
        return batches[batches.length - 1];
    }

    /**
     * @notice Verify an RFC 6962 Merkle inclusion proof on-chain against an
     *         anchored batch root. Uses domain-separated SHA-256:
     *           leaf = sha256(0x00 || rawPayload)
     *           node = sha256(0x01 || left || right)
     *         Exact byte-for-byte match with `securevault/ledger/merkle.py`.
     */
    function verifyInclusionProof(
        uint256 batchId,
        uint256 leafIndex,
        bytes32 leafHash,
        bytes32[] calldata auditPath
    ) external view returns (bool) {
        if (batchId >= batches.length) revert InvalidBatchId(batchId);
        AnchorBatch memory batch = batches[batchId];

        if (batch.treeSize == 0 || leafIndex >= batch.treeSize) {
            return false;
        }

        uint256 fn = leafIndex;
        uint256 sn = batch.treeSize - 1;
        bytes32 r = leafHash;

        for (uint256 i = 0; i < auditPath.length; i++) {
            if (sn == 0) return false;
            bytes32 sibling = auditPath[i];

            if ((fn & 1) == 1 || fn == sn) {
                r = sha256(abi.encodePacked(bytes1(0x01), sibling, r));
                while (fn != 0 && (fn & 1) == 0) {
                    fn >>= 1;
                    sn >>= 1;
                }
            } else {
                r = sha256(abi.encodePacked(bytes1(0x01), r, sibling));
            }
            fn >>= 1;
            sn >>= 1;
        }

        return sn == 0 && r == batch.merkleRoot;
    }

    /**
     * @notice Helper to compute RFC 6962 domain-separated leaf hash on-chain.
     */
    function computeLeafHash(bytes calldata rawPayload) external pure returns (bytes32) {
        return sha256(abi.encodePacked(bytes1(0x00), rawPayload));
    }
}
