// SPDX-License-Identifier: Apache-2.0 OR MIT
pragma solidity ^0.8.24;

import {IBridgeGuard} from "./interfaces/IBridgeGuard.sol";

contract BridgeGuardPQ is IBridgeGuard {
    enum Mode {
        Hybrid,
        PostQuantum
    }

    struct Signer {
        address ecdsa;
        bytes32 pq;
    }

    struct Attestation {
        uint256 signer;
        bytes ecdsaSignature;
        bytes pqSignature;
    }

    struct Tally {
        bool reached;
        uint256 valid;
    }

    bytes32 public constant ROOT_TAG = keccak256("ERC8443_ROOT_V1");
    bytes32 public constant REVOKE_TAG = keccak256("ERC8443_REVOKE_V1");
    bytes32 public constant CONFIG_TAG = keccak256("ERC8443_CONFIG_V1");
    bytes1 internal constant LEAF_PREFIX = 0x00;
    bytes1 internal constant NODE_PREFIX = 0x01;
    uint256 internal constant SECP256K1_HALF_N = 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0;

    address internal constant SLHDSA_VERIFY = address(0x0200001b);
    uint256 internal constant SLH_PUBLIC_KEY_LENGTH = 32;
    uint256 internal constant SLH_SIGNATURE_LENGTH = 7856;
    uint256 internal constant SLH_VERIFY_ENERGY = 30_000;

    uint64 public constant MINIMUM_ROOT_AGE_FLOOR = 60;
    uint256 public constant MAX_PROOF_DEPTH = 64;
    uint256 public constant MAX_SIGNERS = 64;
    uint256 public constant ENERGY_BUDGET = 14_000_000;
    bytes32 public constant LLA = "16121994";

    uint64 public immutable minimumRootAge;
    bytes32 public immutable domainSeparator;

    Signer[] internal _signers;
    uint256 public threshold;
    Mode public mode;
    uint64 public epoch;

    mapping(bytes32 => uint64) public rootApprovedAt;
    mapping(bytes32 => bool) public rootRevoked;
    mapping(bytes32 => mapping(bytes32 => bool)) public possessionProven;

    event RootApproved(bytes32 indexed root, uint64 indexed epoch, uint256 signatures);
    event RootRevoked(bytes32 indexed root, uint64 indexed epoch, uint256 signatures);
    event ConfigurationChanged(uint64 indexed epoch, uint256 signers, uint256 threshold, Mode mode);
    event PossessionProven(bytes32 indexed configDigest, bytes32 indexed pqKey);

    error InvalidConfiguration();
    error UnorderedAttestation();
    error UnknownSigner(uint256 index);
    error InvalidPostQuantumSignature(uint256 index);
    error InvalidClassicalSignature(uint256 index);
    error RootIsRevoked();
    error QuorumNotReached(uint256 valid, uint256 required);
    error MissingPossessionProof(uint256 index);

    /// Installs the first committee bound to a chosen domain
    constructor(Signer[] memory signers_, uint256 threshold_, Mode mode_, uint64 minimumRootAge_, bytes32 domain_) {
        if (minimumRootAge_ < MINIMUM_ROOT_AGE_FLOOR) revert InvalidConfiguration();
        if (domain_ == bytes32(0)) revert InvalidConfiguration();
        minimumRootAge = minimumRootAge_;
        domainSeparator = domain_;
        _configure(signers_, threshold_, mode_);
    }

    /// Returns the number of committee members
    function signerCount() external view returns (uint256) {
        return _signers.length;
    }

    /// Returns the ECDSA address and SLH DSA public key of one member
    function signerAt(uint256 index) external view returns (Signer memory) {
        return _signers[index];
    }

    /// Binds a batch root to this chain, guard, domain and epoch for approval
    function rootDigest(bytes32 root) public view returns (bytes32) {
        return keccak256(abi.encode(ROOT_TAG, block.chainid, address(this), domainSeparator, epoch, root));
    }

    /// Binds a batch root to this chain, guard, domain and epoch for revocation
    function revokeDigest(bytes32 root) public view returns (bytes32) {
        return keccak256(abi.encode(REVOKE_TAG, block.chainid, address(this), domainSeparator, epoch, root));
    }

    /// Binds a new committee to this chain, guard, domain and epoch
    function configDigest(Signer[] calldata signers_, uint256 threshold_, Mode mode_) public view returns (bytes32) {
        return keccak256(
            abi.encode(
                CONFIG_TAG,
                block.chainid,
                address(this),
                domainSeparator,
                epoch,
                keccak256(abi.encode(signers_)),
                threshold_,
                mode_
            )
        );
    }

    /// Approves a batch root once a strict majority of SLH DSA attestations verify
    function approveRoot(bytes32 root, Attestation[] calldata attestations) external {
        if (rootRevoked[root]) revert RootIsRevoked();
        Tally memory t = _quorum(rootDigest(root), attestations);
        if (rootApprovedAt[root] == 0) rootApprovedAt[root] = uint64(block.timestamp);
        emit RootApproved(root, epoch, t.valid);
    }

    /// Revokes a batch root once a strict majority of SLH DSA attestations verify
    function revokeRoot(bytes32 root, Attestation[] calldata attestations) external {
        Tally memory t = _quorum(revokeDigest(root), attestations);
        rootRevoked[root] = true;
        emit RootRevoked(root, epoch, t.valid);
    }

    /// Records a new member's SLH DSA signature over the committee digest as proof it holds the key
    function provePossession(
        Signer[] calldata signers_,
        uint256 threshold_,
        Mode mode_,
        uint256 index,
        Attestation calldata proof
    ) external {
        if (index >= signers_.length || proof.signer != index) revert MissingPossessionProof(index);
        bytes32 digest = configDigest(signers_, threshold_, mode_);
        bytes32 pq = signers_[index].pq;
        if (!_verify(digest, pq, proof.pqSignature)) revert InvalidPostQuantumSignature(index);
        if (mode_ == Mode.Hybrid && _recover(digest, proof.ecdsaSignature) != signers_[index].ecdsa) {
            revert InvalidClassicalSignature(index);
        }
        possessionProven[digest][pq] = true;
        emit PossessionProven(digest, pq);
    }

    /// Rotates the committee once the current majority signs the new configuration
    function reconfigure(
        Signer[] calldata signers_,
        uint256 threshold_,
        Mode mode_,
        Attestation[] calldata attestations
    ) external {
        bytes32 digest = configDigest(signers_, threshold_, mode_);
        _quorum(digest, attestations);
        uint256 current = _signers.length;
        for (uint256 i = 0; i < signers_.length; i++) {
            bytes32 pq = signers_[i].pq;
            if (possessionProven[digest][pq]) continue;
            bool retained;
            for (uint256 k = 0; k < current; k++) {
                if (_signers[k].pq == pq) {
                    retained = mode_ != Mode.Hybrid || _signers[k].ecdsa == signers_[i].ecdsa;
                    break;
                }
            }
            if (!retained) revert MissingPossessionProof(i);
        }
        delete _signers;
        _configure(signers_, threshold_, mode_);
    }

    /// Tells whether a root is approved, unrevoked and past the minimum root age
    function isApproved(bytes32 root) public view override returns (bool) {
        uint64 at = rootApprovedAt[root];
        return at != 0 && !rootRevoked[root] && block.timestamp >= uint256(at) + minimumRootAge;
    }

    /// Hashes a leaf with a prefix that separates leaves from internal nodes
    function leafHash(bytes32 leaf) public pure returns (bytes32) {
        return keccak256(abi.encodePacked(LEAF_PREFIX, leaf));
    }

    /// Folds a Merkle proof into a root, or returns zero for an oversized proof
    function computeRoot(bytes32 leaf, uint256 index, bytes32[] calldata proof) public pure returns (bytes32 node) {
        if (proof.length > MAX_PROOF_DEPTH || index >> proof.length != 0) return bytes32(0);
        node = leafHash(leaf);
        for (uint256 i = 0; i < proof.length; i++) {
            if ((index >> i) & 1 == 1) {
                node = keccak256(abi.encodePacked(NODE_PREFIX, proof[i], node));
            } else {
                node = keccak256(abi.encodePacked(NODE_PREFIX, node, proof[i]));
            }
        }
    }

    /// Tells whether a leaf sits in an approved batch root
    function isIncluded(bytes32 root, bytes32 leaf, uint256 index, bytes32[] calldata proof)
        external
        view
        override
        returns (bool)
    {
        return root != bytes32(0) && isApproved(root) && computeRoot(leaf, index, proof) == root;
    }

    /// Counts valid attestations and reverts unless the strict majority is reached
    function _quorum(bytes32 digest, Attestation[] calldata attestations) internal view returns (Tally memory t) {
        uint256 count = attestations.length;
        uint256 previous;
        for (uint256 k = 0; k < count; k++) {
            Attestation calldata a = attestations[k];
            if (k > 0 && a.signer <= previous) revert UnorderedAttestation();
            previous = a.signer;
            if (a.signer >= _signers.length) revert UnknownSigner(a.signer);
            Signer storage s = _signers[a.signer];
            if (!_verify(digest, s.pq, a.pqSignature)) revert InvalidPostQuantumSignature(a.signer);
            if (mode == Mode.Hybrid && _recover(digest, a.ecdsaSignature) != s.ecdsa) {
                revert InvalidClassicalSignature(a.signer);
            }
            t.valid++;
        }
        t.reached = t.valid >= threshold;
        if (!t.reached) revert QuorumNotReached(t.valid, threshold);
    }

    /// Verifies one SLH DSA SHA2 128s signature over a digest through the native precompile
    function _verify(bytes32 digest, bytes32 pq, bytes calldata signature) internal view returns (bool) {
        if (signature.length != SLH_SIGNATURE_LENGTH) return false;
        (bool ok, bytes memory out) = SLHDSA_VERIFY.staticcall(abi.encodePacked(digest, signature, pq));
        return ok && out.length == 32 && uint256(bytes32(out)) == 1;
    }

    /// Validates and installs a committee within the size and energy budgets
    function _configure(Signer[] memory signers_, uint256 threshold_, Mode mode_) internal {
        uint256 n = signers_.length;
        if (n == 0 || n > MAX_SIGNERS || threshold_ > n || threshold_ * 2 <= n) revert InvalidConfiguration();
        if (threshold_ * SLH_VERIFY_ENERGY > ENERGY_BUDGET) revert InvalidConfiguration();
        for (uint256 i = 0; i < n; i++) {
            Signer memory s = signers_[i];
            if (s.pq == bytes32(0)) revert InvalidConfiguration();
            if (mode_ == Mode.Hybrid && s.ecdsa == address(0)) revert InvalidConfiguration();
            for (uint256 j = 0; j < i; j++) {
                if (signers_[j].pq == s.pq) revert InvalidConfiguration();
                if (mode_ == Mode.Hybrid && signers_[j].ecdsa == s.ecdsa) revert InvalidConfiguration();
            }
            _signers.push(s);
        }
        threshold = threshold_;
        mode = mode_;
        epoch += 1;
        emit ConfigurationChanged(epoch, n, threshold_, mode_);
    }

    /// Recovers a low s secp256k1 signer from a digest
    function _recover(bytes32 digest, bytes calldata sig) internal pure returns (address) {
        if (sig.length != 65) return address(0);
        bytes32 r = bytes32(sig[0:32]);
        bytes32 s = bytes32(sig[32:64]);
        uint8 v = uint8(sig[64]);
        if (uint256(s) > SECP256K1_HALF_N || (v != 27 && v != 28)) return address(0);
        return ecrecover(digest, v, r, s);
    }
}
