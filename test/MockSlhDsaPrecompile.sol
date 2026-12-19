// SPDX-License-Identifier: Apache-2.0 OR MIT
pragma solidity ^0.8.24;

// Stands in for the TRON SLH DSA verify precompile at 0x0200001b on a plain EVM.
// It reproduces only the ABI boundary, input of digest then signature then public
// key, a one word reply of one for valid and zero otherwise, and never reverts.
// Validity is an allowlist over the exact input hash, set by the test through
// storage, because a plain EVM cannot run SLH DSA. The real verification is proven
// against BouncyCastle and the NIST vectors in the committee tool.
contract MockSlhDsaPrecompile {
    mapping(bytes32 => bool) internal valid;

    fallback(bytes calldata input) external returns (bytes memory) {
        return abi.encode(valid[keccak256(input)] ? uint256(1) : uint256(0));
    }
}
