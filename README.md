# Bridge Guard for TRON

Bridge Guard for TRON is a post quantum approval layer for cross chain message
batches on the TRON network. A committee signs a Merkle batch root with LMS hash
based signatures, the guard verifies those signatures on the TRON Virtual
Machine, and a batch root becomes usable only once a strict majority has signed
and a minimum settling age has passed. A classical bridge today leans on ECDSA
or BLS, both broken by a quantum computer. Bridge Guard rests on hashing alone,
so a quantum adversary gains nothing.

This is the TRON member of the Bridge Guard family. It follows ERC-8443, the
Quantum Bridge Shield standard authored by Quantova Inc and merged into the
Ethereum ERC repository, and its on chain domain tags are the ERC-8443 tags, so
a TRON deployment speaks the same standard as an Ethereum one. The committee, the
quorum rule, the equivocation freezing and the Merkle inclusion check are kept
whole. Only the key binding is adapted to TRON, and that adaptation is explained
in full below so there is nothing hidden in it.

## What it does

A set of signers forms a committee with a strict majority threshold. Off chain
each signer holds an LMS key, a stateful hash based signature from RFC 8554 and
NIST SP 800-208. To approve a batch the signers each sign the batch root under a
digest bound to this chain, this guard and the current epoch. Any party submits
the collected signatures to `approveRoot`. The guard verifies each LMS signature
on chain with the SHA-256 precompile, counts the valid ones, and records the
root once the threshold is reached. The root is treated as live only after a
configured minimum age, which gives watchers a window to revoke a bad root
before anything acts on it. A message is accepted only when its leaf proves into
an approved root.

## The key binding on TRON

An LMS key must be bound to the guard it serves, so a key enrolled on one guard
cannot be presented to another. On an account based EVM chain a guard binds each
key to its own contract address, because that address is fixed by the deployer
and the nonce before the contract exists. TRON derives every contract address
from a hash of the deployment data, and that data already carries the committee,
so the address cannot be known before the keys are fixed. Binding a key to the
contract address at construction is therefore impossible on TRON.

Bridge Guard for TRON binds each key to an immutable `domainSeparator` chosen at
deployment instead of to the contract address. The identifier a key must carry
is `keccak256(chainId, domainSeparator, salt)`. The deployer sets a fresh random
domain for each guard, so the per instance and per chain binding is preserved.
The approval, revocation and configuration digests still bind to the live
contract address, the chain and the epoch, so a signature produced for one guard
can never approve a root on another guard even if a domain were ever reused. The
binding stays strong and the guard stays ownerless with no initializer and no
post deployment setup window.

## The contract

`src/BridgeGuard.sol` holds the committee, the threshold and the mode. It has no
owner and no upgrade path. `src/LMSVerifier.sol` verifies an RFC 8554 signature
using only the SHA-256 precompile. The main entry points are `approveRoot` and
`revokeRoot`, which each require a strict majority of valid LMS signatures,
`isApproved`, which reports whether a root is approved, unrevoked and past the
minimum age, and `isIncluded`, which checks a Merkle inclusion proof against an
approved root. A key that signs two different digests with the same LMS leaf is
frozen on chain through `reportEquivocation`, and the committee can be rotated
with `reconfigure` once the current majority signs the new configuration. Two
modes are offered, a hybrid mode that also checks an ECDSA signature per signer
and a post quantum mode that rests on LMS alone.

## The stateless post quantum mode

`src/BridgeGuardPQ.sol` is a second guard that keeps the same committee and
binding model but uses SLH-DSA-SHA2-128s, the stateless hash based signature from
FIPS 205, in place of LMS. A committee member is a 32 byte public key, each member
signs the same domain bound root digest, and the guard verifies every attestation
through the TRON TIP-899 precompile `VerifySlhDsaSha2128s` at `0x0200001b` rather
than in Solidity.

Stateless matters for a committee. LMS is one time per leaf, so a signer must
track used leaves and never reuse one, and a tree signs only a fixed number of
times. SLH-DSA has no such state, so redundant and failover signers are safe and a
key never runs out. The cost is a larger signature, 7856 bytes against the LMS
leaf, which is fine for a root that is approved rarely.

The guard fails closed. A signature that does not verify, a committee short of a
strict majority, a revoked root, a root inside its minimum age, and a precompile
that is not active all leave the root unusable, and nothing approves a root on a
result the guard did not read as a one word. The mode rides on the TIP-899
governance proposal `ALLOW_TVM_SLH_DSA`, number 1003, so a guard is live on a
network once that proposal is active. It is the subject of a TRON improvement
proposal that builds on TIP-899 and the TRON member of the same family as ERC-8443.

### Proven

- The committee tool signs the exact digest the contract computes, checked byte
  for byte against the on chain encoder.
- A frozen corpus of OpenSSL produced SLH-DSA-SHA2-128s signatures verifies under
  BouncyCastle 1.84, the library the TIP-899 precompile runs, and the two
  libraries agree in both directions.
- The guard logic, quorum, order, unknown signer, bad signature, fail closed,
  minimum age, inclusion, revocation, committee rotation with a possession proof
  and hybrid mode, passes against the precompile ABI on a local EVM, and every
  rejection reverts.

### Benchmark

Measured in the precompile engine, BouncyCastle 1.84.

| scheme | public key | signature | sign off chain | verify |
|--------|-----------|-----------|----------------|--------|
| SLH-DSA-SHA2-128s | 32 B | 7856 B | about 0.5 s | about 0.5 ms |
| SLH-DSA-SHA2-128f | 32 B | 17088 B | about 24 ms | about 1.5 ms |

128s is the smaller signature and the faster verify, so it is the right choice on
chain. On chain cost for a committee of three with a threshold of two is 60000
energy plus the two signatures as calldata.

Run the conformance and the full SLH-DSA committee flow.

```
cd kit/pq && BC_JAR=<path to bcprov-jdk18on-1.84.jar> python3 conformance.py
node js/pq-anvil-test.mjs
```

## Live on Nile

Deployed and exercised on the TRON Nile testnet, verifiable by anyone.

- Guard `TRASU9RhNLdSiiMXV3h5Z74mLSY4DpAPpX`
- approveRoot transaction `608f5877b268ed9e684db8c62f4e789fc4a8562700c4a2a6a3697c4f0c8448fd`
- batch root `0x22b46bb2de9e0e2c79bc719baa978229f69d85f7259a50563ed90f48aa8cae23`
- domain `0xbeb6818ddcc2e93e47d2eb6e60b08773702c7675f7dc08c908c0a0a2c1792245`

A committee of three with a threshold of two, in post quantum mode, approved the
root with two LMS signatures verified on chain. `isApproved` read false before
the minimum age and true after it. A real leaf proved included and a forged leaf
was refused. The deploy spent 2890801 energy and the approval spent 477100
energy.

## Run it

The committee tool is pure Python with no third party dependency. The LMS
verifier is proven against the official RFC 8554 vectors.

```
cd kit && python3 tests/rfc_vectors.py
```

The whole committee flow, keys through to an approved root, runs end to end on a
local EVM.

```
npm install
forge build --evm-version istanbul
node js/anvil-test.mjs
```

The same flow runs on TRON Nile with a funded key.

```
BRIDGEGUARD_KEY=<funded private key> node js/nile.mjs
```

## Security

Each LMS leaf signs once. The guard records every used leaf, and a key that ever
signs two different digests under one leaf is frozen, which removes the classic
stateful hash signature hazard. Approval needs a strict majority, not a single
key. A root is not live until its minimum age passes, so a wrongly approved root
can be revoked in time. There is no owner and no upgrade path, so there is
nothing to seize or swap. Every signed digest binds to the chain, the guard and
the epoch, so no signature can be replayed across chains, guards or epochs. The
LMS verification uses only the SHA-256 precompile and a bounded Merkle climb, so
it cannot run away in gas.

## Standards and references

ERC-8443 Quantum Bridge Shield, authored by Quantova Inc and merged into the
Ethereum ERC repository, for the committee attestation and root approval model
that this contract implements. NIST SP 800-208 and RFC 8554 for LMS hash based
signatures. FIPS 180-4 for SHA-256. RFC 9162 section 2.1 for the Merkle tree.
TRON TIP-899 for the address and precompile model.

## License

Apache License 2.0 or the MIT license, at your option. Author Paul O'Neil,
founder of Quantova.
