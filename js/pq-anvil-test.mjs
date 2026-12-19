import { JsonRpcProvider, Wallet, ContractFactory, NonceManager, AbiCoder, SigningKey, keccak256, toUtf8Bytes, concat, zeroPadValue } from 'ethers';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const CHAIN = 31337;
const RPC = process.env.RPC || 'http://127.0.0.1:8545';
const DEPLOYER = process.env.ANVIL_KEY || '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80';
const PRECOMPILE = '0x000000000000000000000000000000000200001b';
const SLH_SIG_LEN = 7856;
const EMPTY = '0x';

const provider = new JsonRpcProvider(RPC);
const signer = new NonceManager(new Wallet(DEPLOYER, provider));
const C = AbiCoder.defaultAbiCoder();
const ROOT_TAG = keccak256(toUtf8Bytes('ERC8443_ROOT_V1'));
const CONFIG_TAG = keccak256(toUtf8Bytes('ERC8443_CONFIG_V1'));

const load = (n) => JSON.parse(readFileSync(join(ROOT, `out/${n}.sol/${n}.json`), 'utf8'));
const assert = (c, m) => { if (!c) { console.error('FAIL ' + m); process.exit(1); } };
async function reverts(p) { try { await p; return false; } catch { return true; } }
const sigOf = (tag) => '0x' + keccak256(toUtf8Bytes(tag)).slice(2).repeat(SLH_SIG_LEN / 16).slice(0, SLH_SIG_LEN * 2);
const slotFor = (k) => keccak256(concat([k, zeroPadValue('0x', 32)]));

// install the mock SLH DSA precompile at 0x0200001b
const mockArt = load('MockSlhDsaPrecompile');
const mock = await new ContractFactory(mockArt.abi, mockArt.bytecode.object, signer).deploy();
await mock.waitForDeployment();
const MOCK_CODE = await provider.getCode(await mock.getAddress());
await provider.send('anvil_setCode', [PRECOMPILE, MOCK_CODE]);
async function markValid(digest, sig, pq) {
  const k = keccak256(concat([digest, sig, pq]));
  await provider.send('anvil_setStorageAt', [PRECOMPILE, slotFor(k), zeroPadValue('0x01', 32)]);
}

const art = load('BridgeGuardPQ');
const factory = new ContractFactory(art.abi, art.bytecode.object, signer);
const ZERO = '0x' + '00'.repeat(20);
const domain = keccak256(toUtf8Bytes('bridge-guard-pq domain ' + Date.now()));

// ---- post quantum committee of three, strict majority of two ----
const N = 3, THRESHOLD = 2;
const members = Array.from({ length: N }, (_, i) => ({ pq: keccak256(toUtf8Bytes('pq key ' + i)) }));
const guard = await factory.deploy(members.map(m => [ZERO, m.pq]), THRESHOLD, 1, 60, domain);
await guard.waitForDeployment();
const GUARD = await guard.getAddress();
let epoch = await guard.epoch();

const digestFor = (tag, root, ep = epoch) =>
  keccak256(C.encode(['bytes32', 'uint256', 'address', 'bytes32', 'uint64', 'bytes32'], [tag, CHAIN, GUARD, domain, ep, root]));
const att = (i, tag) => [i, EMPTY, sigOf(tag + i)];

// Merkle tree over four leaves, leaf prefix 0x00, node prefix 0x01
const leaves = [0, 1, 2, 3].map(n => keccak256(toUtf8Bytes('transfer ' + n)));
const lh = leaves.map(l => keccak256(concat(['0x00', l])));
const node = (a, b) => keccak256(concat(['0x01', a, b]));
const root = node(node(lh[0], lh[1]), node(lh[2], lh[3]));
const proof0 = [lh[1], node(lh[2], lh[3])];

const dRoot = digestFor(ROOT_TAG, root);
for (const i of [0, 1]) await markValid(dRoot, sigOf('root' + i), members[i].pq);

// fail closed: with the precompile absent, a correct quorum still cannot approve
await provider.send('anvil_setCode', [PRECOMPILE, EMPTY]);
const failClosed = await reverts(guard.approveRoot.staticCall(root, [att(0, 'root'), att(1, 'root')]));
await provider.send('anvil_setCode', [PRECOMPILE, MOCK_CODE]);

// approve with a strict majority
const rcpt = await (await guard.approveRoot(root, [att(0, 'root'), att(1, 'root')])).wait();
const early = await guard.isApproved(root);
await provider.send('evm_increaseTime', [61]);
await provider.send('evm_mine', []);
const approved = await guard.isApproved(root);
const included = await guard.isIncluded(root, leaves[0], 0, proof0);
const forged = await guard.isIncluded(root, leaves[1], 0, proof0);

// rejections
const root2 = keccak256(toUtf8Bytes('second root'));
const d2 = digestFor(ROOT_TAG, root2);
await markValid(d2, sigOf('r20'), members[0].pq);
const rejInsufficient = await reverts(guard.approveRoot.staticCall(root2, [[0, EMPTY, sigOf('r20')]]));
const rejBadSig = await reverts(guard.approveRoot.staticCall(root2, [[0, EMPTY, sigOf('r20')], [1, EMPTY, sigOf('r21')]]));
const rejUnordered = await reverts(guard.approveRoot.staticCall(root, [att(1, 'root'), att(0, 'root')]));
const rejUnknown = await reverts(guard.approveRoot.staticCall(root, [att(0, 'root'), [9, EMPTY, sigOf('root9')]]));

// committee rotation with a possession proof for a new member
const newMember = { pq: keccak256(toUtf8Bytes('pq key new')) };
const next = [members[0], members[1], newMember].map(m => [ZERO, m.pq]);
const dCfg = digestFor(CONFIG_TAG, keccak256(C.encode(['tuple(address,bytes32)[]'], [next])), epoch);
// the config digest binds keccak256(abi.encode(signers)) exactly as the contract does
const cfgDigest = keccak256(C.encode(
  ['bytes32', 'uint256', 'address', 'bytes32', 'uint64', 'bytes32', 'uint256', 'uint8'],
  [CONFIG_TAG, CHAIN, GUARD, domain, epoch, keccak256(C.encode(['tuple(address,bytes32)[]'], [next])), THRESHOLD, 1]));
await markValid(cfgDigest, sigOf('possess'), newMember.pq);
await (await guard.provePossession(next, THRESHOLD, 1, 2, [2, EMPTY, sigOf('possess')])).wait();
for (const i of [0, 1]) await markValid(cfgDigest, sigOf('cfg' + i), members[i].pq);
await (await guard.reconfigure(next, THRESHOLD, 1, [[0, EMPTY, sigOf('cfg0')], [1, EMPTY, sigOf('cfg1')]])).wait();
const rotated = (await guard.epoch()) === epoch + 1n && (await guard.signerCount()) === 3n;

// hybrid mode: a committee of two secp256k1 plus SLH DSA keys, threshold two
const w0 = Wallet.createRandom(), w1 = Wallet.createRandom();
const hmembers = [{ ecdsa: w0.address, pq: keccak256(toUtf8Bytes('h0')) }, { ecdsa: w1.address, pq: keccak256(toUtf8Bytes('h1')) }];
const hguard = await factory.deploy(hmembers.map(m => [m.ecdsa, m.pq]), 2, 0, 60, domain);
await hguard.waitForDeployment();
const HG = await hguard.getAddress();
const hRoot = keccak256(toUtf8Bytes('hybrid root'));
const hDigest = keccak256(C.encode(['bytes32', 'uint256', 'address', 'bytes32', 'uint64', 'bytes32'], [ROOT_TAG, CHAIN, HG, domain, await hguard.epoch(), hRoot]));
const ecdsa = (w) => new SigningKey(w.privateKey).sign(hDigest).serialized;
for (const [i, w] of [[0, w0], [1, w1]]) await markValid(hDigest, sigOf('h' + i), hmembers[i].pq);
await (await hguard.approveRoot(hRoot, [[0, ecdsa(w0), sigOf('h0')], [1, ecdsa(w1), sigOf('h1')]])).wait();
const hybridOk = (await hguard.rootApprovedAt(hRoot)) > 0n;
const wrong = new SigningKey(Wallet.createRandom().privateKey).sign(hDigest).serialized;
const rejBadEcdsa = await reverts(hguard.approveRoot.staticCall(hRoot, [[0, wrong, sigOf('h0')], [1, ecdsa(w1), sigOf('h1')]]));

const r = { failClosed, early, approved, included, forged, rejInsufficient, rejBadSig, rejUnordered, rejUnknown, rotated, hybridOk, rejBadEcdsa };
const pass = failClosed && early === false && approved === true && included === true && forged === false
  && rejInsufficient && rejBadSig && rejUnordered && rejUnknown && rotated && hybridOk && rejBadEcdsa;
console.log(JSON.stringify({ guard: GUARD, approveGas: rcpt.gasUsed.toString(), ...r, pass }));
assert(pass, 'one or more checks failed');
console.log('PASS');
