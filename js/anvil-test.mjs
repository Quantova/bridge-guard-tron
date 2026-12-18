import { JsonRpcProvider, Wallet, ContractFactory, NonceManager, keccak256, toUtf8Bytes } from 'ethers';
import { readFileSync, mkdtempSync, mkdirSync, writeFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const KIT = join(ROOT, 'kit');
const CHAIN = 31337;
const RPC = process.env.RPC || 'http://127.0.0.1:8545';
const DEPLOYER = process.env.ANVIL_KEY || '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80';

const provider = new JsonRpcProvider(RPC);
const signer = new NonceManager(new Wallet(DEPLOYER, provider));

const base = mkdtempSync(join(tmpdir(), 'bga_'));
const hwm = join(base, 'hwm'), keys = join(base, 'keys'), work = join(base, 'work');
for (const d of [hwm, keys, work]) mkdirSync(d, { mode: 0o700 });
const env = { ...process.env, BRIDGEGUARD_HWM_DIR: hwm };
const kit = (args) => JSON.parse(execFileSync('python3', ['-m', 'bridgeguard', ...args], { cwd: KIT, env }).toString());

const domain = keccak256(toUtf8Bytes('bridge-guard-tron test domain ' + Date.now()));
const N = 3, THRESHOLD = 2;
const members = [];
for (let i = 0; i < N; i++) {
  const dir = join(keys, `signer${i}`);
  const g = kit(['keygen', '--dir', dir, '--height', '5', '--winternitz', '4', '--reserve', '2', '--chain-id', String(CHAIN), '--domain', domain]);
  members.push({ dir, pub: g.public_key, salt: g.identifier_salt });
}

const art = JSON.parse(readFileSync(join(ROOT, 'out/BridgeGuard.sol/BridgeGuard.json'), 'utf8'));
const factory = new ContractFactory(art.abi, art.bytecode.object, signer);
const ZERO = '0x' + '00'.repeat(20);
const tuples = members.map(s => [ZERO, s.pub, s.salt]);
const guard = await factory.deploy(tuples, THRESHOLD, 1, 60, domain);
await guard.waitForDeployment();
const GUARD = await guard.getAddress();

const leaves = [0, 1, 2, 3].map(n => keccak256(toUtf8Bytes(`transfer ${n}`)));
const lf = join(work, 'leaves.json');
writeFileSync(lf, JSON.stringify(leaves));
const tree = kit(['merkle', '--leaves', lf]);
const root = tree.root;
const epoch = (await guard.epoch()).toString();

function attest(i) {
  const o = kit(['attest-root', '--dir', members[i].dir, '--signer', String(i), '--onchain-next-leaf', '0',
    '--chain-id', String(CHAIN), '--guard', GUARD.toLowerCase(), '--domain', domain, '--epoch', epoch, '--root', root]);
  return [i, '0x', o.lmsSignature];
}
const atts = [attest(0), attest(1)];
const rcpt = await (await guard.approveRoot(root, atts)).wait();

const early = await guard.isApproved(root);
await provider.send('evm_increaseTime', [61]);
await provider.send('evm_mine', []);
const approved = await guard.isApproved(root);
const included = await guard.isIncluded(root, leaves[0], 0, tree.proofs[0].proof);
const forged = await guard.isIncluded(root, leaves[1], 0, tree.proofs[0].proof);

const pass = early === false && approved === true && included === true && forged === false;
console.log(JSON.stringify({ guard: GUARD, root, approveGas: rcpt.gasUsed.toString(), early, approved, included, forged, pass }));
if (!pass) { console.error('FAIL'); process.exit(1); }
console.log('PASS');
