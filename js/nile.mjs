import { TronWeb } from 'tronweb';
import { AbiCoder } from 'ethers';
import { readFileSync, mkdtempSync, mkdirSync, writeFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const KIT = join(ROOT, 'kit');
const FULLHOST = process.env.TRON_FULLHOST || 'https://nile.trongrid.io';
const KEY = process.env.BRIDGEGUARD_KEY;
if (!KEY) { console.error('set BRIDGEGUARD_KEY to a funded private key'); process.exit(1); }

const tw = new TronWeb({ fullHost: FULLHOST, privateKey: KEY });
const OWNER = tw.address.toHex(tw.address.fromPrivateKey(KEY));
const C = AbiCoder.defaultAbiCoder();
const CHAIN = Number(process.env.TRON_CHAINID || 3448148188);

const base = mkdtempSync(join(tmpdir(), 'bg_'));
const hwm = join(base, 'hwm'), keys = join(base, 'keys'), work = join(base, 'work');
for (const d of [hwm, keys, work]) mkdirSync(d, { mode: 0o700 });
const env = { ...process.env, BRIDGEGUARD_HWM_DIR: hwm };
const kit = (args) => JSON.parse(execFileSync('python3', ['-m', 'bridgeguard', ...args], { cwd: KIT, env }).toString());

let GUARD;
async function view(sig, inTypes, inVals, outTypes) {
  const raw = inTypes.length ? C.encode(inTypes, inVals).slice(2) : '';
  const r = await tw.transactionBuilder.triggerConstantContract(GUARD, sig, { rawParameter: raw }, [], OWNER);
  return C.decode(outTypes, '0x' + r.constant_result[0]);
}
async function send(sig, inTypes, inVals, feeLimit) {
  const raw = C.encode(inTypes, inVals).slice(2);
  const t = await tw.transactionBuilder.triggerSmartContract(GUARD, sig, { feeLimit, rawParameter: raw }, [], OWNER);
  await tw.trx.sendRawTransaction(await tw.trx.sign(t.transaction));
  let info; for (let i = 0; i < 25; i++) { await new Promise(r => setTimeout(r, 3000)); info = await tw.trx.getTransactionInfo(t.transaction.txID); if (info && info.receipt && info.receipt.result) break; }
  return { id: t.transaction.txID, info };
}

const domain = '0x' + Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString('hex');
const N = 3, THRESHOLD = 2;
const members = [];
for (let i = 0; i < N; i++) {
  const dir = join(keys, `signer${i}`);
  const g = kit(['keygen', '--dir', dir, '--height', '5', '--winternitz', '4', '--reserve', '2', '--chain-id', String(CHAIN), '--domain', domain]);
  members.push({ dir, pub: g.public_key, salt: g.identifier_salt });
}

const art = JSON.parse(readFileSync(join(ROOT, 'out/BridgeGuard.sol/BridgeGuard.json'), 'utf8'));
const ZERO = '0x' + '00'.repeat(20);
const tuples = members.map(s => [ZERO, s.pub, s.salt]);
const rawCtor = C.encode(['tuple(address,bytes,bytes32)[]', 'uint256', 'uint8', 'uint64', 'bytes32'], [tuples, THRESHOLD, 1, 60, domain]).replace(/^0x/, '');
const initcode = art.bytecode.object.replace(/^0x/, '') + rawCtor;
const dtx = await tw.transactionBuilder.createSmartContract({ abi: [], bytecode: initcode, feeLimit: 800000000, callValue: 0 }, OWNER);
GUARD = dtx.contract_address;
await tw.trx.sendRawTransaction(await tw.trx.sign(dtx));
let dinfo; for (let i = 0; i < 25; i++) { await new Promise(r => setTimeout(r, 3000)); dinfo = await tw.trx.getTransactionInfo(dtx.txID); if (dinfo && dinfo.receipt && dinfo.receipt.result) break; }
if (dinfo.receipt.result !== 'SUCCESS') { console.error('deploy reverted'); process.exit(1); }

await new Promise(r => setTimeout(r, 4000));
const epoch = (await view('epoch()', [], [], ['uint64']))[0].toString();
const leaves = [0, 1, 2, 3].map(n => TronWeb.sha3('0x' + Buffer.from(`transfer ${n}`).toString('hex'), true));
const lf = join(work, 'leaves.json');
writeFileSync(lf, JSON.stringify(leaves));
const tree = kit(['merkle', '--leaves', lf]);
const root = tree.root;
const guardBody = '0x' + GUARD.slice(2);
function attest(i) {
  const o = kit(['attest-root', '--dir', members[i].dir, '--signer', String(i), '--onchain-next-leaf', '0',
    '--chain-id', String(CHAIN), '--guard', guardBody, '--domain', domain, '--epoch', epoch, '--root', root]);
  return [i, '0x', o.lmsSignature];
}
const ap = await send('approveRoot(bytes32,(uint256,bytes,bytes)[])', ['bytes32', 'tuple(uint256,bytes,bytes)[]'], [root, [attest(0), attest(1)]], 280000000);
const early = (await view('isApproved(bytes32)', ['bytes32'], [root], ['bool']))[0];
await new Promise(r => setTimeout(r, 65000));
const approved = (await view('isApproved(bytes32)', ['bytes32'], [root], ['bool']))[0];
const included = (await view('isIncluded(bytes32,bytes32,uint256,bytes32[])', ['bytes32', 'bytes32', 'uint256', 'bytes32[]'], [root, leaves[0], 0, tree.proofs[0].proof], ['bool']))[0];
const forged = (await view('isIncluded(bytes32,bytes32,uint256,bytes32[])', ['bytes32', 'bytes32', 'uint256', 'bytes32[]'], [root, leaves[1], 0, tree.proofs[0].proof], ['bool']))[0];
const pass = ap.info.receipt.result === 'SUCCESS' && early === false && approved === true && included === true && forged === false;
console.log(JSON.stringify({ guard: tw.address.fromHex(GUARD), approveTx: ap.id, approveEnergy: ap.info.receipt.energy_usage_total, early, approved, included, forged, pass }));
process.exit(pass ? 0 : 1);
