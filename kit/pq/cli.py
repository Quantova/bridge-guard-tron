# Committee signer tool for the SLH DSA SHA2 128s bridge guard. Produces the
# domain bound attestations BridgeGuardPQ counts on chain. Output is JSON.
import argparse, json, os
from digest import root_digest, revoke_digest, config_digest
import slhdsa


def _hex(b):
    return '0x' + b.hex()


def main():
    ap = argparse.ArgumentParser(prog='bridgeguard-pq')
    sub = ap.add_subparsers(dest='cmd', required=True)

    k = sub.add_parser('keygen'); k.add_argument('--dir', required=True)
    for name in ('attest-root', 'attest-revoke'):
        p = sub.add_parser(name)
        p.add_argument('--dir', required=True); p.add_argument('--chain-id', type=int, required=True)
        p.add_argument('--guard', required=True); p.add_argument('--domain', required=True)
        p.add_argument('--epoch', type=int, required=True); p.add_argument('--root', required=True)
    v = sub.add_parser('verify')
    v.add_argument('--pk', required=True); v.add_argument('--digest', required=True); v.add_argument('--sig', required=True)
    args = ap.parse_args()

    if args.cmd == 'keygen':
        pk = slhdsa.keygen(args.dir)
        print(json.dumps({'public_key': _hex(pk), 'scheme': 'SLH-DSA-SHA2-128s'}))
    elif args.cmd in ('attest-root', 'attest-revoke'):
        fn = root_digest if args.cmd == 'attest-root' else revoke_digest
        digest = fn(args.chain_id, args.guard, args.domain, args.epoch, args.root)
        sig = slhdsa.sign(args.dir, digest)
        print(json.dumps({'digest': _hex(digest), 'pqSignature': _hex(sig)}))
    elif args.cmd == 'verify':
        pk = bytes.fromhex(args.pk[2:] if args.pk.startswith('0x') else args.pk)
        dg = bytes.fromhex(args.digest[2:] if args.digest.startswith('0x') else args.digest)
        sg = bytes.fromhex(args.sig[2:] if args.sig.startswith('0x') else args.sig)
        print(json.dumps({'valid': slhdsa.verify(pk, dg, sg)}))


if __name__ == '__main__':
    main()
