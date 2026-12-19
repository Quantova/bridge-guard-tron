# Benchmark for the SLH DSA SHA2 128s committee path. Crypto timings come from
# BouncyCastle 1.84, the engine the TRON precompile runs, and the on chain cost
# is the published precompile energy times the strict majority.
import os, sys, json, subprocess, glob

BC = os.environ.get('BC_JAR') or sorted(glob.glob(os.path.expanduser('~/.m2/**/bcprov-jdk18on-1.84.jar'), recursive=True))[0]
HERE = os.path.dirname(os.path.abspath(__file__))
SLH_VERIFY_ENERGY = 30_000          # VerifySlhDsaSha2128s at 0x0200001b, java-tron 7150
SLH_SIG_LEN = 7856


def crypto(variant, iters):
    out = subprocess.run(['java', '-cp', BC + ':.', 'BCTool', 'bench', variant, str(iters)], cwd=HERE, capture_output=True, text=True).stdout.strip()
    return json.loads(out)


def main():
    iters = int(sys.argv[1]) if len(sys.argv) > 1 else 40
    s = crypto('128s', iters)
    f = crypto('128f', iters)
    onchain = []
    for n, t in ((3, 2), (5, 3), (7, 4)):
        onchain.append({'committee': n, 'threshold': t, 'verify_energy': t * SLH_VERIFY_ENERGY, 'calldata_sig_bytes': t * SLH_SIG_LEN})
    print(json.dumps({'crypto': {'128s': s, '128f': f}, 'onchain': onchain}, indent=2))


if __name__ == '__main__':
    main()
