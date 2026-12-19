# Conformance and interop gate for the SLH DSA SHA2 128s committee path.
# The portable gate verifies a frozen corpus of OpenSSL produced signatures under
# BouncyCastle 1.84, the library the TRON precompile runs, so it proves externally
# produced FIPS 205 signatures are accepted with only Java present. Where the local
# OpenSSL carries SLH DSA it also runs a live two way check between the two libraries.
import os, sys, json, subprocess, tempfile, glob
import keccak  # self KAT on import
from digest import root_digest
import slhdsa

HERE = os.path.dirname(os.path.abspath(__file__))
BC = os.environ.get('BC_JAR') or (sorted(glob.glob(os.path.expanduser('~/.m2/**/bcprov-jdk18on-1.84.jar'), recursive=True)) + [''])[0]


def _bctool(args):
    return subprocess.run(['java', '-cp', BC + ':.', 'BCTool', *args], cwd=HERE, capture_output=True, text=True).stdout.strip()


def _openssl_has_slhdsa():
    out = subprocess.run(['openssl', 'list', '-signature-algorithms'], capture_output=True, text=True).stdout
    return 'SLH-DSA-SHA2-128s' in out


def corpus_under_bc():
    cases = json.load(open(os.path.join(HERE, 'vectors', 'slhdsa128s_interop.json')))['cases']
    good = 0
    with tempfile.TemporaryDirectory() as d:
        pkf, mf, sf = (os.path.join(d, x) for x in ('pk.raw', 'm.bin', 's.bin'))
        for c in cases:
            open(pkf, 'wb').write(bytes.fromhex(c['pk']))
            open(mf, 'wb').write(bytes.fromhex(c['msg']))
            open(sf, 'wb').write(bytes.fromhex(c['sig']))
            verdict = _bctool(['verify', '128s', pkf, mf, sf]) == 'VALID'
            if verdict == c['valid']:
                good += 1
    return good, len(cases)


def live_two_way():
    msgs = [keccak.keccak256(b'live ' + bytes([i])) for i in range(6)]
    ob = tob = bo = tbo = 0
    with tempfile.TemporaryDirectory() as d:
        pk = slhdsa.keygen(d)
        pkf, mf, sf, tf = (os.path.join(d, x) for x in ('pk.raw', 'm.bin', 's.bin', 't.bin'))
        for m in msgs:
            open(sf, 'wb').write(slhdsa.sign(d, m))
            open(mf, 'wb').write(m)
            open(tf, 'wb').write(bytes([m[0] ^ 1]) + m[1:])
            ob += _bctool(['verify', '128s', pkf, mf, sf]) == 'VALID'
            tob += _bctool(['verify', '128s', pkf, tf, sf]) == 'INVALID'
    with tempfile.TemporaryDirectory() as d:
        _bctool(['keygen', '128s', d])
        pk = open(os.path.join(d, 'pk.raw'), 'rb').read()
        for m in msgs:
            open(os.path.join(d, 'm.bin'), 'wb').write(m)
            _bctool(['sign', '128s', os.path.join(d, 'sk.raw'), os.path.join(d, 'm.bin'), os.path.join(d, 's.bin')])
            sig = open(os.path.join(d, 's.bin'), 'rb').read()
            bo += slhdsa.verify(pk, m, sig)
            tbo += not slhdsa.verify(pk, bytes([m[0] ^ 1]) + m[1:], sig)
    n = len(msgs)
    return {'openssl_to_bc_valid': ob, 'openssl_to_bc_tamper_rejected': tob,
            'bc_to_openssl_valid': bo, 'bc_to_openssl_tamper_rejected': tbo, 'ok': ob == n and tob == n and bo == n and tbo == n}


def main():
    r = {}
    r['digest_kat'] = root_digest(31337, '0x000000000000000000000000000000000000dead', '0x' + '11' * 32, 1, '0x' + '22' * 32).hex() \
        == '9e86fcfef03b72a30956172893d1f2bf47004a5d4989a16818e855649d041253'
    good, total = corpus_under_bc()
    r['corpus_under_bc'] = f'{good}/{total}'
    ok = r['digest_kat'] and good == total
    if _openssl_has_slhdsa():
        r['live_two_way'] = live_two_way()
        ok = ok and r['live_two_way']['ok']
    else:
        r['live_two_way'] = 'skipped, local OpenSSL has no SLH-DSA'
    r['pass'] = ok
    print(json.dumps(r, indent=2))
    sys.exit(0 if ok else 1)


if __name__ == '__main__':
    main()
