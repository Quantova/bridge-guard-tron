# SLH DSA SHA2 128s signing for the post quantum committee, FIPS 205, through the
# system OpenSSL provider. Pure mode with an empty context, the message is the
# 32 byte guard digest, which is exactly what the TRON verify precompile checks.
import subprocess, os, tempfile

PUBLIC_KEY_LENGTH = 32
SIGNATURE_LENGTH = 7856
# fixed 18 byte SubjectPublicKeyInfo prefix for SLH-DSA-SHA2-128s, raw key is the tail 32 bytes
_SPKI_PREFIX = None


def _run(args, data=None):
    p = subprocess.run(args, input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if p.returncode != 0:
        raise RuntimeError(p.stderr.decode())
    return p.stdout


def keygen(directory):
    os.makedirs(directory, mode=0o700, exist_ok=True)
    sk = os.path.join(directory, 'sk.pem')
    _run(['openssl', 'genpkey', '-algorithm', 'SLH-DSA-SHA2-128s', '-out', sk])
    der = _run(['openssl', 'pkey', '-in', sk, '-pubout', '-outform', 'DER'])
    assert len(der) == PUBLIC_KEY_LENGTH + 18, len(der)
    global _SPKI_PREFIX
    _SPKI_PREFIX = der[:18]
    raw = der[-PUBLIC_KEY_LENGTH:]
    open(os.path.join(directory, 'pk.raw'), 'wb').write(raw)
    return raw


def sign(directory, message):
    assert len(message) == 32
    sk = os.path.join(directory, 'sk.pem')
    with tempfile.TemporaryDirectory() as d:
        mf = os.path.join(d, 'm.bin')
        open(mf, 'wb').write(message)
        sig = _run(['openssl', 'pkeyutl', '-sign', '-inkey', sk, '-rawin', '-in', mf])
    assert len(sig) == SIGNATURE_LENGTH, len(sig)
    return sig


def _pubkey_pem_from_raw(raw):
    import base64
    der = (_SPKI_PREFIX or _spki_prefix()) + raw
    b64 = base64.encodebytes(der).decode().strip()
    return ('-----BEGIN PUBLIC KEY-----\n' + b64 + '\n-----END PUBLIC KEY-----\n').encode()


def _spki_prefix():
    # constant 18 byte SubjectPublicKeyInfo prefix for SLH-DSA-SHA2-128s, the raw key is the 32 byte tail
    return bytes.fromhex('3030300b0609608648016503040314032100')


def verify(raw_pk, message, signature):
    with tempfile.TemporaryDirectory() as d:
        pem = os.path.join(d, 'pk.pem')
        open(pem, 'wb').write(_pubkey_pem_from_raw(raw_pk))
        sf = os.path.join(d, 'sig.bin')
        open(sf, 'wb').write(signature)
        mf = os.path.join(d, 'm.bin')
        open(mf, 'wb').write(message)
        try:
            _run(['openssl', 'pkeyutl', '-verify', '-pubin', '-inkey', pem, '-rawin', '-in', mf, '-sigfile', sf])
            return True
        except RuntimeError:
            return False
