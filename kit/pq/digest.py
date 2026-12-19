# Reproduces the BridgeGuardPQ digests exactly, so a signer binds to the same
# chain, guard, domain and epoch the contract enforces on chain.
from keccak import keccak256

ROOT_TAG = keccak256(b'ERC8443_ROOT_V1')
REVOKE_TAG = keccak256(b'ERC8443_REVOKE_V1')
CONFIG_TAG = keccak256(b'ERC8443_CONFIG_V1')


def _b(hexstr):
    return bytes.fromhex(hexstr[2:] if hexstr.startswith('0x') else hexstr)


def _word(x):
    if isinstance(x, int):
        return x.to_bytes(32, 'big')
    if isinstance(x, (bytes, bytearray)):
        assert len(x) <= 32
        return bytes(32 - len(x)) + bytes(x)
    raise TypeError(type(x))


def _addr(a):
    return bytes(12) + _b(a)


def _signers_blob(signers):
    # abi.encode(Signer[]) where Signer is (address ecdsa, bytes32 pq)
    out = _word(0x20) + _word(len(signers))
    for ecdsa, pq in signers:
        out += _addr(ecdsa) + _word(_b(pq))
    return out


def root_digest(chain_id, guard, domain, epoch, root):
    return keccak256(_word(ROOT_TAG) + _word(chain_id) + _addr(guard) + _word(_b(domain)) + _word(epoch) + _word(_b(root)))


def revoke_digest(chain_id, guard, domain, epoch, root):
    return keccak256(_word(REVOKE_TAG) + _word(chain_id) + _addr(guard) + _word(_b(domain)) + _word(epoch) + _word(_b(root)))


def config_digest(chain_id, guard, domain, epoch, signers, threshold, mode):
    inner = keccak256(_signers_blob(signers))
    return keccak256(
        _word(CONFIG_TAG) + _word(chain_id) + _addr(guard) + _word(_b(domain)) + _word(epoch)
        + _word(inner) + _word(threshold) + _word(mode)
    )
