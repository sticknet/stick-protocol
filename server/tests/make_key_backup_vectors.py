#!/usr/bin/env python
"""
Writes tests/key_backup_vectors.json: worked examples of both key backup formats, computed straight from the
prose of KEY_BACKUP.md with argon2-cffi and cryptography, for the Android and iOS libraries to check their
implementations against (and for tests/test_key_backup_vectors.py to check that the prose and this script agree).
Fixed inputs are used where the real implementation draws random bytes, so the output is reproducible.

    python tests/make_key_backup_vectors.py     # from server/, needs argon2-cffi and cryptography
"""
import base64
import hashlib
import hmac
import json
import os
import sys

from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

PARAMETER_SETS = {0x01: dict(memory_cost=64 * 1024, time_cost=3, parallelism=4),
                  0x02: dict(memory_cost=32 * 1024, time_cost=4, parallelism=4)}
V1_PARAMETERS = dict(memory_cost=4 * 1024, time_cost=3, parallelism=2)
HKDF_INFO = b'stick-kek-v2'
AAD_PREFIX = 'stick-key-v2|'


def b64(raw):
    return base64.b64encode(raw).decode()


def argon2id(password, salt, memory_cost, time_cost, parallelism):
    return hash_secret_raw(password.encode(), salt, time_cost=time_cost, memory_cost=memory_cost,
                           parallelism=parallelism, hash_len=32, type=Type.ID, version=19)


def hkdf_sha256(ikm, info, length=32, salt=b''):
    # RFC 5869 with an empty salt: extract with a zero key of the hash length, then one expand block.
    prk = hmac.new(salt or bytes(32), ikm, hashlib.sha256).digest()
    okm, block, counter = b'', b'', 1
    while len(okm) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        okm += block
        counter += 1
    return okm[:length]


def v2_vector(name, password, user_id, backup_salt, parameter_set, key_type, key_id, private_key, nonce):
    master = argon2id(password, backup_salt, **PARAMETER_SETS[parameter_set])
    kek = hkdf_sha256(master, HKDF_INFO)
    aad = ('%s%s|%s|%d' % (AAD_PREFIX, user_id, key_type, key_id)).encode()
    sealed = AESGCM(kek).encrypt(nonce, private_key, aad)  # ciphertext ∥ tag
    cipher = bytes([0x02, parameter_set]) + nonce + sealed
    assert len(cipher) == 62
    return {
        'name': name, 'format': 2,
        'password': password, 'user_id': user_id, 'key_type': key_type, 'key_id': key_id,
        'backup_salt': b64(backup_salt), 'parameter_set': parameter_set,
        'argon2id': dict(PARAMETER_SETS[parameter_set], hash_length=32, version=19),
        'master': b64(master), 'hkdf_info': HKDF_INFO.decode(), 'kek': b64(kek),
        'aad': aad.decode(), 'nonce': b64(nonce), 'plaintext': b64(private_key),
        'cipher': b64(cipher), 'salt': b64(backup_salt),
        'tampered': {
            # Each must fail to decrypt: the same cipher under another key id in the aad, and one flipped bit.
            'other_key_id_aad': ('%s%s|%s|%d' % (AAD_PREFIX, user_id, key_type, key_id + 1)),
            'bit_flipped_cipher': b64(cipher[:-1] + bytes([cipher[-1] ^ 0x01])),
        },
    }


def v1_vector(name, password, salt, iv, private_key):
    key = argon2id(password, salt, **V1_PARAMETERS)
    padded = private_key + bytes([16]) * 16  # PKCS#7: a 32-byte key gets a full block of 0x10
    encryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    cipher = iv + encryptor.update(padded) + encryptor.finalize()
    assert len(cipher) == 64
    return {
        'name': name, 'format': 1, 'password': password,
        'argon2id': dict(V1_PARAMETERS, hash_length=32, version=19),
        'key': b64(key), 'iv': b64(iv), 'plaintext': b64(private_key), 'cipher': b64(cipher), 'salt': b64(salt),
    }


def fixed(seed, length):
    return hashlib.sha256(seed.encode()).digest()[:length] if length <= 32 else None


def main():
    password = 'correct horse battery staple'
    user_id = '5a71cdda-77d0-40ab-b232-289888062562'
    private_key = fixed('private-key', 32)
    vectors = {
        'document': 'KEY_BACKUP.md',
        'note': 'Inputs that an implementation draws at random (salts, nonces, IVs) are fixed here for reproducibility; '
                'an implementation checks that it decrypts these ciphers to plaintext and that, with the same '
                'fixed inputs, it produces the same bytes.',
        'vectors': [
            v2_vector('v2 identity key, parameter set 0x01', password, user_id, fixed('backup-salt', 32), 0x01,
                      'ik', 3, private_key, fixed('nonce-ik', 12)),
            v2_vector('v2 prekey 7, parameter set 0x01, same account', password, user_id, fixed('backup-salt', 32), 0x01,
                      'pk', 7, fixed('private-key-pk7', 32), fixed('nonce-pk7', 12)),
            v2_vector('v2 signed prekey, parameter set 0x02', password, user_id, fixed('backup-salt-2', 32), 0x02,
                      'spk', 12, private_key, fixed('nonce-spk', 12)),
            v1_vector('v1 identity key', password, fixed('v1-salt', 32), fixed('v1-iv', 16), private_key),
        ],
    }
    out = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'key_backup_vectors.json')
    with open(out, 'w') as handle:
        json.dump(vectors, handle, indent=2)
        handle.write('\n')
    print('wrote', out, 'with', len(vectors['vectors']), 'vectors')


if __name__ == '__main__':
    sys.exit(main())
