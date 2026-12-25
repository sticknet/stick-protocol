"""
The test vectors shipped with KEY_BACKUP.md are consistent with the document: they decrypt to the private key
they claim, the derivations match, and the tampered variants fail. Needs argon2-cffi and cryptography; skipped
without them, since the server itself never performs this cryptography.
"""
import base64
import json
import os
import unittest

try:
    from argon2.low_level import Type, hash_secret_raw
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    HAVE_CRYPTO = True
except ImportError:  # pragma: no cover
    HAVE_CRYPTO = False

from stick_protocol.stick_protocol import key_cipher_format

VECTORS = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'key_backup_vectors.json')


def d(value):
    return base64.b64decode(value, validate=True)


@unittest.skipUnless(HAVE_CRYPTO, 'argon2-cffi and cryptography are needed to check the vectors')
class TestKeyBackupVectors(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        with open(VECTORS) as handle:
            cls.vectors = json.load(handle)['vectors']

    def argon2id(self, vector, salt):
        p = vector['argon2id']
        return hash_secret_raw(vector['password'].encode(), salt, time_cost=p['time_cost'], memory_cost=p['memory_cost'],
                               parallelism=p['parallelism'], hash_len=p['hash_length'], type=Type.ID, version=p['version'])

    def test_v2_vectors_decrypt_and_their_derivations_match(self):
        from tests.make_key_backup_vectors import hkdf_sha256
        checked = 0
        for vector in (v for v in self.vectors if v['format'] == 2):
            cipher = d(vector['cipher'])
            self.assertEqual(key_cipher_format(vector['cipher']), (2, vector['parameter_set']), vector['name'])
            self.assertEqual(cipher[0], 0x02)
            self.assertEqual(cipher[1], vector['parameter_set'])
            self.assertEqual(cipher[2:14], d(vector['nonce']))
            master = self.argon2id(vector, d(vector['backup_salt']))
            self.assertEqual(master, d(vector['master']), vector['name'])
            kek = hkdf_sha256(master, vector['hkdf_info'].encode())
            self.assertEqual(kek, d(vector['kek']), vector['name'])
            aad = ('stick-key-v2|%s|%s|%d' % (vector['user_id'], vector['key_type'], vector['key_id'])).encode()
            self.assertEqual(aad, vector['aad'].encode())
            plaintext = AESGCM(kek).decrypt(cipher[2:14], cipher[14:], aad)
            self.assertEqual(plaintext, d(vector['plaintext']), vector['name'])
            self.assertEqual(vector['salt'], vector['backup_salt'])
            with self.assertRaises(InvalidTag, msg='another key id in the aad must fail'):
                AESGCM(kek).decrypt(cipher[2:14], cipher[14:], vector['tampered']['other_key_id_aad'].encode())
            flipped = d(vector['tampered']['bit_flipped_cipher'])
            with self.assertRaises(InvalidTag, msg='a flipped bit must fail'):
                AESGCM(kek).decrypt(flipped[2:14], flipped[14:], aad)
            checked += 1
        self.assertGreaterEqual(checked, 3)

    def test_v1_vector_decrypts(self):
        for vector in (v for v in self.vectors if v['format'] == 1):
            cipher = d(vector['cipher'])
            self.assertEqual(key_cipher_format(vector['cipher']), (1, None))
            key = self.argon2id(vector, d(vector['salt']))
            self.assertEqual(key, d(vector['key']))
            decryptor = Cipher(algorithms.AES(key), modes.CBC(cipher[:16])).decryptor()
            padded = decryptor.update(cipher[16:]) + decryptor.finalize()
            self.assertEqual(padded[-16:], bytes([16]) * 16)
            self.assertEqual(padded[:-16], d(vector['plaintext']))
