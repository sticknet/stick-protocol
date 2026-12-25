"""
Backup format v2 on the server: telling the two cipher formats apart, moving an account to v2 under the current
password, the password change accepting either format, and the report that says when the v1 reader can go.
"""
import base64
import os

from django.test import TestCase

from stick_protocol.models import IdentityKey, PreKey, SignedPreKey
from stick_protocol.stick_protocol import (KEY_CIPHER_V1_LENGTH, KEY_CIPHER_V2_LENGTH, KEY_CIPHER_V2_MARKER,
                                           InvalidKeyCipher, StickProtocol, is_key_salt, key_cipher_format,
                                           key_cipher_version, key_id_of)
from tests.groups.models import Group
from tests.users.models import Device, User

PASSWORD = 'login-hash-fixture'


def b64(raw):
    return base64.b64encode(raw).decode()


def v1_cipher(seed=0x11):
    return b64(bytes([seed]) * KEY_CIPHER_V1_LENGTH)


def v2_cipher(seed=0x22, parameter_set=0x01):
    return b64(bytes([KEY_CIPHER_V2_MARKER, parameter_set]) + bytes([seed]) * (KEY_CIPHER_V2_LENGTH - 2))


def salt(seed=0x33):
    return b64(bytes([seed]) * 32)


PUBLIC = b64(bytes([0x05]) + bytes(32))
SIGNATURE = b64(bytes(64))


def make_account(username='alice', pre_key_ids=(1, 2, 3)):
    """A user with one identity key, one signed prekey and the given prekeys, all in v1."""
    user = User.objects.create(username=username, finished_registration=True)
    user.set_password(PASSWORD)
    user.password_salt = salt(0x44)
    user.save()
    IdentityKey.objects.create(user=user, key_id=1, public=PUBLIC, cipher=v1_cipher(1), salt=salt(1), active=True, timestamp='1')
    SignedPreKey.objects.create(user=user, key_id=1, public=PUBLIC, signature=SIGNATURE, cipher=v1_cipher(2), salt=salt(2),
                                active=True, timestamp='1')
    for key_id in pre_key_ids:
        PreKey.objects.create(user=user, key_id=key_id, public=PUBLIC, cipher=v1_cipher(10 + key_id), salt=salt(10 + key_id))
    user.refresh_from_db()  # the id as the database returns it (a string), as request handlers see it
    return user


def v2_submission(user, account_salt=None, **overrides):
    """A complete v2 re-encryption of every key the user holds, under one salt."""
    account_salt = account_salt or salt(0x55)
    entries = lambda model: [{'id': key_id, 'cipher': v2_cipher(key_id % 200 + 1), 'salt': account_salt}
                             for key_id in model.objects.filter(user=user).values_list('key_id', flat=True)]
    data = {'current_pass': PASSWORD, 'pre_keys': entries(PreKey), 'signed_pre_keys': entries(SignedPreKey),
            'identity_keys': entries(IdentityKey)}
    data.update(overrides)
    return data


def stored(user):
    return {(model.__name__, row.key_id): (row.cipher, row.salt)
            for model in (IdentityKey, SignedPreKey, PreKey) for row in model.objects.filter(user=user)}


class TestCipherFormats(TestCase):

    def test_the_two_formats_are_told_apart_by_length_and_marker(self):
        self.assertEqual(key_cipher_version(v1_cipher()), 1)
        self.assertEqual(key_cipher_format(v1_cipher()), (1, None))
        self.assertEqual(key_cipher_version(v2_cipher()), 2)
        self.assertEqual(key_cipher_format(v2_cipher()), (2, 0x01))
        self.assertEqual(key_cipher_format(v2_cipher(parameter_set=0x02)), (2, 0x02))
        # A parameter set no client knows is not a cipher anyone could decrypt.
        self.assertEqual(key_cipher_format(v2_cipher(parameter_set=0x03)), (None, None))
        self.assertEqual(key_cipher_format(v2_cipher(parameter_set=0x00)), (None, None))
        # The marker alone is not enough: a v1 cipher whose random IV starts with 0x02 is still 64 bytes.
        self.assertEqual(key_cipher_version(b64(bytes([KEY_CIPHER_V2_MARKER]) + bytes(63))), 1)
        # A v2-length blob without the marker, the pre-fix 61-byte shape, and junk are neither.
        self.assertIsNone(key_cipher_version(b64(bytes([0x01]) + bytes(61))))
        self.assertIsNone(key_cipher_version(b64(bytes(61))))
        self.assertIsNone(key_cipher_version(b64(bytes(63))))
        self.assertIsNone(key_cipher_version('not base64!'))
        self.assertIsNone(key_cipher_version(None))
        self.assertIsNone(key_cipher_version(42))

    def test_a_salt_is_exactly_32_bytes_of_base64(self):
        self.assertTrue(is_key_salt(salt()))
        self.assertFalse(is_key_salt(b64(bytes(31))))
        self.assertFalse(is_key_salt(b64(bytes(33))))
        self.assertFalse(is_key_salt('x'))
        self.assertFalse(is_key_salt(None))


class TestUpgradeKeyCiphers(TestCase):

    def setUp(self):
        self.protocol = StickProtocol(User, Device, Group, session_life_cycle=100)
        self.user = make_account()
        self.before = stored(self.user)

    def assertUnchanged(self):
        self.assertEqual(stored(self.user), self.before)

    def test_a_complete_v2_set_replaces_every_cipher_and_leaves_the_password_alone(self):
        data = v2_submission(self.user)
        self.assertEqual(self.protocol.upgrade_key_ciphers(data, self.user), {'success': True})
        rows = stored(self.user)
        self.assertEqual(len(rows), 5)
        self.assertTrue(all(key_cipher_version(cipher) == 2 for cipher, _ in rows.values()))
        self.assertEqual({row_salt for _, row_salt in rows.values()}, {salt(0x55)})
        user = User.objects.get(pk=self.user.pk)
        self.assertTrue(user.check_password(PASSWORD), 'the login password is not changed by an upgrade')
        self.assertEqual(user.password_salt, salt(0x44), 'the login salt is not changed by an upgrade')
        # The same submission again, as a retry, is accepted and changes nothing further.
        self.assertEqual(self.protocol.upgrade_key_ciphers(data, self.user), {'success': True})
        self.assertEqual(stored(self.user), rows)

    def test_the_wrong_password_is_refused_and_nothing_is_written(self):
        data = v2_submission(self.user, current_pass='wrong')
        self.assertEqual(self.protocol.upgrade_key_ciphers(data, self.user), {'success': False, 'reason': 'wrong_password'})
        self.assertUnchanged()

    def test_a_password_change_that_committed_after_the_caller_loaded_the_user_makes_the_upgrade_fail(self):
        # The request handler loaded `stale` with the old hash; another device's password change then committed.
        # Ciphers under the old password must not land on an account whose password is now the new one.
        stale = User.objects.get(pk=self.user.pk)
        other_device = User.objects.get(pk=self.user.pk)
        other_device.set_password('changed-hash')
        other_device.save()
        data = v2_submission(self.user)  # current_pass is still the old PASSWORD
        self.assertEqual(self.protocol.upgrade_key_ciphers(data, stale), {'success': False, 'reason': 'wrong_password'})
        self.assertUnchanged()
        # The check is against the locked row, not the instance: the new password passes through the same stale instance.
        data['current_pass'] = 'changed-hash'
        self.assertEqual(self.protocol.upgrade_key_ciphers(data, stale), {'success': True})
        self.assertTrue(all(key_cipher_version(cipher) == 2 for cipher, _ in stored(self.user).values()))

    def test_key_ids_are_integers_or_their_decimal_strings_each_listed_once(self):
        self.assertEqual(key_id_of(7), 7)
        self.assertEqual(key_id_of('7'), 7)
        self.assertEqual(key_id_of('0'), 0)
        for bad in (True, False, 1.0, 1.7, '1.0', ' 1', '٣', '', None, [1], {'id': 1}, '02', '+1', -1, '-1'):
            with self.assertRaises(ValueError, msg=repr(bad)):
                key_id_of(bad)
        # A boolean or float id that int() would coerce to a real slot is refused as unusable, not filed under slot 1.
        for bad in (True, 1.7, 1.0):
            data = v2_submission(self.user)
            data['pre_keys'][0]['id'] = bad
            self.assertEqual(self.protocol.upgrade_key_ciphers(data, self.user), {'success': False, 'reason': 'incomplete'}, repr(bad))
        self.assertUnchanged()
        # The same id twice in one group is ambiguous: refused as a whole, whichever cipher came last.
        data = v2_submission(self.user)
        data['pre_keys'].append(dict(data['pre_keys'][0], cipher=v2_cipher(0x77)))
        self.assertEqual(self.protocol.upgrade_key_ciphers(data, self.user), {'success': False, 'reason': 'wrong_format'})
        self.assertUnchanged()
        # Decimal strings name the same slots as the integers the bundle carried.
        data = v2_submission(self.user)
        for group in ('pre_keys', 'signed_pre_keys', 'identity_keys'):
            for entry in data[group]:
                entry['id'] = str(entry['id'])
        self.assertEqual(self.protocol.upgrade_key_ciphers(data, self.user), {'success': True})
        self.assertEqual(len(stored(self.user)), 5)

    def test_a_set_that_misses_a_stored_key_is_refused(self):
        data = v2_submission(self.user)
        data['pre_keys'] = data['pre_keys'][1:]
        self.assertEqual(self.protocol.upgrade_key_ciphers(data, self.user), {'success': False, 'reason': 'incomplete'})
        self.assertUnchanged()
        for group in ('pre_keys', 'signed_pre_keys', 'identity_keys'):
            partial = v2_submission(self.user)
            del partial[group]
            self.assertEqual(self.protocol.upgrade_key_ciphers(partial, self.user)['reason'], 'incomplete', group)
        self.assertUnchanged()

    def test_a_key_stored_after_the_client_fetched_its_bundle_makes_the_upgrade_incomplete(self):
        data = v2_submission(self.user)
        PreKey.objects.create(user=self.user, key_id=99, public=PUBLIC, cipher=v1_cipher(99), salt=salt(99))
        self.assertEqual(self.protocol.upgrade_key_ciphers(data, self.user), {'success': False, 'reason': 'incomplete'})
        self.assertEqual(stored(self.user)[('PreKey', 1)], self.before[('PreKey', 1)])

    def test_ids_the_server_does_not_hold_are_ignored(self):
        data = v2_submission(self.user)
        data['pre_keys'].append({'id': 1234, 'cipher': v2_cipher(), 'salt': salt(0x55)})
        self.assertEqual(self.protocol.upgrade_key_ciphers(data, self.user), {'success': True})
        self.assertFalse(PreKey.objects.filter(user=self.user, key_id=1234).exists())

    def test_a_v1_cipher_or_a_bad_salt_in_the_submission_is_the_wrong_format(self):
        data = v2_submission(self.user)
        data['pre_keys'][0]['cipher'] = v1_cipher()
        self.assertEqual(self.protocol.upgrade_key_ciphers(data, self.user), {'success': False, 'reason': 'wrong_format'})
        data = v2_submission(self.user)
        data['identity_keys'][0]['cipher'] = b64(bytes(61))
        self.assertEqual(self.protocol.upgrade_key_ciphers(data, self.user)['reason'], 'wrong_format')
        data = v2_submission(self.user)
        data['signed_pre_keys'][0]['salt'] = b64(bytes(16))
        self.assertEqual(self.protocol.upgrade_key_ciphers(data, self.user)['reason'], 'wrong_format')
        self.assertUnchanged()

    def test_two_salts_in_one_submission_are_a_mismatch(self):
        data = v2_submission(self.user)
        data['pre_keys'][-1]['salt'] = salt(0x66)
        self.assertEqual(self.protocol.upgrade_key_ciphers(data, self.user), {'success': False, 'reason': 'salt_mismatch'})
        self.assertUnchanged()

    def test_two_parameter_sets_or_an_unknown_one_are_the_wrong_format(self):
        data = v2_submission(self.user)
        data['pre_keys'][-1]['cipher'] = v2_cipher(parameter_set=0x02)
        self.assertEqual(self.protocol.upgrade_key_ciphers(data, self.user), {'success': False, 'reason': 'wrong_format'})
        data = v2_submission(self.user)
        data['identity_keys'][0]['cipher'] = v2_cipher(parameter_set=0x09)
        self.assertEqual(self.protocol.upgrade_key_ciphers(data, self.user)['reason'], 'wrong_format')
        self.assertUnchanged()
        # One account, one set: a whole submission on the fallback set is fine.
        data = v2_submission(self.user)
        for group in ('pre_keys', 'signed_pre_keys', 'identity_keys'):
            for entry in data[group]:
                entry['cipher'] = v2_cipher(entry['id'] + 100, parameter_set=0x02)
        self.assertEqual(self.protocol.upgrade_key_ciphers(data, self.user), {'success': True})

    def test_a_pre_key_pruned_between_the_read_and_the_write_does_not_break_the_upgrade(self):
        # The retention job deletes under its own row locks; a row read here can be gone when it is written.
        data = v2_submission(self.user)
        original = PreKey.objects.filter
        state = {'pruned': False}

        def filter_then_prune(*args, **kwargs):
            queryset = original(*args, **kwargs)
            if not state['pruned'] and kwargs.get('user') is not None:
                state['pruned'] = True
                # After the read of this user's rows but before any write: delete one as the job would.
                original(user=self.user, key_id=2).delete()
            return queryset

        PreKey.objects.filter = filter_then_prune
        try:
            # The deleted row was in the read set (values_list is lazy; force the order the code uses).
            result = self.protocol.upgrade_key_ciphers(data, self.user)
        finally:
            PreKey.objects.filter = original
        self.assertEqual(result, {'success': True})
        self.assertFalse(PreKey.objects.filter(user=self.user, key_id=2).exists())
        self.assertTrue(all(key_cipher_version(c) == 2 for c, _ in stored(self.user).values()))

    def test_malformed_entries_are_incomplete_not_errors(self):
        for bad in ({'cipher': v2_cipher(), 'salt': salt()}, {'id': 'x', 'cipher': v2_cipher(), 'salt': salt()},
                    {'id': 1}, 'not an object', None):
            data = v2_submission(self.user)
            data['pre_keys'][0] = bad
            self.assertEqual(self.protocol.upgrade_key_ciphers(data, self.user)['reason'], 'incomplete', repr(bad))
        data = v2_submission(self.user, pre_keys=None)
        self.assertEqual(self.protocol.upgrade_key_ciphers(data, self.user)['reason'], 'incomplete')
        self.assertUnchanged()

    def test_a_second_device_upgrading_later_wins_with_a_complete_set_of_its_own(self):
        self.assertEqual(self.protocol.upgrade_key_ciphers(v2_submission(self.user, salt(0x55)), self.user), {'success': True})
        self.assertEqual(self.protocol.upgrade_key_ciphers(v2_submission(self.user, salt(0x77)), self.user), {'success': True})
        self.assertEqual({row_salt for _, row_salt in stored(self.user).values()}, {salt(0x77)})

    def test_an_account_already_on_v2_keeps_working_through_the_login_bundle(self):
        self.protocol.upgrade_key_ciphers(v2_submission(self.user), self.user)
        # A refill from an older device adds a v1 row: the bundle carries both formats, each row self-describing.
        PreKey.objects.create(user=self.user, key_id=50, public=PUBLIC, cipher=v1_cipher(50), salt=salt(50))
        result = self.protocol.verify_password_and_get_keys({'password_hash': PASSWORD, 'device_id': 'd', 'device_name': 'n'}, self.user)
        self.assertTrue(result['verify'])
        versions = sorted(key_cipher_version(key['cipher']) for key in result['bundle']['pre_keys'])
        self.assertEqual(versions, [1, 2, 2, 2])
        self.assertEqual(key_cipher_version(result['bundle']['identity_keys'][0]['cipher']), 2)


class TestPasswordChangeAcceptsBothFormats(TestCase):

    def setUp(self):
        self.protocol = StickProtocol(User, Device, Group, session_life_cycle=100)
        self.user = make_account('bob')

    def change(self, cipher_of, new_pass='new-hash'):
        entries = lambda model: [{'id': key_id, 'cipher': cipher_of(key_id), 'salt': salt(0x88)}
                                 for key_id in model.objects.filter(user=self.user).values_list('key_id', flat=True)]
        data = {'current_pass': PASSWORD, 'new_pass': new_pass, 'new_salt': salt(0x99), 'pre_keys': entries(PreKey),
                'signed_pre_keys': entries(SignedPreKey), 'identity_keys': entries(IdentityKey)}
        return self.protocol.process_reencrypted_keys(data, self.user)

    def test_junk_or_mixed_formats_in_a_password_change_are_refused_before_anything_is_stored(self):
        before = stored(self.user)
        for cipher_of, why in ((lambda k: 'not a cipher', 'junk'), (lambda k: b64(bytes(40)), 'neither length'),
                               (lambda k: v2_cipher(k, parameter_set=0x07), 'unknown parameter set'),
                               (lambda k: v1_cipher(k) if k % 2 else v2_cipher(k), 'mixed formats'),
                               (lambda k: 5, 'not a string')):
            self.assertEqual(self.change(cipher_of), {'success': False, 'reason': 'wrong_format'}, why)
        self.assertEqual(stored(self.user), before)
        self.assertTrue(User.objects.get(pk=self.user.pk).check_password(PASSWORD))

    def test_a_v2_password_change_needs_one_salt_but_a_v1_change_has_one_per_key(self):
        entries = lambda model, cipher_of, salt_of: [{'id': k, 'cipher': cipher_of(k), 'salt': salt_of(k)}
                                                     for k in model.objects.filter(user=self.user).values_list('key_id', flat=True)]
        def change(cipher_of, salt_of):
            data = {'current_pass': PASSWORD, 'new_pass': 'new-hash', 'new_salt': salt(0x99),
                    'pre_keys': entries(PreKey, cipher_of, salt_of), 'signed_pre_keys': entries(SignedPreKey, cipher_of, salt_of),
                    'identity_keys': entries(IdentityKey, cipher_of, salt_of)}
            return self.protocol.process_reencrypted_keys(data, self.user)
        self.assertEqual(change(v2_cipher, lambda k: salt(k)), {'success': False, 'reason': 'salt_mismatch'})
        self.assertEqual(change(v1_cipher, lambda k: salt(k)), {'success': True}, 'v1 salts differ per key by design')

    def test_v1_and_v2_sets_are_both_accepted_and_the_password_changes(self):
        self.assertEqual(self.change(lambda key_id: v1_cipher(key_id)), {'success': True})
        self.assertTrue(User.objects.get(pk=self.user.pk).check_password('new-hash'))
        self.user = User.objects.get(pk=self.user.pk)
        self.user.set_password(PASSWORD)
        self.user.save()
        self.assertEqual(self.change(lambda key_id: v2_cipher(key_id)), {'success': True})
        self.assertTrue(all(key_cipher_version(cipher) == 2 for cipher, _ in stored(self.user).values()))
        self.assertEqual(User.objects.get(pk=self.user.pk).password_salt, salt(0x99))

    def test_a_password_change_that_committed_meanwhile_is_refused_and_a_success_touches_only_the_password(self):
        stale = User.objects.get(pk=self.user.pk)
        other_device = User.objects.get(pk=self.user.pk)
        other_device.set_password('changed-hash')
        other_device.next_pre_key_id = 77
        other_device.save()
        entries = lambda model: [{'id': k, 'cipher': v1_cipher(k), 'salt': salt(k)}
                                 for k in model.objects.filter(user=self.user).values_list('key_id', flat=True)]
        data = {'current_pass': PASSWORD, 'new_pass': 'newer-hash', 'new_salt': salt(0x99), 'pre_keys': entries(PreKey),
                'signed_pre_keys': entries(SignedPreKey), 'identity_keys': entries(IdentityKey)}
        before = stored(self.user)
        self.assertEqual(self.protocol.process_reencrypted_keys(data, stale), {'success': False, 'reason': 'wrong_password'})
        self.assertEqual(stored(self.user), before)
        self.assertTrue(User.objects.get(pk=self.user.pk).check_password('changed-hash'))
        data['current_pass'] = 'changed-hash'
        self.assertEqual(self.protocol.process_reencrypted_keys(data, stale), {'success': True})
        fresh = User.objects.get(pk=self.user.pk)
        self.assertTrue(fresh.check_password('newer-hash'))
        self.assertEqual(fresh.password_salt, salt(0x99))
        self.assertEqual(fresh.next_pre_key_id, 77, 'a stale instance must not write back the other columns')

    def test_the_completeness_check_counts_keys_stored_after_the_client_fetched_its_bundle(self):
        before = stored(self.user)
        data_entries = lambda model: [{'id': k, 'cipher': v1_cipher(k), 'salt': salt(k)}
                                      for k in model.objects.filter(user=self.user).values_list('key_id', flat=True)]
        data = {'current_pass': PASSWORD, 'new_pass': 'new-hash', 'new_salt': salt(0x99), 'pre_keys': data_entries(PreKey),
                'signed_pre_keys': data_entries(SignedPreKey), 'identity_keys': data_entries(IdentityKey)}
        SignedPreKey.objects.create(user=self.user, key_id=7, public=PUBLIC, signature=SIGNATURE, cipher=v1_cipher(7),
                                    salt=salt(7), timestamp='7')
        self.assertEqual(self.protocol.process_reencrypted_keys(data, self.user), {'success': False, 'reason': 'incomplete'})
        self.assertEqual({k: v for k, v in stored(self.user).items() if k != ('SignedPreKey', 7)}, before)
        self.assertTrue(User.objects.get(pk=self.user.pk).check_password(PASSWORD), 'nothing written on refusal')


class TestKeyCipherReport(TestCase):

    def test_counts_rows_per_format_and_accounts_still_on_v1(self):
        protocol = StickProtocol(User, Device, Group, session_life_cycle=100)
        alice = make_account('alice')
        bob = make_account('bob', pre_key_ids=(1,))
        protocol.upgrade_key_ciphers(v2_submission(bob), bob)
        PreKey.objects.create(user=bob, key_id=9, public=PUBLIC, cipher=b64(bytes(40)), salt=salt(9))  # neither format
        report = StickProtocol.key_cipher_report()
        self.assertEqual(report['identity_keys'], {1: 1, 2: 1, None: 0})
        self.assertEqual(report['signed_pre_keys'], {1: 1, 2: 1, None: 0})
        self.assertEqual(report['pre_keys'], {1: 3, 2: 1, None: 1})
        self.assertEqual(report['accounts_with_v1'], 1)
        protocol.upgrade_key_ciphers(v2_submission(alice), alice)
        self.assertEqual(StickProtocol.key_cipher_report()['accounts_with_v1'], 0)


class TestKeyUploadsRefuseUnknownFormats(TestCase):
    """The ordinary key writers store nothing a client could never decrypt, whatever the integrator's validation did."""

    def setUp(self):
        self.protocol = StickProtocol(User, Device, Group, session_life_cycle=100)
        self.user = make_account('carol')

    def pre_key(self, key_id, cipher=None, key_salt=None):
        return {'id': key_id, 'public': PUBLIC, 'cipher': cipher or v2_cipher(key_id), 'salt': key_salt or salt(0x55)}

    def test_pre_key_refills_take_both_formats_and_refuse_anything_else(self):
        self.protocol.process_pre_keys({'pre_keys': [self.pre_key(20), self.pre_key(21, cipher=v1_cipher(21))],
                                        'next_pre_key_id': 22}, self.user)
        self.assertEqual(set(PreKey.objects.filter(user=self.user).values_list('key_id', flat=True)), {1, 2, 3, 20, 21})
        for bad, why in ((self.pre_key(30, cipher='not a cipher'), 'junk cipher'),
                         (self.pre_key(30, cipher=b64(bytes(40))), 'neither length'),
                         (self.pre_key(30, cipher=v2_cipher(30, parameter_set=0x09)), 'unknown parameter set'),
                         (self.pre_key(30, key_salt=b64(bytes(16))), 'short salt'),
                         (self.pre_key(30, key_salt=5), 'salt not a string')):
            with self.assertRaises(InvalidKeyCipher, msg=why):
                self.protocol.process_pre_keys({'pre_keys': [self.pre_key(29), bad], 'next_pre_key_id': 31}, self.user)
        self.assertFalse(PreKey.objects.filter(user=self.user, key_id__in=(29, 30)).exists(), 'nothing of a refused refill is stored')
        self.assertEqual(User.objects.get(pk=self.user.pk).next_pre_key_id, 22)

    def test_rotations_refuse_an_unreadable_key_before_touching_the_active_one(self):
        bad = {'id': 2, 'public': PUBLIC, 'signature': SIGNATURE, 'cipher': b64(bytes(40)), 'salt': salt(2), 'timestamp': '2'}
        with self.assertRaises(InvalidKeyCipher):
            self.protocol.update_active_spk(bad, self.user)
        self.assertEqual(list(SignedPreKey.objects.filter(user=self.user).values_list('key_id', 'active')), [(1, True)])
        with self.assertRaises(InvalidKeyCipher):
            self.protocol.update_active_ik({'id': 2, 'public': PUBLIC, 'cipher': v1_cipher(2), 'salt': 'short', 'timestamp': '2'}, self.user)
        self.assertEqual(list(IdentityKey.objects.filter(user=self.user).values_list('key_id', 'active')), [(1, True)])
        good = dict(bad, cipher=v2_cipher(2))
        self.protocol.update_active_spk(good, self.user)
        self.assertEqual(SignedPreKey.objects.get(user=self.user, active=True).key_id, 2)

    def test_registration_refuses_the_bundle_as_a_whole(self):
        dave = User.objects.create(username='dave')
        bundle = {'identity_key': {'id': 1, 'public': PUBLIC, 'cipher': v2_cipher(1), 'salt': salt(0x55), 'timestamp': '1'},
                  'signed_pre_key': {'id': 1, 'public': PUBLIC, 'signature': SIGNATURE, 'cipher': v2_cipher(2),
                                     'salt': salt(0x55), 'timestamp': '1'},
                  'pre_keys': [self.pre_key(1), self.pre_key(2, cipher=b64(bytes(61)))],
                  'password_salt': salt(0x44), 'password_hash': PASSWORD, 'one_time_id': 'otid', 'local_id': 1,
                  'next_pre_key_id': 3, 'device_id': 'd1', 'device_name': 'phone'}
        with self.assertRaises(InvalidKeyCipher):
            self.protocol.process_pre_key_bundle(bundle, dave)
        self.assertFalse(IdentityKey.objects.filter(user=dave).exists() or SignedPreKey.objects.filter(user=dave).exists()
                         or PreKey.objects.filter(user=dave).exists())
        self.assertFalse(User.objects.get(pk=dave.pk).finished_registration)
        bundle['pre_keys'][1] = self.pre_key(2)
        self.protocol.process_pre_key_bundle(bundle, dave)
        self.assertEqual(PreKey.objects.filter(user=dave).count(), 2)
        self.assertTrue(User.objects.get(pk=dave.pk).finished_registration)
