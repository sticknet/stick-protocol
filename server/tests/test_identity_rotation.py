"""
Identity-key rotation without a two-request window: an identity key upload may embed the signed prekey it signed,
and both go active in one transaction. Standard-session sender keys may name the recipient's identity key.
"""
from unittest.mock import patch

from django.db.models import QuerySet
from django.test import TestCase

from stick_protocol.models import DecryptionSenderKey, IdentityKey, PreKey, SignedPreKey
from stick_protocol.stick_protocol import InvalidKeyCipher, InvalidSenderKeyUpload, KeyIdConflict, StickProtocol
from tests.groups.models import Group
from tests.test_key_ciphers import PUBLIC, SIGNATURE, b64, make_account, salt, v1_cipher
from tests.users.models import Device, User

PUBLIC_2 = b64(bytes([0x05]) + bytes([1]) * 32)
PUBLIC_3 = b64(bytes([0x05]) + bytes([2]) * 32)


def identity_key(key_id, public=PUBLIC_2, **extra):
    return dict({'id': key_id, 'public': public, 'cipher': v1_cipher(key_id), 'salt': salt(key_id), 'timestamp': str(key_id)}, **extra)


def signed_pre_key(key_id, public=PUBLIC_2):
    return {'id': key_id, 'public': public, 'signature': SIGNATURE, 'cipher': v1_cipher(50 + key_id), 'salt': salt(50 + key_id),
            'timestamp': str(key_id)}


def active(model, user):
    return list(model.objects.filter(user=user, active=True).values_list('key_id', flat=True))


class TestIdentityKeyRotationWithSignedPreKey(TestCase):

    def setUp(self):
        self.protocol = StickProtocol(User, Device, Group, session_life_cycle=100)
        self.user = make_account('alice')  # identity key 1 and signed prekey 1 active

    def test_an_identity_key_with_its_signed_prekey_activates_both_at_once(self):
        self.protocol.update_active_ik(identity_key(2, signed_pre_key=signed_pre_key(2)), self.user)
        self.assertEqual(active(IdentityKey, self.user), [2])
        self.assertEqual(active(SignedPreKey, self.user), [2])
        self.assertEqual(SignedPreKey.objects.get(user=self.user, key_id=2).signature, SIGNATURE)
        # The same upload again is a retry of the whole: nothing changes.
        self.protocol.update_active_ik(identity_key(2, signed_pre_key=signed_pre_key(2)), self.user)
        self.assertEqual((active(IdentityKey, self.user), active(SignedPreKey, self.user)), ([2], [2]))
        self.assertEqual(IdentityKey.objects.filter(user=self.user).count(), 2)
        self.assertEqual(SignedPreKey.objects.filter(user=self.user).count(), 2)

    def test_a_bare_identity_key_upload_still_works_as_before(self):
        self.protocol.update_active_ik(identity_key(2), self.user)
        self.assertEqual(active(IdentityKey, self.user), [2])
        self.assertEqual(active(SignedPreKey, self.user), [1], 'the signed prekey is untouched by a bare upload')

    def test_a_conflict_on_the_signed_prekey_rolls_the_identity_key_back(self):
        # Signed prekey id 1 exists with another public key: the client reused an id. Neither key may change.
        with self.assertRaises(KeyIdConflict):
            self.protocol.update_active_ik(identity_key(2, signed_pre_key=signed_pre_key(1, public=PUBLIC_3)), self.user)
        self.assertEqual((active(IdentityKey, self.user), active(SignedPreKey, self.user)), ([1], [1]))
        self.assertFalse(IdentityKey.objects.filter(user=self.user, key_id=2).exists())

    def test_a_conflict_on_the_identity_key_leaves_the_signed_prekey_alone(self):
        with self.assertRaises(KeyIdConflict):
            self.protocol.update_active_ik(identity_key(1, public=PUBLIC_3, signed_pre_key=signed_pre_key(2)), self.user)
        self.assertEqual((active(IdentityKey, self.user), active(SignedPreKey, self.user)), ([1], [1]))
        self.assertFalse(SignedPreKey.objects.filter(user=self.user, key_id=2).exists())

    def test_bad_material_on_either_key_is_refused_before_anything_is_written(self):
        bad_spk = dict(signed_pre_key(2), cipher='not a cipher')
        with self.assertRaises(InvalidKeyCipher):
            self.protocol.update_active_ik(identity_key(2, signed_pre_key=bad_spk), self.user)
        bad_ik = dict(identity_key(2, signed_pre_key=signed_pre_key(2)), salt='short')
        with self.assertRaises(InvalidKeyCipher):
            self.protocol.update_active_ik(bad_ik, self.user)
        self.assertEqual((active(IdentityKey, self.user), active(SignedPreKey, self.user)), ([1], [1]))
        self.assertEqual(IdentityKey.objects.filter(user=self.user).count() + SignedPreKey.objects.filter(user=self.user).count(), 2)

    def test_a_late_retry_of_a_superseded_identity_key_does_not_reinstate_its_signed_prekey(self):
        self.protocol.update_active_ik(identity_key(2, signed_pre_key=signed_pre_key(2)), self.user)
        self.protocol.update_active_ik(identity_key(3, public=PUBLIC_3, signed_pre_key=signed_pre_key(3, public=PUBLIC_3)), self.user)
        self.protocol.update_active_ik(identity_key(2, signed_pre_key=signed_pre_key(2)), self.user)  # late retry
        self.assertEqual((active(IdentityKey, self.user), active(SignedPreKey, self.user)), ([3], [3]),
                         'key 3 stays active with the signed prekey it signed')

    def test_a_superseded_identity_key_retry_with_a_new_signed_prekey_is_ignored_too(self):
        self.protocol.update_active_ik(identity_key(2, signed_pre_key=signed_pre_key(2)), self.user)
        self.protocol.update_active_ik(identity_key(3, public=PUBLIC_3, signed_pre_key=signed_pre_key(3, public=PUBLIC_3)), self.user)
        self.protocol.update_active_ik(identity_key(2, signed_pre_key=signed_pre_key(4)), self.user)
        self.assertEqual((active(IdentityKey, self.user), active(SignedPreKey, self.user)), ([3], [3]))
        self.assertFalse(SignedPreKey.objects.filter(user=self.user, key_id=4).exists(),
                         'a signed prekey signed by a retired identity key is never stored')

    def test_a_signed_prekey_kept_across_the_rotation_is_re_signed_and_made_active(self):
        # The client keeps signed prekey 1 (same id, same key pair) and re-signs it with identity key 2.
        self.protocol.update_active_spk(signed_pre_key(2), self.user)  # 2 is active, 1 retired
        resigned = dict(signed_pre_key(1, public=PUBLIC), signature=b64(bytes([7]) * 64), cipher=v1_cipher(99), salt=salt(99), timestamp='99')
        self.protocol.update_active_ik(identity_key(2, signed_pre_key=resigned), self.user)
        self.assertEqual((active(IdentityKey, self.user), active(SignedPreKey, self.user)), ([2], [1]))
        row = SignedPreKey.objects.get(user=self.user, key_id=1)
        self.assertEqual((row.signature, row.cipher, row.salt, row.timestamp), (b64(bytes([7]) * 64), v1_cipher(99), salt(99), '99'))
        self.assertEqual(SignedPreKey.objects.filter(user=self.user).count(), 2, 'no new row for a kept key pair')
        # A retry of that upload changes nothing further; a different key pair under the kept id is still a conflict.
        self.protocol.update_active_ik(identity_key(2, signed_pre_key=resigned), self.user)
        self.assertEqual(active(SignedPreKey, self.user), [1])
        with self.assertRaises(KeyIdConflict):
            self.protocol.update_active_ik(identity_key(3, public=PUBLIC_3, signed_pre_key=signed_pre_key(1, public=PUBLIC_3)), self.user)
        self.assertEqual((active(IdentityKey, self.user), active(SignedPreKey, self.user)), ([2], [1]))

    def test_a_re_signed_prekey_in_a_retry_of_the_active_identity_key_follows_the_retry_rules(self):
        self.protocol.update_active_ik(identity_key(2, signed_pre_key=signed_pre_key(2)), self.user)
        self.protocol.update_active_spk(signed_pre_key(3), self.user)  # the client moved on to 3
        # A late duplicate of the rotation request must not pull 2 back, even though identity key 2 is still active.
        self.protocol.update_active_ik(identity_key(2, signed_pre_key=signed_pre_key(2)), self.user)
        self.assertEqual(active(SignedPreKey, self.user), [3])

    def test_the_standalone_signed_prekey_rotation_keeps_its_guarantees(self):
        self.protocol.update_active_spk(signed_pre_key(2), self.user)
        self.assertEqual(active(SignedPreKey, self.user), [2])
        self.protocol.update_active_spk(signed_pre_key(2), self.user)  # retry
        self.assertEqual(SignedPreKey.objects.filter(user=self.user).count(), 2)
        with self.assertRaises(KeyIdConflict):
            self.protocol.update_active_spk(signed_pre_key(2, public=PUBLIC_3), self.user)
        with self.assertRaises(InvalidKeyCipher):
            self.protocol.update_active_spk(dict(signed_pre_key(3), salt='x'), self.user)
        self.assertEqual(active(SignedPreKey, self.user), [2])


class TestStandardSenderKeysNameTheIdentityKey(TestCase):

    def setUp(self):
        self.protocol = StickProtocol(User, Device, Group, session_life_cycle=100)
        self.alice = make_account('alice')
        self.bob = make_account('bob')
        self.alice.one_time_id, self.bob.one_time_id = 'alice-otid', 'bob-otid'
        self.alice.save(update_fields=['one_time_id'])
        self.bob.save(update_fields=['one_time_id'])
        self.group = Group.objects.create(id='group-of-alice-and-bob')
        self.alice.groups.add(self.group)
        self.bob.groups.add(self.group)
        self.protocol.update_active_ik(identity_key(2), self.bob)  # bob rotated: keys 1 (retired) and 2 (active)

    def upload(self, keys_to_upload):
        self.protocol.process_standard_sender_keys({'stick_id': str(self.group.id), 'keys_to_upload': keys_to_upload}, self.alice)

    def fetch(self, *one_time_ids):
        return self.protocol.get_standard_sender_keys({'stick_id': str(self.group.id), 'keys_to_fetch': list(one_time_ids)}, self.bob, self.group)

    def test_a_plain_string_upload_is_stored_without_a_link_as_before(self):
        self.upload({'bob-otid': 'sealed-for-bob'})
        row = DecryptionSenderKey.objects.get(of_user=self.alice, for_one_time_id='bob-otid')
        self.assertIsNone(row.identity_key)
        # Bob fetches by the sender's one-time id.
        self.assertEqual(self.fetch('alice-otid'), {'authorized': True, 'sender_keys': {'alice-otid': 'sealed-for-bob'},
                                                    'identity_key_ids': {'alice-otid': None}})

    def test_an_object_upload_links_the_recipients_identity_key_and_the_fetch_returns_its_id(self):
        # Alice built the pairwise session from a bundle carrying bob's key 1; bob has since rotated to key 2.
        self.upload({'bob-otid': {'key': 'sealed-for-bob', 'for_user': self.bob.id, 'identity_key_id': 1}})
        row = DecryptionSenderKey.objects.get(of_user=self.alice, for_one_time_id='bob-otid')
        self.assertEqual((str(row.identity_key.user_id), row.identity_key.key_id), (str(self.bob.id), 1))
        self.assertIsNone(row.pre_key)
        self.assertEqual(self.fetch('alice-otid'), {'authorized': True, 'sender_keys': {'alice-otid': 'sealed-for-bob'},
                                                    'identity_key_ids': {'alice-otid': 1}})
        # A fetched key is handed out once; the id stays readable, and an unknown sender answers None for both.
        self.assertEqual(self.fetch('alice-otid', 'nobody'), {'authorized': True, 'sender_keys': {'alice-otid': '', 'nobody': None},
                                                              'identity_key_ids': {'alice-otid': 1, 'nobody': None}})

    def test_the_identity_key_may_be_named_by_its_public_part(self):
        # The sender's session record holds the recipient's identity public key, not its id.
        IdentityKey.objects.filter(user=self.bob, key_id=1).update(public=PUBLIC_3)
        self.upload({'bob-otid': {'key': 'sealed', 'identity_key_public': PUBLIC_3}})  # for_user is optional
        self.assertEqual(self.fetch('alice-otid')['identity_key_ids'], {'alice-otid': 1})
        DecryptionSenderKey.objects.all().delete()
        # Both given: they must name the same key.
        with self.assertRaises(InvalidSenderKeyUpload):
            self.upload({'bob-otid': {'key': 'sealed', 'for_user': self.bob.id, 'identity_key_id': 2, 'identity_key_public': PUBLIC_3}})
        with self.assertRaises(InvalidSenderKeyUpload):
            self.upload({'bob-otid': {'key': 'sealed', 'identity_key_public': b64(bytes([0x05]) + bytes([9]) * 32)}})
        self.assertFalse(DecryptionSenderKey.objects.exists())

    def test_an_identity_key_the_recipient_does_not_hold_is_refused_and_nothing_is_stored(self):
        for bad in ({'key': 'k', 'for_user': self.bob.id, 'identity_key_id': 9},
                    {'key': 'k', 'for_user': 'no-such-user', 'identity_key_id': 1},
                    {'key': 'k', 'identity_key_id': 'one'}):
            with self.assertRaises(InvalidSenderKeyUpload, msg=repr(bad)):
                self.upload({'carol-otid': 'plain', 'bob-otid': bad})
        self.assertFalse(DecryptionSenderKey.objects.filter(of_user=self.alice).exists())

    def test_the_recipient_is_the_user_holding_the_one_time_id_and_for_user_must_agree(self):
        # Alice's own identity key 1 exists; filing it under bob's one-time id would hand bob an id he cannot use.
        with self.assertRaises(InvalidSenderKeyUpload):
            self.upload({'bob-otid': {'key': 'k', 'for_user': self.alice.id, 'identity_key_id': 1}})
        # A one-time id nobody holds (the recipient logged in again) is refused rather than stored dead.
        with self.assertRaises(InvalidSenderKeyUpload):
            self.upload({'stale-otid': {'key': 'k', 'identity_key_id': 1}})
        self.assertFalse(DecryptionSenderKey.objects.exists())
        # The string form keeps today's behaviour: stored as given, no link, no check.
        self.upload({'stale-otid': 'plain'})
        self.assertEqual(DecryptionSenderKey.objects.get(for_one_time_id='stale-otid').identity_key, None)

    def test_an_object_without_its_fields_is_an_error_not_a_bare_row(self):
        for bad in ({'key': 'k'}, {'key': 'k', 'for_user': self.bob.id}, {'identity_key_id': 1}, {'key': '', 'identity_key_id': 1},
                    {'key': 5, 'identity_key_id': 1}):
            with self.assertRaises(InvalidSenderKeyUpload, msg=repr(bad)):
                self.upload({'bob-otid': bad})
        self.assertFalse(DecryptionSenderKey.objects.filter(of_user=self.alice).exists())

    def test_a_non_member_is_not_authorized_to_fetch(self):
        carol = make_account('carol')
        self.assertEqual(self.protocol.get_standard_sender_keys({'stick_id': str(self.group.id), 'keys_to_fetch': ['x']}, carol, self.group),
                         {'authorized': False})


class TestBundlesReadOneRotationState(TestCase):

    def setUp(self):
        self.protocol = StickProtocol(User, Device, Group, session_life_cycle=100)
        self.user = make_account('alice')

    def test_both_bundle_readers_lock_the_target_rows_around_the_identity_and_signed_prekey_reads(self):
        locked = []
        original = QuerySet.select_for_update

        def recording(queryset, *args, **kwargs):
            locked.append(queryset.model.__name__)
            return original(queryset, *args, **kwargs)

        with patch.object(QuerySet, 'select_for_update', recording):
            bundle = self.protocol.get_pre_key_bundle({'user_id': self.user.id})
            bundles = self.protocol.get_pre_key_bundles(make_account('bob'), [self.user.id, 'nobody'])
        self.assertEqual(locked, ['User', 'User'], 'one lock query per call, on the target users')
        self.assertEqual((bundle['identity_key_id'], bundle['signed_pre_key_id'], bundle['pre_key_id']), (1, 1, 1))
        self.assertEqual(bundles['users_id'], [self.user.id], 'an unknown id is left out')
        self.assertEqual(bundles['bundles'][self.user.id]['pre_key_id'], 2, 'the next unused PreKey, the first is marked used')
        self.assertEqual(list(PreKey.objects.filter(user=self.user, used=True).values_list('key_id', flat=True)), [1, 2])

    def test_the_bulk_fetch_keeps_the_requested_order_and_puts_the_caller_first(self):
        bob, carol = make_account('bob'), make_account('carol')
        result = self.protocol.get_pre_key_bundles(carol, [bob.id, self.user.id, carol.id])
        self.assertEqual(result['users_id'], [carol.id, bob.id, self.user.id])
        self.assertEqual(set(result['bundles']), {carol.id, bob.id, self.user.id})

    def test_a_rotation_committed_before_the_locked_read_shows_both_new_keys(self):
        self.protocol.update_active_ik(identity_key(2, signed_pre_key=signed_pre_key(2)), self.user)
        bundle = self.protocol.get_pre_key_bundle({'user_id': self.user.id})
        self.assertEqual((bundle['identity_key'], bundle['identity_key_id'], bundle['signed_pre_key_id']), (PUBLIC_2, 2, 2))

    def test_a_user_without_keys_gives_no_bundle_and_consumes_no_prekey(self):
        bare = User.objects.create(username='bare', finished_registration=True)
        PreKey.objects.create(user=bare, key_id=1, public=PUBLIC, cipher=v1_cipher(1), salt=salt(1))
        with self.assertRaises(IdentityKey.DoesNotExist):
            self.protocol.get_pre_key_bundle({'user_id': bare.id})
        self.assertEqual(self.protocol.get_pre_key_bundles(self.user, [bare.id])['users_id'], [])
        self.assertFalse(PreKey.objects.filter(user=bare, used=True).exists())
