"""
Identity key chaining: a rotated key may carry the id of the key it replaces and that key's signature over it;
bundles and the chain fetch return the chain from its start to the active (or asked) key and the keys the chain does
not reach; the login bundle carries the chain fields and the identity mode.
"""
from django.test import TestCase

from stick_protocol.models import IdentityKey, PreKey
from stick_protocol.stick_protocol import InvalidIdentityKeyChain, StickProtocol
from tests.groups.models import Group
from tests.test_identity_rotation import PUBLIC_2, PUBLIC_3, identity_key, signed_pre_key
from tests.test_key_ciphers import PASSWORD, PUBLIC, b64, make_account
from tests.users.models import Device, User

PUBLIC_4 = b64(bytes([0x05]) + bytes([4]) * 32)


def sig(seed):
    return b64(bytes([seed]) * 64)


class TestChainedRotation(TestCase):

    def setUp(self):
        self.protocol = StickProtocol(User, Device, Group, session_life_cycle=100)
        self.user = make_account('alice')  # identity key 1 (root: no predecessor) active

    def rotate(self, key_id, public, prev=None, **extra):
        data = identity_key(key_id, public=public, **extra)
        if prev is not None:
            data.update(prev_key_id=prev, signature=sig(key_id))
        self.protocol.update_active_ik(data, self.user)

    def test_a_chained_key_stores_its_predecessor_and_signature(self):
        self.rotate(2, PUBLIC_2, prev=1)
        row = IdentityKey.objects.get(user=self.user, key_id=2)
        self.assertEqual((row.prev_key_id, row.signature, row.active), (1, sig(2), True))
        self.assertEqual(IdentityKey.objects.get(user=self.user, key_id=1).prev_key_id, None, 'the root stays a root')

    def test_an_unchained_rotation_still_works_as_before(self):
        self.rotate(2, PUBLIC_2)
        row = IdentityKey.objects.get(user=self.user, key_id=2)
        self.assertEqual((row.prev_key_id, row.signature, row.active), (None, None, True))

    def test_half_a_chain_or_a_predecessor_the_user_lacks_is_refused_and_nothing_is_written(self):
        for bad, why in ((dict(prev_key_id=1), 'signature missing'), (dict(signature=sig(2)), 'prev_key_id missing'),
                         (dict(prev_key_id=7, signature=sig(2)), 'no such key'), (dict(prev_key_id=2, signature=sig(2)), 'itself')):
            with self.assertRaises(InvalidIdentityKeyChain, msg=why):
                self.protocol.update_active_ik(identity_key(2, public=PUBLIC_2, signed_pre_key=signed_pre_key(2), **bad), self.user)
        self.assertEqual(list(IdentityKey.objects.filter(user=self.user).values_list('key_id', 'active')), [(1, True)])
        self.assertFalse(IdentityKey.objects.filter(user=self.user, key_id=2).exists())

    def test_ids_are_compared_as_key_ids_and_the_signature_must_be_64_bytes(self):
        # A self-link does not slip through on a type difference, and a malformed signature is refused.
        for bad in (dict(identity_key(2, public=PUBLIC_2), id='2', prev_key_id=2, signature=sig(2)),
                    dict(identity_key(2, public=PUBLIC_2), prev_key_id='1', signature='not base64'),
                    dict(identity_key(2, public=PUBLIC_2), prev_key_id=1, signature=b64(bytes(63))),
                    dict(identity_key(2, public=PUBLIC_2), prev_key_id=True, signature=sig(2))):
            with self.assertRaises(InvalidIdentityKeyChain, msg=repr(bad)):
                self.protocol.update_active_ik(bad, self.user)
        self.assertFalse(IdentityKey.objects.filter(user=self.user, key_id=2).exists())
        # A non-canonical spelling of the new id is refused before anything is stored: a client that signed "02"
        # would otherwise have its chain read back with id 2 and fail to verify.
        with self.assertRaises(ValueError):
            self.protocol.update_active_ik(dict(identity_key(2, public=PUBLIC_2), id='02', prev_key_id=1, signature=sig(2)), self.user)
        with self.assertRaises(ValueError):
            self.protocol.update_active_ik(dict(identity_key(2, public=PUBLIC_2), id='02'), self.user)
        self.assertFalse(IdentityKey.objects.filter(user=self.user, key_id=2).exists())
        # A decimal string for the predecessor is the same id.
        self.protocol.update_active_ik(dict(identity_key(2, public=PUBLIC_2), prev_key_id='1', signature=sig(2)), self.user)
        self.assertEqual(IdentityKey.objects.get(user=self.user, key_id=2).prev_key_id, 1)

    def test_a_retry_keeps_the_stored_chain_fields(self):
        self.rotate(2, PUBLIC_2, prev=1)
        self.protocol.update_active_ik(identity_key(2, public=PUBLIC_2), self.user)  # a retry without the chain fields
        self.assertEqual(IdentityKey.objects.get(user=self.user, key_id=2).prev_key_id, 1)
        self.protocol.update_active_ik(dict(identity_key(2, public=PUBLIC_2), prev_key_id=1, signature=sig(99)), self.user)
        self.assertEqual(IdentityKey.objects.get(user=self.user, key_id=2).signature, sig(2), 'never rewritten')

    def test_a_chained_rotation_may_carry_the_signed_prekey_too(self):
        self.protocol.update_active_ik(dict(identity_key(2, public=PUBLIC_2, signed_pre_key=signed_pre_key(2)), prev_key_id=1, signature=sig(2)), self.user)
        self.assertEqual(IdentityKey.objects.get(user=self.user, active=True).key_id, 2)
        self.assertEqual(self.protocol.active_signed_pre_key(self.user).key_id, 2)


class TestChainsInBundlesAndFetch(TestCase):

    def setUp(self):
        self.protocol = StickProtocol(User, Device, Group, session_life_cycle=100)
        self.user = make_account('alice')
        self.rotate(2, PUBLIC_2, 1)
        self.rotate(3, PUBLIC_3, 2)

    def rotate(self, key_id, public, prev):
        self.protocol.update_active_ik(dict(identity_key(key_id, public=public), prev_key_id=prev, signature=sig(key_id)), self.user)

    def entry(self, key_id, public, prev):
        return {'id': key_id, 'public': public, 'prev_key_id': prev, 'signature': sig(key_id) if prev else None, 'timestamp': str(key_id)}

    def test_the_bundle_carries_the_chain_from_the_root_to_the_active_key(self):
        chain = [self.entry(1, PUBLIC, None), self.entry(2, PUBLIC_2, 1), self.entry(3, PUBLIC_3, 2)]
        bundle = self.protocol.get_pre_key_bundle({'user_id': self.user.id})
        self.assertEqual((bundle['identity_key_id'], bundle['identity_key_chain']), (3, chain))
        bundles = self.protocol.get_pre_key_bundles(make_account('bob'), [self.user.id])
        self.assertEqual(bundles['bundles'][self.user.id]['identity_key_chain'], chain)

    def test_a_key_rotated_before_chaining_starts_the_chain(self):
        # Key 4 was rotated by an older client: no predecessor recorded, though keys 1 to 3 exist.
        self.protocol.update_active_ik(identity_key(4, public=PUBLIC_4), self.user)
        self.assertEqual(self.protocol.get_pre_key_bundle({'user_id': self.user.id})['identity_key_chain'], [self.entry(4, PUBLIC_4, None)])
        # A chained rotation after it continues from there.
        self.rotate(5, PUBLIC_2, 4)
        chain = self.protocol.fetch_identity_key_chain({'user_id': self.user.id})['chain']
        self.assertEqual([entry['id'] for entry in chain], [4, 5])

    def test_the_fetch_answers_for_the_active_key_or_the_asked_one(self):
        self.assertEqual(self.protocol.fetch_identity_key_chain({'user_id': self.user.id}),
                         {'user_id': self.user.id, 'active_id': 3,
                          'chain': [self.entry(1, PUBLIC, None), self.entry(2, PUBLIC_2, 1), self.entry(3, PUBLIC_3, 2)],
                          'prior_identity_keys': []})
        # A receiver that met key 2 inside a prekey message asks for the chain up to it.
        self.assertEqual(self.protocol.fetch_identity_key_chain({'user_id': self.user.id, 'key_id': 2})['chain'],
                         [self.entry(1, PUBLIC, None), self.entry(2, PUBLIC_2, 1)])
        self.assertEqual([e['id'] for e in self.protocol.fetch_identity_key_chain({'user_id': self.user.id, 'key_id': '2'})['chain']], [1, 2],
                         'a query-string id is the same key')
        self.assertEqual(self.protocol.fetch_identity_key_chain({'user_id': self.user.id, 'key_id': 9})['chain'], [])
        self.assertEqual(self.protocol.fetch_identity_key_chain({'user_id': self.user.id, 'key_id': 'x'})['chain'], [])
        self.assertEqual(self.protocol.fetch_identity_key_chain({'user_id': 'nobody'}), {'exists': False})

    def test_a_fork_from_two_devices_is_followed_along_the_active_keys_predecessors(self):
        # A second device, still on key 2, rotates to key 6 signed by key 2 while key 3 is active.
        self.rotate(6, PUBLIC_4, 2)
        self.assertEqual([e['id'] for e in self.protocol.fetch_identity_key_chain({'user_id': self.user.id})['chain']], [1, 2, 6])
        self.assertEqual([e['id'] for e in self.protocol.fetch_identity_key_chain({'user_id': self.user.id, 'key_id': 3})['chain']], [1, 2, 3])

    def prior(self, *key_ids):
        publics = {1: PUBLIC, 2: PUBLIC_2, 3: PUBLIC_3, 4: PUBLIC_4, 6: PUBLIC_4}
        return [{'id': key_id, 'public': publics[key_id], 'timestamp': str(key_id)} for key_id in key_ids]

    def test_keys_the_chain_does_not_reach_are_listed_as_prior_keys(self):
        # Nothing before the chain: the chain starts at the registration key.
        self.assertEqual(self.protocol.get_pre_key_bundle({'user_id': self.user.id})['prior_identity_keys'], [])
        # Key 4 rotated by an older client: the chain restarts there and keys 1 to 3 are before it, oldest first.
        self.protocol.update_active_ik(identity_key(4, public=PUBLIC_4), self.user)
        bundle = self.protocol.get_pre_key_bundle({'user_id': self.user.id})
        self.assertEqual((bundle['identity_key_chain'], bundle['prior_identity_keys']), ([self.entry(4, PUBLIC_4, None)], self.prior(1, 2, 3)))
        bundles = self.protocol.get_pre_key_bundles(make_account('bob'), [self.user.id])
        self.assertEqual(bundles['bundles'][self.user.id]['prior_identity_keys'], self.prior(1, 2, 3))
        fetched = self.protocol.fetch_identity_key_chain({'user_id': self.user.id})
        self.assertEqual((fetched['active_id'], [e['id'] for e in fetched['chain']], fetched['prior_identity_keys']), (4, [4], self.prior(1, 2, 3)))
        # A chained rotation after it continues the chain; the keys before it stay before it.
        self.rotate(5, PUBLIC_2, 4)
        fetched = self.protocol.fetch_identity_key_chain({'user_id': self.user.id})
        self.assertEqual(([e['id'] for e in fetched['chain']], fetched['prior_identity_keys']), ([4, 5], self.prior(1, 2, 3)))
        # Asked for the chain to an old key, the keys it does not reach are the prior ones, the active branch included.
        fetched = self.protocol.fetch_identity_key_chain({'user_id': self.user.id, 'key_id': 2})
        self.assertEqual(([e['id'] for e in fetched['chain']], [k['id'] for k in fetched['prior_identity_keys']]), ([1, 2], [3, 4, 5]))
        # A key the user does not hold: no chain, and every key is before it.
        fetched = self.protocol.fetch_identity_key_chain({'user_id': self.user.id, 'key_id': 9})
        self.assertEqual((fetched['chain'], [k['id'] for k in fetched['prior_identity_keys']]), ([], [1, 2, 3, 4, 5]))
        # Only the three fields: the chain fields of a prior key say nothing a peer can check.
        self.assertEqual(set(fetched['prior_identity_keys'][0]), {'id', 'public', 'timestamp'})

    def test_the_losing_branch_of_a_fork_is_a_prior_key(self):
        self.rotate(6, PUBLIC_4, 2)  # a second device rotates from key 2 while key 3 is active
        fetched = self.protocol.fetch_identity_key_chain({'user_id': self.user.id})
        self.assertEqual(([e['id'] for e in fetched['chain']], fetched['prior_identity_keys']), ([1, 2, 6], self.prior(3)))
        fetched = self.protocol.fetch_identity_key_chain({'user_id': self.user.id, 'key_id': 3})
        self.assertEqual(([e['id'] for e in fetched['chain']], fetched['prior_identity_keys']), ([1, 2, 3], self.prior(6)))

    def test_a_broken_link_or_a_loop_in_stored_data_ends_the_walk(self):
        IdentityKey.objects.filter(user=self.user, key_id=2).update(prev_key_id=9)  # dangling
        self.assertEqual([e['id'] for e in StickProtocol.identity_key_chain(self.user, 3)], [2, 3])
        self.assertEqual([k['id'] for k in StickProtocol.identity_keys_of(self.user, 3)[1]], [1], 'the key the walk could not reach is a prior key')
        IdentityKey.objects.filter(user=self.user, key_id=1).update(prev_key_id=3)
        IdentityKey.objects.filter(user=self.user, key_id=2).update(prev_key_id=1)  # 3 -> 2 -> 1 -> 3
        self.assertEqual([e['id'] for e in StickProtocol.identity_key_chain(self.user, 3)], [1, 2, 3])

    def test_a_user_without_keys_has_an_empty_chain_and_the_bulk_fetch_costs_one_chain_query_per_target(self):
        bare = User.objects.create(username='bare', finished_registration=True)
        self.assertEqual(self.protocol.fetch_identity_key_chain({'user_id': bare.id}),
                         {'user_id': str(bare.id), 'active_id': None, 'chain': [], 'prior_identity_keys': []})
        bob = make_account('bob')
        # Savepoint pair, one lock query, then per target: identity key, signed prekey, prekey, mark used, chain.
        with self.assertNumQueries(2 + 1 + 2 * 5):
            self.protocol.get_pre_key_bundles(bob, [self.user.id, bob.id])


class TestLoginBundleAndIdentityMode(TestCase):

    def test_the_login_bundle_carries_the_chain_fields_and_the_mode(self):
        protocol = StickProtocol(User, Device, Group, session_life_cycle=100, identity_mode='enforce')
        user = make_account('alice')
        protocol.update_active_ik(dict(identity_key(2, public=PUBLIC_2), prev_key_id=1, signature=sig(2)), user)
        result = protocol.verify_password_and_get_keys({'password_hash': PASSWORD, 'device_id': 'd', 'device_name': 'phone'}, user)
        self.assertTrue(result['verify'])
        keys = {key['id']: key for key in result['bundle']['identity_keys']}
        self.assertEqual((keys[1]['prev_key_id'], keys[1]['signature']), (None, None))
        self.assertEqual((keys[2]['prev_key_id'], keys[2]['signature'], keys[2]['active']), (1, sig(2), True))
        self.assertEqual(result['bundle']['identity_mode'], 'enforce')

    def test_the_mode_defaults_to_warn_and_rejects_other_values(self):
        self.assertEqual(StickProtocol(User, Device, Group, session_life_cycle=100).identity_mode, 'warn')
        with self.assertRaises(ValueError):
            StickProtocol(User, Device, Group, session_life_cycle=100, identity_mode='block')
