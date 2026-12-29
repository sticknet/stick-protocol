#   Copyright © 2018-2022 Sticknet.
#
#   This source code is licensed under the GPLv3 license found in the
#   LICENSE file in the root directory of this source tree.

import base64
import binascii
import hashlib
import uuid
from datetime import timedelta

from django.db import transaction
from django.utils import timezone

from .models import IdentityKey, SignedPreKey, PreKey, EncryptionSenderKey, DecryptionSenderKey, PendingKey, Party


#
# @author Omar Basem
#

# Formats of a stored private-key cipher, as the clients produce them (see KEY_BACKUP.md next to this package).
#   v1: base64 of IV(16) ∥ AES-256-CBC with PKCS#7 of the 32-byte private key: 64 bytes. The key is Argon2id over the
#       row's own `salt`. No authentication tag.
#   v2: base64 of 0x02 ∥ parameter set(1) ∥ nonce(12) ∥ AES-256-GCM ciphertext(32) ∥ tag(16): 62 bytes. The key comes
#       from one Argon2id run over the account's backup salt, carried in the `salt` field of every v2 row, with the
#       slot (user, key type, key id) bound in the associated data.
# The server stores both and tells them apart by length and marker; it never holds the password, so it cannot read
# either. A v1 cipher is always exactly 64 bytes and a v2 cipher exactly 62, so the two cannot be confused.
KEY_CIPHER_V1_LENGTH = 64
KEY_CIPHER_V2_LENGTH = 62
KEY_CIPHER_V2_MARKER = 0x02
# Argon2id parameter sets a v2 cipher may name (KEY_BACKUP.md): 0x01 is 64 MiB, 3 passes, 4 lanes; 0x02 is 32 MiB,
# 4 passes, 4 lanes. A cipher naming any other set is not a v2 cipher: no client could derive its key. Adding a set
# means releasing the library first, so the server accepts the new ciphers before any client writes them.
KEY_CIPHER_V2_PARAMETER_SETS = (0x01, 0x02)
KEY_SALT_LENGTH = 32


def _b64(value):
    if not isinstance(value, str):
        return None
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        return None


def key_cipher_format(cipher):
    """
    `(1, None)` for a v1 cipher, `(2, parameter_set)` for a v2 cipher naming a known Argon2id parameter set, and
    `(None, None)` for anything else, including a 62-byte blob with an unknown set.
    """
    raw = _b64(cipher)
    if raw is None:
        return None, None
    if len(raw) == KEY_CIPHER_V1_LENGTH:
        return 1, None
    if len(raw) == KEY_CIPHER_V2_LENGTH and raw[0] == KEY_CIPHER_V2_MARKER and raw[1] in KEY_CIPHER_V2_PARAMETER_SETS:
        return 2, raw[1]
    return None, None


def key_cipher_version(cipher):
    """1 or 2 for a private-key cipher in one of the two formats above, None for anything else."""
    return key_cipher_format(cipher)[0]


def is_key_salt(salt):
    """Whether `salt` is base64 of the 32 bytes both formats use."""
    raw = _b64(salt)
    return raw is not None and len(raw) == KEY_SALT_LENGTH


def key_id_of(value):
    """
    A submitted key id as the server stores it: a non-negative integer, or the string of its decimal digits exactly
    as the server would return it, no leading zeros (the clients send the integer the login bundle gave them).
    Nothing is coerced: a boolean, a float, `"02"` or any other value raises ValueError, because `int()` would
    quietly turn `True`, `1.7` or `"02"` into id 1 or 2, and anything signed or bound to the id as submitted (an
    identity key chain signature, a v2 cipher's associated data) would then name a spelling the server never
    stores.
    """
    if isinstance(value, bool) or not isinstance(value, (int, str)):
        raise ValueError('not a key id: %r' % (value,))
    if isinstance(value, str):
        if not (value.isascii() and value.isdigit()) or str(int(value)) != value:
            raise ValueError('not a key id: %r' % (value,))
        value = int(value)
    if value < 0:
        raise ValueError('not a key id: %r' % (value,))
    return value


def check_key_material(key):
    """
    Raises `InvalidKeyCipher` unless `key['cipher']` is a well-formed cipher of a known backup format and
    `key['salt']` a 32-byte salt. The key writers call this before storing anything, so a row no client could ever
    decrypt is never created; the two re-encryption calls make the same check and answer `wrong_format`.
    """
    if key_cipher_format(key['cipher'])[0] is None or not is_key_salt(key['salt']):
        raise InvalidKeyCipher('cipher or salt is in no known backup format')


class InvalidKeyCipher(ValueError):
    """
    Raised by the key writers (`process_pre_key_bundle`, `process_pre_keys`, `update_active_ik`,
    `update_active_spk`) when an uploaded cipher is in neither backup format (see `key_cipher_format`) or its salt
    is not 32 bytes. Nothing is written. The integrating server's request validation normally refuses such an
    upload first and should accept both formats; this is the library's own guarantee, so a bad-request status is
    the right answer when it does fire.
    """


class InvalidSenderKeyUpload(ValueError):
    """
    Raised by `process_standard_sender_keys` for an object-form entry that cannot be stored as it says: a field
    missing, no user holding the recipient one-time id, `for_user` naming another user than that one-time id, or an
    identity key the recipient does not hold. Nothing of the batch is written. The integrating server should answer
    with a bad-request status.
    """


class InvalidIdentityKeyChain(ValueError):
    """
    Raised by `update_active_ik` when the upload chains the new key wrongly: only one of `prev_key_id` and
    `signature` given, a signature that is not 64 bytes of base64, `prev_key_id` naming a key the user does not
    hold, or the key itself. Nothing is written.
    The integrating server should answer with a bad-request status.
    """


class KeyIdConflict(Exception):
    """
    Raised by `update_active_ik` / `update_active_spk` when the upload repeats a key_id the user already holds but
    carries a different public key. Two devices that generated the same next id independently; the stored key is
    kept, because rows may already reference it, and the integrating server should answer with a conflict status
    so the client picks a fresh id.
    """


class StickProtocol():

    IDENTITY_MODES = ('off', 'warn', 'enforce')

    def __init__(self, UserModel, DeviceModel, GroupModel, session_life_cycle, identity_mode='warn'):
        """
        `identity_mode` is what the clients do when a contact's identity key changes without a valid chain from
        the key they trust: `off` (accept silently, the behaviour before 1.4.0), `warn` (show the change, keep
        sending) or `enforce` (refuse to send until the user accepts). The server does not act on it; it is served
        to the clients in the login bundle so the integrator flips it with a setting and no app release.
        """
        if identity_mode not in self.IDENTITY_MODES:
            raise ValueError('identity_mode must be one of %s' % (self.IDENTITY_MODES,))
        self.User = UserModel
        self.Device = DeviceModel
        self.Group = GroupModel
        self.session_life_cycle = session_life_cycle
        self.identity_mode = identity_mode

    def process_pre_key_bundle(self, data, user):
        """
        A user must upload their PreKeyBundles at registration time. Before uploading their PreKeyBundles, they need to verify
        their phone number, and get their LimitedAccessToken.
        """
        identity_key = data['identity_key']
        signed_pre_key = data['signed_pre_key']
        pre_keys = data['pre_keys']
        for key in (identity_key, signed_pre_key, *pre_keys):
            check_key_material(key)
        IdentityKey.objects.create(key_id=identity_key['id'], public=identity_key['public'],
                                   user=user, cipher=identity_key['cipher'], salt=identity_key['salt'],
                                   timestamp=identity_key['timestamp'], active=True)
        SignedPreKey.objects.create(public=signed_pre_key['public'], signature=signed_pre_key['signature'],
                                    key_id=signed_pre_key['id'], user=user, cipher=signed_pre_key['cipher'],
                                    salt=signed_pre_key['salt'], timestamp=signed_pre_key['timestamp'], active=True)
        for pre_key in pre_keys:
            PreKey.objects.create(public=pre_key['public'], key_id=pre_key['id'], user=user, cipher=pre_key['cipher'],
                                  salt=pre_key['salt'])
        user.password_salt = data['password_salt']
        user.set_password(data['password_hash'])  # This will create a "Double-Hashed" password
        user.one_time_id = data['one_time_id']
        user.local_id = data['local_id']
        user.next_pre_key_id = data['next_pre_key_id']
        user.finished_registration = True
        user.save()
        self.Device.objects.create(user=user, device_id=data['device_id'], name=data['device_name'], chat_id=data['one_time_id'])
        Party.objects.create(user=user)
        Party.objects.create(user=user, individual=True)

    def process_pre_keys(self, data, user):
        """
        A user would need to refill their PreKeys on the server every while whenever it goes below a certain N value.
        This method save pre_keys and updates the next_pre_key_id value
        """
        pre_keys = data['pre_keys']
        for pre_key in pre_keys:
            check_key_material(pre_key)
        for pre_key in pre_keys:
            PreKey.objects.create(public=pre_key['public'], key_id=pre_key['id'], user=user, cipher=pre_key['cipher'],
                                  salt=pre_key['salt'])
        user.next_pre_key_id = data['next_pre_key_id']
        user.save()

    def get_pre_key_bundle(self, data):
        """
        The following get method is used to fetch the PreKeyBundle of user to create a pairwise signal session.

        The PreKey handed out is marked as used and stamped with `used_at`. Whether it is kept or deleted is no
        longer decided by the requester: a used PreKey that a sender key references must survive, because its
        private part is what lets the owner re-establish that sticky session on a new device; a used PreKey that
        nothing references can be pruned by the integrating server after a grace period (see the `used_at` field).
        `is_sticky` is still accepted in `data` for compatibility, but it has no effect.

        The integrating server must decide whether the requesting user is allowed to fetch this user's bundle
        (see `is_authorized_for`) and should meter requests per caller: every call consumes one PreKey.
        """
        user_id = data['user_id']
        with transaction.atomic():
            user = self.User.objects.select_for_update().get(id=user_id)
            identity_key, signed_pre_key, pre_key, chain, prior = self._bundle_keys(user)
        if identity_key is None or signed_pre_key is None:
            raise IdentityKey.DoesNotExist('user %s has no active key material' % user_id)
        PKB = {
            'identity_key': identity_key.public,
            'identity_key_id': identity_key.key_id,
            'identity_key_chain': chain,
            'prior_identity_keys': prior,
            'user_id': user_id,
            'local_id': user.local_id,
            'signed_pre_key': signed_pre_key.public,
            'signed_pre_key_id': signed_pre_key.key_id,
            'signature': signed_pre_key.signature,
            'one_time_id': user.one_time_id,
        }
        if pre_key:
            PKB['pre_key'] = pre_key.public
            PKB['pre_key_id'] = pre_key.key_id
        return PKB

    def _bundle_keys(self, user):
        """
        The user's active identity key, active signed prekey, one unused PreKey (marked used), the identity key
        chain ending at the active key and the user's keys before the chain (`identity_keys_of`). To be called
        with the user's row locked (`select_for_update`) in the caller's transaction: rotations write under that lock, so the identity key, the signed prekey and the chain
        come from one committed state. Read without it, a rotation committing between the reads handed out the old
        identity key with a signed prekey signed by the new one, which a client checking the signature refuses. The
        lock also serialises the PreKey handout, so two concurrent fetches cannot receive the same PreKey. Either
        active key is None when the user has none.
        """
        identity_key = self.active_identity_key(user)
        signed_pre_key = self.active_signed_pre_key(user)
        pre_key, chain, prior = None, [], []
        if identity_key is not None and signed_pre_key is not None:
            pre_key = PreKey.objects.filter(user=user, used=False).first()
            if pre_key:
                self.__mark_pre_key_used(pre_key)
            chain, prior = self.identity_keys_of(user, identity_key.key_id)
        return identity_key, signed_pre_key, pre_key, chain, prior

    @staticmethod
    def identity_key_chain(user, key_id):
        """
        The user's identity keys from the start of the chain to the key `key_id`, oldest first, each as
        `{'id', 'public', 'prev_key_id', 'signature', 'timestamp'}`: every entry but the first is signed by the
        entry before it (IDENTITY_CHAIN.md), and the first has no predecessor, either the registration key or a key
        rotated before chaining existed. Walks `prev_key_id` links backwards from `key_id`; a link to a key the user
        does not hold, or a loop, ends the walk there. Empty when the user does not hold `key_id`.
        """
        return StickProtocol.identity_keys_of(user, key_id)[0]

    @staticmethod
    def identity_keys_of(user, key_id):
        """
        `(chain, prior)`: the chain to `key_id` as `identity_key_chain` gives it, and the user's other identity keys,
        the ones the chain does not reach, each as `{'id', 'public', 'timestamp'}` in key id order. Those are keys
        rotated before chaining existed, older than the chain's start, and the losing branch of a rotation from two
        devices. Sender keys sealed to a peer under them are still on the server, so a peer that meets one inside a
        prekey message asks the chain and finds it here (IDENTITY_CHAIN.md, "Keys before the chain"). One query for
        both.
        """
        keys = {key['key_id']: key for key in IdentityKey.objects.filter(user=user)
                .values('key_id', 'public', 'prev_key_id', 'signature', 'timestamp')}
        chain, seen, current = [], set(), key_id
        while current is not None and current in keys and current not in seen:
            seen.add(current)
            key = keys[current]
            chain.append({'id': key['key_id'], 'public': key['public'], 'prev_key_id': key['prev_key_id'],
                          'signature': key['signature'], 'timestamp': key['timestamp']})
            current = key['prev_key_id']
        chain.reverse()
        prior = [{'id': key['key_id'], 'public': key['public'], 'timestamp': key['timestamp']}
                 for key in sorted(keys.values(), key=lambda key: key['key_id']) if key['key_id'] not in seen]
        return chain, prior

    def fetch_identity_key_chain(self, data):
        """
        The identity key chain of the user `data['user_id']`, for a receiver that meets an identity key it has not
        seen (inside a prekey message, or in a bundle whose active key moved on) and wants to check that the key
        descends from the one it trusts. With `data['key_id']` the chain ends at that key, otherwise at the active
        one. Returns `{'user_id', 'active_id', 'chain', 'prior_identity_keys'}`, with `chain` empty when the user
        holds no such key and `prior_identity_keys` the user's keys the chain does not reach (`identity_keys_of`,
        since 1.4.1), or `{'exists': False}` for an unknown user. The integrating server decides who may ask, as
        for bundles (`is_authorized_for`); nothing here is secret, the keys are public.
        """
        user = self.User.objects.filter(id=data['user_id']).first()
        if user is None:
            return {'exists': False}
        active = self.active_identity_key(user)
        key_id = data.get('key_id')
        if key_id is None:
            key_id = active.key_id if active else None
        else:
            try:
                key_id = key_id_of(key_id)  # a query-string id arrives as text
            except ValueError:
                key_id = None
        chain, prior = self.identity_keys_of(user, key_id) if key_id is not None else ([], [])
        return {'user_id': user.id, 'active_id': active.key_id if active else None, 'chain': chain,
                'prior_identity_keys': prior}

    def get_pre_key_bundles(self, current_user, users_id):
        """
        Similar to the above method, but fetches PreKeyBundles of several users at once. This method allows a user to
        communicate their SenderKey to multiple members of a party at once.

        As with `get_pre_key_bundle`, the integrating server is expected to check `is_authorized_for(current_user, id)`
        for every id before calling this, and to meter the endpoint.
        """
        bundles = {}
        # Make sure the current user is the first in the list. When creating DecryptionSenderKeys client-side to share
        # with other members - there must already be a corresponding EncryptionSenderKey.
        if current_user.id in users_id:
            users_id.remove(current_user.id)
            users_id.insert(0, current_user.id)

        to_be_removed = []
        with transaction.atomic():
            # One transaction for the whole fetch, every target's row locked up front in primary-key order: two
            # concurrent fetches of overlapping targets then take the locks in the same order and cannot deadlock.
            users = {str(user.pk): user for user in
                     self.User.objects.select_for_update().filter(id__in=users_id).order_by('pk')}
            for id in users_id:
                # A user id that does not exist, or has no active key material yet, is left out of the result.
                user = users.get(str(id))
                identity_key, signed_pre_key, pre_key, chain, prior = self._bundle_keys(user) if user else (None, None, None, [], [])
                if user is None or identity_key is None or signed_pre_key is None:
                    to_be_removed.append(id)
                    continue
                PKB = {
                    'identity_key': identity_key.public,
                    'identity_key_id': identity_key.key_id,
                    'identity_key_chain': chain,
                    'prior_identity_keys': prior,
                    'local_id': user.local_id,
                    'user_id': id,
                    'one_time_id': user.one_time_id,
                    'signed_pre_key': signed_pre_key.public,
                    'signed_pre_key_id': signed_pre_key.key_id,
                    'signature': signed_pre_key.signature,
                }
                if pre_key:
                    PKB['pre_key'] = pre_key.public
                    PKB['pre_key_id'] = pre_key.key_id
                bundles[id] = PKB
        for id in to_be_removed:
            users_id.remove(id)
        dict = {'bundles': bundles, 'users_id': users_id}
        return dict

    def get_sender_key(self, data, user):
        """
        This method is used to fetch the SenderKey of a stickySession.
        The body should contain the following fields:
            * stick_id - String
            * member_id - String
            * is_sticky - Boolean (are you fetching the SenderKey of a Sticky session or a standard session)
            * is_invitation - Boolean
        """
        member_id = data['member_id']
        stick_id = data['stick_id']
        is_invitation = False
        if 'is_invitation' in data:
            is_invitation = data['is_invitation']
        try:
            member = self.User.objects.get(id=member_id)
        except self.User.DoesNotExist:
            member = self.User.objects.filter(one_time_id=member_id).first()
            if not member:
                return {'party_exists': False}

        # You need to check whether the user is authorized to fetch that SenderKey
        if user in member.blocked.all():  # A blocked user is not authorized
            return {'authorized': False}
        authorized, party_exists = self.check_stick_id_authorization(user, stick_id, is_invitation)
        if not party_exists:
            return {'party_exists': False}
        if not authorized:  # if NOT authorized, return 401
            return {'authorized': authorized}

        if member_id != user.id:  # Trying to fetch DSK
            sender_key = DecryptionSenderKey.objects.filter(stick_id=stick_id, of_user=member_id,
                                                           for_user=user).first()
        else:  # Trying to fetch ESK
            party_id = stick_id[:36]
            chain_id = stick_id[36:]
            sender_key = EncryptionSenderKey.objects.filter(party_id=party_id, chain_id=chain_id, user=user).first()
        key = None
        pending = False
        if sender_key:  # If the SenderKey exists, we will return it
            if member_id != user.id:
                key = {'key': sender_key.key, 'identity_key_id': sender_key.identity_key.key_id}
            else:
                key = {'id': sender_key.key_id, 'key': sender_key.key, 'step': sender_key.step,
                       'identity_key_id': sender_key.identity_key.key_id}
        # SenderKey does not exist: record a `PendingKey` so the owner is asked to upload their key. Nothing that
        # identifies the owner (such as a phone number) is returned to the requester; the integrating server
        # notifies the owner through its own channel.
        else:
            if not PendingKey.objects.filter(user=user, stick_id=stick_id).exists():
                PendingKey.objects.create(user=user, owner=member, stick_id=stick_id)
                pending = True
        return {'authorized': authorized, 'sender_key': key, 'pending': pending, 'party_exists': party_exists}

    def check_stick_id_authorization(self, user, stick_id, is_invitation=False):
        """
        Decides whether `user` may read the sender keys of the sticky session `stick_id`.

        Returns a tuple `(authorized, party_exists)`. `party_exists` is False when the stick_id names neither a
        group nor a Party, in which case `authorized` is also False.

        A user is authorized when the stick_id belongs to one of their own parties (their profile), to a group they
        are a member of (or invited to, when `is_invitation` is set), or to a Party whose owner is one of their
        connections, whose connections list contains them, or that shares a group with them.
        """
        if is_invitation:  # An invited user is authorized
            group = self.Group.objects.filter(id=stick_id[:36]).first()
            if not group:
                return False, False
            return group in user.invited_groups.all(), True
        # A user is authorized to fetch SenderKeys of their own profile parties (user.party.id)
        if any(stick_id.startswith(str(party_id)) for party_id in user.parties.values_list('id', flat=True)):
            return True, True
        group_id = stick_id[:36]
        group = self.Group.objects.filter(id=group_id).first()
        if group:
            return group in user.groups.all(), True  # A group member is authorized
        party = Party.objects.filter(id=group_id).first()
        if not party:
            return False, False
        if party.user and user in party.user.connections.all():  # A user connected with another user should be authorized
            return True, True
        if user in party.connections.all():  # A user in the connections list of a party should be authorized
            return True, True
        # If a Party and a User have a mutual Group, then that user is authorized
        if party.groups.filter(id__in=user.groups.values_list('id', flat=True)).exists():
            return True, True
        return False, True

    def is_authorized_for(self, user, member_id, stick_id=None):
        """
        Decides whether `user` may fetch key material (a PreKeyBundle) of the user `member_id`.

        PreKeyBundles contain only public keys, but every fetch consumes one of the target's one-time PreKeys, so
        the integrating server should only serve them to users who have a reason to start a session with the target.
        A user blocked by the target is never authorized. Otherwise the fetch is authorized when either holds:

        * `stick_id` is given and both users are participants of that session, by the same rule `get_sender_key`
          applies (`check_stick_id_authorization`). This is the complete rule: a Party can join users who are
          neither connected nor in a common group (two connections of a profile's owner, or the members of
          different groups shared to together), and they distribute sender keys to each other, including in reply
          to a pending-key request. Clients should therefore send the stick_id with a bundle fetch.
        * Without a session: the user themself, a connection, a member of a common group, or a party to a pending
          group invitation (a member uploads a sender key to an invitee, and an invitee may need a member's bundle
          once they join).

        The integrating server is expected to call this before `get_pre_key_bundle` / `get_pre_key_bundles`, and
        to meter those endpoints per caller on top of it.
        """
        return bool(self.is_authorized_for_many(user, [member_id], stick_id))

    def is_authorized_for_many(self, user, member_ids, stick_id=None):
        """
        The bulk form of `is_authorized_for`: the subset of `member_ids` that `user` may fetch key material for, by
        the same rule, in a bounded number of queries (each relation is one query filtered to the targets, plus the
        session's participants among the remaining targets when a `stick_id` is given). Integrating servers should
        use this for multi-target fetches.

        Ids are returned as strings in the database's own form (`str()` of the stored primary key), which is how
        the integrating server should compare them; ids that name no user are dropped.
        """
        def ids(queryset, field='id'):
            return set(map(str, queryset.values_list(field, flat=True)))

        requested = {str(m) for m in member_ids}
        allowed = set()
        me = str(user.id)
        if me in requested:
            allowed.add(me)
            requested.discard(me)
        if not requested:
            return allowed
        # One query resolves the requested ids to the stored form (a UUID column accepts several spellings of the
        # same id, the set arithmetic below needs one) and drops unknown ids.
        targets = ids(self.User.objects.filter(id__in=requested)) - {me}
        if not targets:
            return allowed

        blocked_by = ids(self.User.objects.filter(id__in=targets, blocked=user))
        candidates = targets - blocked_by
        if not candidates:
            return allowed
        allowed |= ids(user.connections.filter(id__in=candidates))
        allowed |= ids(self.User.objects.filter(id__in=candidates, connections=user))
        my_groups = user.groups.values_list('id', flat=True)
        my_invited = user.invited_groups.values_list('id', flat=True)
        allowed |= ids(self.User.objects.filter(id__in=candidates, groups__in=my_groups).distinct())
        allowed |= ids(self.User.objects.filter(id__in=candidates, invited_groups__in=my_groups).distinct())
        allowed |= ids(self.User.objects.filter(id__in=candidates, groups__in=my_invited).distinct())
        remaining = candidates - allowed
        if remaining and isinstance(stick_id, str) and stick_id:
            participants = self.session_member_ids(stick_id, among=remaining | {me})
            if me in participants:
                allowed |= remaining & participants
        return allowed

    def session_member_ids(self, stick_id, among=None):
        """
        The ids (as strings) of every user who is a participant of the session named by `stick_id`, by the rule
        `check_stick_id_authorization` applies to one user: the members of the group, or for a Party its owner, the
        owner's connections, the users on its connections list and the members of its groups. Empty when the
        stick_id names neither a group nor a Party. Invitees are not participants; `check_stick_id_authorization`
        admits them only with `is_invitation`.

        With `among` (a collection of ids) only those users are looked up, so a session with many participants costs
        no more than the ids asked about.
        """
        def ids(queryset):
            if among is not None:
                queryset = queryset.filter(id__in=among)
            return set(map(str, queryset.values_list('id', flat=True)))

        container_id = stick_id[:36]
        group = self.Group.objects.filter(id=container_id).first()
        if group:
            return ids(self.User.objects.filter(groups=group))
        party = Party.objects.filter(id=container_id).first()
        if not party:
            return set()
        members = ids(party.connections.all())
        if party.user_id:
            if among is None or str(party.user_id) in {str(a) for a in among}:
                members.add(str(party.user_id))
            members |= ids(party.user.connections.all())
        members |= ids(self.User.objects.filter(groups__in=party.groups.all()))
        return members

    def update_chain_step(self, user, stick_id, step):
        """
        Records the chain step of the user's own sticky session `stick_id` after an encryption.

        The step only ever moves forward: a value lower than or equal to the stored one is ignored, so a device
        holding stale state cannot rewind the step the user's other devices synchronise to (a rewind would make a
        device re-use a message key, and with it the AES key and IV, for a second plaintext). Values that are not
        integers, negative, or further ahead than one session life cycle from the stored step are rejected.

        Returns True when the stored step was advanced, False otherwise. The integrating server should call this
        from every endpoint that accepts a `chain_step` instead of assigning the field directly. Malformed input
        (a step that is not a whole number, a stick_id that is not a string or has no numeric chain suffix) returns
        False without raising, so request data can be passed in directly.
        """
        if isinstance(step, bool):
            return False
        if isinstance(step, str):
            step = step.strip()
            if not step.isdigit():
                return False
            step = int(step)
        elif not isinstance(step, int):
            return False
        if step < 0:
            return False
        if not isinstance(stick_id, str) or len(stick_id) <= 36 or not stick_id[36:].isdigit():
            return False
        party_id = stick_id[:36]
        chain_id = int(stick_id[36:])
        current = EncryptionSenderKey.objects.filter(party_id=party_id, chain_id=chain_id, user=user).first()
        if current is None or step <= current.step or step - current.step > self.session_life_cycle:
            return False
        updated = EncryptionSenderKey.objects.filter(pk=current.pk, step__lt=step).update(step=step)
        return updated == 1

    def __mark_pre_key_used(self, pre_key):
        pre_key.used = True
        pre_key.used_at = timezone.now()
        pre_key.save(update_fields=['used', 'used_at'])

    def get_standard_sender_keys(self, data, user, group):
        """
        This method is used to fetch the standard session sender keys of a group.
        """
        stick_id = data['stick_id']
        keys_to_fetch = data['keys_to_fetch']
        if group not in user.groups.all():
            return {'authorized': False}
        sender_keys = {}
        identity_key_ids = {}
        for id in keys_to_fetch:
            sender_key = DecryptionSenderKey.objects.filter(stick_id=stick_id, of_one_time_id=id,
                                                           for_one_time_id=user.one_time_id).select_related('identity_key').first()
            key = None
            identity_key_id = None
            if sender_key:
                key = sender_key.key
                identity_key_id = sender_key.identity_key.key_id if sender_key.identity_key_id else None
                sender_key.key = ''
                sender_key.save(update_fields=['key'])
            sender_keys[id] = key
            identity_key_ids[id] = identity_key_id
        # `sender_keys` keeps its shape (one-time id to the key string, or None) for the clients that read only it.
        # `identity_key_ids` names, per one-time id, the recipient's identity key the sender encrypted to, when the
        # uploader said so (1.4.0); None for keys uploaded without it, which the recipient opens with its active key.
        return {'authorized': True, 'sender_keys': sender_keys, 'identity_key_ids': identity_key_ids}

    def get_stick_id(self, data, user):
        groups_ids = data['groups_ids']
        connections_ids = data['connections_ids']
        is_sticky = data['is_sticky']
        is_profile = False
        if 'is_profile' in data:
            is_profile = data['is_profile']
        if not is_profile and 'party_id' not in data:
            if len(groups_ids) == 1 and len(connections_ids) == 0:  # Sharing with a single group
                if is_sticky:  # Using sticky session
                    members_ids = self.Group.objects.get(id=groups_ids[0]).get_members_ids()
                    party_id = groups_ids[0]
                else:  # Using standard session
                    members_ids = self.Group.objects.get(id=groups_ids[0]).get_members_otids()
                    party_id = data['stick_id']
            else:  # Sharing with a collection of groups and/or users
                if len(connections_ids) > 0 and user.id not in connections_ids:
                    connections_ids.append(user.id)
                groups_ids.sort()
                connections_ids.sort()
                ids = ''.join(groups_ids + connections_ids)
                h = hashlib.sha256()
                h.update(ids.encode())
                party_hash = h.hexdigest() # party_hash is used for faster DB querying
                party = Party.objects.filter(party_hash=party_hash).first()
                if party == None:  # Create a new Party object if does not exist
                    party = Party.objects.create(party_hash=party_hash)
                    party.groups.set(groups_ids)
                    party.connections.set(connections_ids)
                members_ids = self.__create_targets(user, groups_ids, connections_ids)
                party_id = party.id
        elif 'party_id' in data:
            members_ids = [user.id]
            if data['type'] != 'group':
                party = Party.objects.get(id=data['party_id'])
                if party.user:
                    members_ids += party.user.get_connections_ids()
                    if party.user.id != user.id:
                        members_ids.append(party.user.id)
                elif data['type'] != 'individual':
                    members_ids = self.__create_targets(user, groups_ids, connections_ids)
            party_id = data['party_id']
        else:  # Sharing to the current_user's party (current_users' profile)
            members_ids = connections_ids
            is_individual = data['type'] == 'individual'
            party_id = Party.objects.get(user=user, individual=is_individual).id
        dict = {}
        bundles_to_fetch = []
        response_dict = {}

        # Find the right stick_id
        chain_id = 0
        sender_keys = EncryptionSenderKey.objects.filter(party_id=party_id, user=user).order_by('-chain_id')
        if len(sender_keys) > 0:
            active_sender_key = sender_keys[0]
            if not is_sticky:  # A standard session is valid
                dict[user.id] = {'exists': True}
            elif active_sender_key.step < self.session_life_cycle:  # Check whether is sticky session has not expired
                chain_id = active_sender_key.chain_id
                dict[user.id] = {'exists': True}
                response_dict['step'] = active_sender_key.step
            else:  # Sticky session has expired, increment chain_id by 1
                chain_id = active_sender_key.chain_id + 1
                dict[user.id] = {'exists': False}
                if user.id not in members_ids:
                    bundles_to_fetch.append(user.id)
        else:
            dict[user.id] = {'exists': False}
        stick_id = str(party_id) + str(chain_id)

        if not is_sticky:
            stick_id = party_id

        for member_id in members_ids:  # loop of the target users and check if they have their SenderKey
            if is_sticky:
                if user.id != member_id:
                    sender_key = DecryptionSenderKey.objects.filter(stick_id=stick_id, of_user=user,
                                                                   for_user=member_id).first()
                else:
                    sender_key = EncryptionSenderKey.objects.filter(party_id=party_id, chain_id=chain_id,
                                                                   user=user).first()
            else:
                sender_key = DecryptionSenderKey.objects.filter(stick_id=stick_id, of_one_time_id=user.one_time_id,
                                                               for_one_time_id=member_id).first()
            if sender_key:
                response = {'exists': True}
            else:
                response = {'exists': False}
                bundles_to_fetch.append(member_id)
            dict[member_id] = response
        response_dict['stick_id'] = stick_id
        response_dict['party_id'] = party_id
        response_dict['members'] = dict
        if user.id in bundles_to_fetch:
            bundles_to_fetch.remove(user.id)
            bundles_to_fetch.insert(0, user.id)
        response_dict['bundles_to_fetch'] = bundles_to_fetch
        return response_dict

    def __create_targets(self, user, groups_ids, connections_ids):
        members_ids = []
        for group_id in groups_ids:
            group = self.Group.objects.get(id=group_id)
            for member_id in group.get_members_ids():
                if not member_id in members_ids:
                    members_ids.append(member_id)
        for connection_id in connections_ids:
            if not connection_id in members_ids:
                members_ids.append(connection_id)
        if user.id not in members_ids:
            members_ids.append(user.id)
        return members_ids

    def get_active_stick_id(self, data, current_user):
        """
        This method gets the active sticky session stick_id associated with a particular party_id that already exists, and
        its current step.
        """
        party_id = data['party_id']
        active_sender_key = EncryptionSenderKey.objects.filter(party_id=party_id, user=current_user).order_by('-chain_id').first()
        if active_sender_key is None:
            # The user has no sticky session for this party. Reported, not raised: the integrating server answers
            # with a not-found status and the client creates the session first.
            return {'exists': False}
        response_dict = {'exists': True}
        if active_sender_key.step < self.session_life_cycle:
            chain_id = active_sender_key.chain_id
            response_dict['step'] = active_sender_key.step
        else:
            chain_id = active_sender_key.chain_id + 1
        response_dict['stick_id'] = str(party_id) + str(chain_id)
        return response_dict

    def process_sender_key(self, data, user):
        """
        This method is used to save a SenderKey of a sticky session for a user. Typically used when a user
        receives a `PendingKey` request.
        """
        # `pre_key_id` is absent when the bundle came from an exhausted PreKey pool (the session was built without
        # a one-time PreKey). The PreKey row may also be gone (pruned, because more than the grace period passed
        # between the fetch of the bundle and this upload). Either way the sender key is stored without the link.
        # The recipient's current device holds the PreKey's private part and decrypts the key as usual; a device
        # restored later from the backup lacks that PreKey and cannot, which is the same position it was in before
        # 1.3.0 for every sender key.
        pre_key = PreKey.objects.filter(key_id=data.get('pre_key_id'), user__id=data['for_user']).first()
        for_user = self.User.objects.get(id=data['for_user'])
        identity_key = IdentityKey.objects.get(key_id=data['identity_key_id'], user__id=data['for_user'])
        decrypting_sender_key = DecryptionSenderKey.objects.create(key=data['key'],
                                                                 stick_id=data['stick_id'], of_user=user, for_user=for_user,
                                                                 pre_key=pre_key, identity_key=identity_key)
        decrypting_sender_key.save()

    def process_sender_keys(self, data, user):
        """
        This method is used to save SenderKeys of multiple users at once. Before making an upload, and after
        the user has made a request to get the UploadedSenderKeys, and now knows which users does not have SenderKeys for
        a particular sticky session, the user can upload those SenderKeys through this method.
        """
        users_id = data['users_id']
        keys = data['keys']
        for id in users_id:
            sender_key = keys[id]
            pre_key = PreKey.objects.filter(key_id=sender_key.get('pre_key_id'), user__id=id).first()
            identity_key = IdentityKey.objects.get(key_id=sender_key['identity_key_id'], user__id=id)
            if id != user.id:  # Other user? Create a DSK
                for_user = self.User.objects.get(id=sender_key['for_user'])
                DecryptionSenderKey.objects.create(key=sender_key['key'],
                                                   stick_id=sender_key['stick_id'], of_user=user,
                                                   pre_key=pre_key, identity_key=identity_key, for_user=for_user)
            else:  # Current user? Create an ESK
                party_id = sender_key['stick_id'][:36]
                chain_id = sender_key['stick_id'][36:]
                EncryptionSenderKey.objects.create(key_id=sender_key['id'], pre_key=pre_key, identity_key=identity_key,
                                                   party_id=party_id, chain_id=chain_id,
                                                   user=user, key=sender_key['key'])

    def process_standard_sender_keys(self, data, user):
        """
        Uploads the sender keys of a standard session: `stick_id` and `keys_to_upload`, an object keyed by the
        recipient's one-time id.

        Each value is either the encrypted sender key as a string (every client before 1.4.0), or an object
        `{'key': ..., 'identity_key_id': <int>}` naming the recipient's identity key the pairwise session was built
        against, the same id the sticky-session upload for that member carries. The key may instead be named by its
        public part, `'identity_key_public': <base64>`, which is what the sender's session record holds for a
        session built some time ago (the sticky flow processes a fresh bundle before every upload, the standard
        flow reuses the session it has). A recipient that has rotated its identity key since the sender built the
        session needs the id to open the message with the right private key; `get_standard_sender_keys` returns it.

        The recipient is the user whose current one-time id is the entry's key, and the identity key must be one of
        that user's; an optional `'for_user'` must name the same user. Anything else in an object-form entry is
        `InvalidSenderKeyUpload` and nothing of the batch is stored: a sender key filed under one account's one-time
        id with another account's identity key would only make the recipient fail to open it. No PreKey is linked:
        the standard and the sticky sender key of one member share a pairwise session and therefore the PreKey, and
        the sticky key holds its one-to-one link.
        """
        stick_id = data['stick_id']
        keys_to_upload = data['keys_to_upload']
        rows = []
        for one_time_id, sender_key in keys_to_upload.items():
            if isinstance(sender_key, dict):
                rows.append((one_time_id, sender_key.get('key'), self._recipient_identity_key(one_time_id, sender_key)))
            else:
                rows.append((one_time_id, sender_key, None))
        with transaction.atomic():
            for one_time_id, key, identity_key in rows:
                DecryptionSenderKey.objects.create(key=key, stick_id=stick_id, of_user=user, identity_key=identity_key,
                                                   for_one_time_id=one_time_id, of_one_time_id=user.one_time_id)

    def _recipient_identity_key(self, one_time_id, entry):
        """The IdentityKey row an object-form standard sender key entry names, or `InvalidSenderKeyUpload`."""
        if not isinstance(entry.get('key'), str) or not entry['key']:
            raise InvalidSenderKeyUpload('%s: key missing' % one_time_id)
        recipient = self.User.objects.filter(one_time_id=one_time_id).first()
        if recipient is None:
            raise InvalidSenderKeyUpload('%s: no user holds this one-time id' % one_time_id)
        if 'for_user' in entry and str(entry['for_user']) != str(recipient.id):
            raise InvalidSenderKeyUpload('%s: for_user names another user' % one_time_id)
        lookup = {}
        if 'identity_key_id' in entry:
            lookup['key_id'] = entry['identity_key_id']
        if 'identity_key_public' in entry:
            lookup['public'] = entry['identity_key_public']
        if not lookup:
            raise InvalidSenderKeyUpload('%s: identity_key_id or identity_key_public missing' % one_time_id)
        try:
            return IdentityKey.objects.get(user=recipient, **lookup)
        except (IdentityKey.DoesNotExist, ValueError, TypeError):
            raise InvalidSenderKeyUpload('%s: not an identity key of the recipient' % one_time_id)

    def update_active_spk(self, data, user):
        """
        Makes the uploaded signed prekey the user's active one. Runs in one transaction holding the user's row lock,
        so rotations of one user are serialised: every active key is deactivated first, then the new one is written,
        and there is never a moment with two active keys or none.

        An upload that repeats an existing key_id with the same public key is a client retry: the stored row is kept
        as it is (a retry that arrives after a newer key was installed does not reinstate the old one). A repeated
        key_id with a different public key raises `KeyIdConflict`.
        """
        check_key_material(data)
        with transaction.atomic():
            self._lock_user(user)
            self._rotate(SignedPreKey, user, data, self.SIGNED_PRE_KEY_FIELDS)

    IDENTITY_KEY_FIELDS = ('public', 'cipher', 'salt', 'timestamp')
    SIGNED_PRE_KEY_FIELDS = ('public', 'signature', 'cipher', 'salt', 'timestamp')

    def update_active_ik(self, data, user):
        """
        Makes the uploaded identity key the user's active one; same guarantees as `update_active_spk`.

        Since 1.4.0 the upload may chain the new key to the one it replaces with `prev_key_id` and `signature`
        (IDENTITY_CHAIN.md): both or neither, the previous key must be another identity key of the user, else
        `InvalidIdentityKeyChain`. The fields are stored on a new key as given and never changed afterwards (a
        retry of a known key keeps what was stored); the server cannot verify the signature, the clients do.

        Since 1.4.0 the upload may embed `signed_pre_key`, a signed prekey in the shape `update_active_spk` takes,
        signed by the new identity key. Both are activated in one transaction under the user's row lock, so there is
        never a moment where the active signed prekey is signed by a retired identity key, which a rotation in two
        requests allowed (a bundle fetched between them paired the new identity key with a signed prekey it had not
        signed, and a client checking the signature refused the bundle). A `KeyIdConflict` or bad key material on
        either key rolls the whole upload back, and after a successful upload the active signed prekey is the
        embedded one, with the embedded signature.

        When the identity key is new (or re-activated), the embedded signed prekey becomes active whatever its
        history: a fresh key is created; a key the server already holds under that id with the same public part is
        re-signed, that is, its signature, cipher, salt and timestamp are replaced with the embedded ones, which is
        how a client keeps its signed prekey pair across an identity key rotation; a different public part under a
        known id is a `KeyIdConflict`. When the identity key upload is a retry of the key already active, the
        signed prekey follows the ordinary retry rules of `update_active_spk`. When the identity key was superseded
        by a later rotation, the embedded signed prekey is left alone, since activating it would pair the newer
        identity key with a signed prekey it did not sign. The server does not verify the signature (it has no
        XEdDSA implementation); the clients do, against the identity key in the bundle.
        """
        signed_pre_key = data.get('signed_pre_key')
        check_key_material(data)
        if signed_pre_key is not None:
            check_key_material(signed_pre_key)
        chain = self._chain_fields(data)
        with transaction.atomic():
            self._lock_user(user)
            if chain['prev_key_id'] is not None and not IdentityKey.objects.filter(user=user, key_id=chain['prev_key_id']).exists():
                raise InvalidIdentityKeyChain('prev_key_id %r is not an identity key of user %s' % (chain['prev_key_id'], user.pk))
            outcome = self._rotate(IdentityKey, user, data, self.IDENTITY_KEY_FIELDS, extra=chain)
            if signed_pre_key is not None:
                if outcome in ('created', 'reactivated'):
                    self._rotate(SignedPreKey, user, signed_pre_key, self.SIGNED_PRE_KEY_FIELDS, resign=True)
                elif outcome == 'active':
                    self._rotate(SignedPreKey, user, signed_pre_key, self.SIGNED_PRE_KEY_FIELDS)

    @staticmethod
    def _chain_fields(data):
        """The chain columns of an identity key upload, `{'prev_key_id': int | None, 'signature': str | None}`."""
        prev_key_id, signature = data.get('prev_key_id'), data.get('signature')
        if (prev_key_id is None) != (signature is None):
            raise InvalidIdentityKeyChain('prev_key_id and signature go together')
        if prev_key_id is None:
            return {'prev_key_id': None, 'signature': None}
        try:
            prev_key_id, key_id = key_id_of(prev_key_id), key_id_of(data['id'])
        except (KeyError, ValueError):
            raise InvalidIdentityKeyChain('prev_key_id and id must be key ids')
        if prev_key_id == key_id:
            raise InvalidIdentityKeyChain('a key cannot be its own predecessor')
        raw = _b64(signature)
        if raw is None or len(raw) != 64:
            raise InvalidIdentityKeyChain('signature must be base64 of 64 bytes')
        return {'prev_key_id': prev_key_id, 'signature': signature}

    @staticmethod
    def _lock_user(user, refresh=()):
        """
        Takes the user's row lock for the rest of the current transaction (a no-op on databases without one).
        `refresh` names fields to reload onto `user` from the locked row, for a check that must see what the lock
        waited for: a password change that committed after the caller loaded `user` is only visible this way.
        """
        row = type(user)._default_manager.select_for_update().filter(pk=user.pk).values_list('pk', *refresh).first()
        if row is not None:
            for name, value in zip(refresh, row[1:]):
                setattr(user, name, value)

    @staticmethod
    def _rotate(model, user, data, fields, resign=False, extra=None):
        """
        Activates one key under the caller's transaction and user lock; `data['id']` must be a key id as `key_id_of`
        takes it, else ValueError. Returns `'created'`, `'reactivated'`
        (the same key was known but inactive, with no later rotation), `'active'` (a retry of the key in place) or
        `'superseded'` (a retry that arrived after a later rotation; nothing changes). With `resign`, a key known
        under that id with the same public part takes the uploaded signature, cipher, salt and timestamp and
        becomes active whatever its history (`'resigned'`); only an identity key rotation asks for that. `extra`
        are further column values written only when the key is created.
        """
        values = {field: data[field] for field in fields}
        key_id = key_id_of(data['id'])  # the stored integer; a string is accepted only in its canonical spelling
        existing = model.objects.filter(user=user, key_id=key_id).order_by('-id').first()
        if existing:
            if existing.public != data['public']:
                raise KeyIdConflict('%s %s of user %s already exists with another public key'
                                    % (model.__name__, key_id, user.pk))
            if resign:
                model.objects.filter(user=user, active=True).exclude(pk=existing.pk).update(active=False)
                for field, value in values.items():
                    setattr(existing, field, value)
                existing.active = True
                existing.save(update_fields=list(values) + ['active'])
                return 'resigned'
            if existing.active:
                return 'active'
            if model.objects.filter(user=user, active=True, id__gt=existing.id).exists():
                return 'superseded'
            model.objects.filter(user=user, active=True).update(active=False)
            existing.active = True
            existing.save(update_fields=['active'])
            return 'reactivated'
        model.objects.filter(user=user, active=True).update(active=False)
        model.objects.create(user=user, key_id=key_id, active=True, **values, **(extra or {}))
        return 'created'

    @staticmethod
    def active_identity_key(user):
        """
        The user's active identity key, or None. Should more than one be marked active (a rotation interrupted
        before 1.3.1 could leave that), the newest keeps the flag and the others lose it, so callers never meet
        MultipleObjectsReturned.
        """
        return StickProtocol._single_active(IdentityKey, user)

    @staticmethod
    def active_signed_pre_key(user):
        """The user's active signed prekey, or None; heals duplicates like `active_identity_key`."""
        return StickProtocol._single_active(SignedPreKey, user)

    @staticmethod
    def _single_active(model, user):
        active = list(model.objects.filter(user=user, active=True).order_by('-id'))
        if len(active) > 1:
            # Heal under the same lock rotations take, re-reading so a rotation that just finished is not undone.
            with transaction.atomic():
                StickProtocol._lock_user(user)
                active = list(model.objects.filter(user=user, active=True).order_by('-id'))
                if len(active) > 1:
                    model.objects.filter(id__in=[key.id for key in active[1:]]).update(active=False)
        return active[0] if active else None

    @staticmethod
    def prune_pre_keys(older_than_days=7, apply=False, now=None):
        """
        Deletes used PreKeys that nothing references and that were used more than `older_than_days` ago.

        Since 1.3.0 a fetched PreKey is marked used and stamped with `used_at` instead of being deleted, because a
        PreKey that wrapped a sender key must survive: its private part is what lets the owner re-establish that
        sticky session on a new device. Such a PreKey is referenced by an EncryptionSenderKey or a
        DecryptionSenderKey and is never deleted here. A used PreKey that no sender key references was consumed by
        a standard session and is only taking up space once the session is established; the grace period covers
        the window between the fetch and the upload of the sender key.

        PreKeys marked used before 1.3.0 carry no `used_at`; the first applying run stamps them with the current
        time, so they age from then. With `apply` False nothing is written and the counts describe what a run
        would do. Returns `{'stamped': n, 'candidates': n, 'deleted': n}`. A negative grace period is refused
        (ValueError): it would make every used PreKey, the freshly stamped ones included, prunable at once.

        Deletion happens in batches, each locking its PreKey rows and checking again that nothing references them,
        so a sender key uploaded while the run is in progress is either stored against a PreKey the run then
        leaves alone, or waits for the lock and fails its foreign key, which the client retries like any failed
        upload; it is never cascaded away with the PreKey.
        """
        if older_than_days < 0:
            raise ValueError('older_than_days must not be negative')
        now = now or timezone.now()
        unstamped = PreKey.objects.filter(used=True, used_at__isnull=True)
        candidates = PreKey.objects.filter(used=True, used_at__lt=now - timedelta(days=older_than_days),
                                           esk_pk__isnull=True, dsk_pk__isnull=True)
        if not apply:
            return {'stamped': unstamped.count(), 'candidates': candidates.count(), 'deleted': 0}
        stamped = unstamped.update(used_at=now)
        candidate_ids = list(candidates.values_list('id', flat=True))
        deleted = 0
        batch = 500
        for start in range(0, len(candidate_ids), batch):
            with transaction.atomic():
                locked = list(PreKey.objects.select_for_update().filter(id__in=candidate_ids[start:start + batch])
                              .values_list('id', flat=True))
                count, _ = PreKey.objects.filter(id__in=locked, esk_pk__isnull=True, dsk_pk__isnull=True).delete()
                deleted += count
        return {'stamped': stamped, 'candidates': len(candidate_ids), 'deleted': deleted}

    def verify_password_and_get_keys(self, data, user):
        """
        This Login method should be called after the user have verified their phone number and got their LimitedAccessToken.
        As a 2FA mechanism, the user need to provide their password (initial password hash). If the password is correct,
        return to the user their keys:
            * Identity Keys
            * Signed Pre Keys
            * Pre Keys
            * Encrypting Sender Keys
        On the client-side, the password will be used to decrypt the private keys of the IdentityKey, SignedPreKey
        and PreKeys (using a secret key derived from the password through Argon2).
        The user will be able to re-establish their pairwise signal sessions. After that, the user can decrypt their ESKs
        as well as any of the DSKs the was sent to them, which they can fetch again from the server as needed.

        This library has no request context, so it cannot limit attempts. The integrating server must count failed
        password checks per user and block further attempts for a period once a threshold is reached, on this
        endpoint and on every other endpoint that calls `check_password`.
        """
        if user.check_password(data['password_hash']):  # This will create a "double-hash" and verify it
            signed_pre_keys_list = SignedPreKey.objects.filter(user=user)
            identity_keys_list = IdentityKey.objects.filter(user=user)
            pre_keys_list = PreKey.objects.filter(user=user).order_by('-dt_timestamp')
            sender_keys_list = EncryptionSenderKey.objects.filter(user=user)
            bundle = {'local_id': user.local_id}
            identity_keys = []
            for ik in identity_keys_list:
                key = {'id': ik.key_id, 'public': ik.public, 'cipher': ik.cipher, 'salt': ik.salt, 'active': ik.active,
                       'timestamp': ik.timestamp, 'prev_key_id': ik.prev_key_id, 'signature': ik.signature}
                identity_keys.append(key)
            bundle['identity_keys'] = identity_keys
            bundle['identity_mode'] = self.identity_mode
            signed_pre_keys = []
            for spk in signed_pre_keys_list:
                key = {'id': spk.key_id, 'public': spk.public, 'cipher': spk.cipher, 'salt': spk.salt,
                       'signature': spk.signature, 'active': spk.active, 'timestamp': spk.timestamp}
                signed_pre_keys.append(key)
            bundle['signed_pre_keys'] = signed_pre_keys
            pre_keys = []
            for pre_key in pre_keys_list:
                key = {'id': pre_key.key_id, 'public': pre_key.public, 'cipher': pre_key.cipher, 'salt': pre_key.salt,
                       'used': pre_key.used}
                pre_keys.append(key)
            bundle['pre_keys'] = pre_keys
            sender_keys = []
            for sender_key in sender_keys_list:
                stick_id = sender_key.party_id + str(sender_key.chain_id)
                # pre_key is None when the PreKey row was pruned before the sender key was uploaded; the client
                # then cannot re-establish this session and starts a new chain, which is the documented outcome.
                key = {'id': sender_key.key_id, 'key': sender_key.key, 'stick_id': stick_id, 'step': sender_key.step,
                       'identity_key_id': sender_key.identity_key.key_id,
                       'pre_key_id': sender_key.pre_key.key_id if sender_key.pre_key_id else None}
                sender_keys.append(key)
            bundle['sender_keys'] = sender_keys
            user.save()
            device = self.Device.objects.filter(user=user, device_id=data['device_id']).first()
            if not device:
                device = self.Device.objects.create(user=user, device_id=data['device_id'], name=data['device_name'], chat_id=uuid.uuid4())
            else:
                device.chat_id = uuid.uuid4()
                device.save(update_fields=['chat_id'])
            bundle['one_time_id'] = device.chat_id
            return {'bundle': bundle, 'verify': True}
        else:
            return {'verify': False}

    KEY_GROUPS = (('pre_keys', PreKey), ('signed_pre_keys', SignedPreKey), ('identity_keys', IdentityKey))

    def process_reencrypted_keys(self, data, user):
        """
        A method to process reencrypted keys for when changing the user's password.

        The submission must cover every stored key of the user: every PreKey, SignedPreKey and IdentityKey id the
        server holds must appear in `data` with a cipher under the new password. Otherwise the change is refused
        and nothing is written, because a key left under the old password cannot be decrypted at the next login,
        which fails as a whole. Keys can be missing from a device's local store when another device of the same
        account generated them after this device logged in (a PreKey refill, a SignedPreKey or IdentityKey
        refresh), so clients should re-encrypt the full set the server returns, not what they hold locally.
        Submitted ids the server does not hold are ignored.

        The current password is checked under the user's row lock, against the password hash the row holds at that
        moment rather than the one the caller's `user` instance was loaded with, so a password change that committed
        meanwhile makes this attempt fail instead of storing ciphers under a password the account no longer has.
        All writes happen in the same transaction. The integrating server must not write anything else that depends
        on the new password (for example re-encrypted application data) before this method has returned success,
        and should run the whole password change in the same transaction. Failed checks count towards the same
        attempt limit as `verify_password_and_get_keys`.

        The ciphers may be in either format, all in the same one: a client on backup format v2 re-encrypts under
        the new password in v2 with a fresh backup salt in every row, an older client in v1. Each cipher must be a
        well-formed cipher of its format and each salt 32 bytes; nothing else is ever stored. The completeness
        check and the writes happen under the user's row lock, so a key another device uploads meanwhile is either
        covered or makes the change fail, never left behind.

        Returns `{'success': True}` or `{'success': False, 'reason': <'wrong_password' | 'incomplete' |
        'wrong_format' | 'salt_mismatch'>}`; the last two as in `upgrade_key_ciphers`.
        """
        submitted, reason = self._submitted_key_ciphers(data)
        if reason:
            return {'success': False, 'reason': reason}
        with transaction.atomic():
            self._lock_user(user, refresh=('password',))
            if not user.check_password(data['current_pass']):
                return {'success': False, 'reason': 'wrong_password'}
            reason = self._write_key_ciphers(user, submitted)
            if reason:
                return {'success': False, 'reason': reason}
            user.password_salt = data['new_salt']
            user.set_password(data['new_pass'])
            user.save(update_fields=['password', 'password_salt'])
        return {'success': True}

    def upgrade_key_ciphers(self, data, user):
        """
        Moves every stored private key of the user to backup format v2 under the current password.

        A client that logs in and finds rows in format v1 derives the account's backup key, re-encrypts the full
        set the login returned and submits it here: `current_pass` (the login password hash) and `pre_keys`,
        `signed_pre_keys`, `identity_keys`, each entry with `id`, `cipher` and `salt`. Every cipher must be v2 and
        every entry must carry the same 32-byte salt, the account's backup salt. The password, its hash and its
        salt are untouched, and no device is logged out; this is not a password change.

        Like `process_reencrypted_keys`, the submission must cover every stored key, the current password is checked
        under the user's row lock against the hash the row holds then (a password change that committed meanwhile
        makes the upgrade fail rather than store ciphers under the old password), and everything is written in that
        transaction or nothing is. A second device upgrading concurrently simply writes a complete set of its own;
        the last one wins, and each row stays decryptable on its own because it carries its salt.

        Returns `{'success': True}` or `{'success': False, 'reason': <'wrong_password' | 'incomplete' |
        'wrong_format' | 'salt_mismatch'>}`. `wrong_format` is a cipher that is not v2 or that names an unknown
        Argon2id parameter set, a submission naming more than one parameter set, a salt that is not 32 bytes, or a
        key id listed twice in one group; `salt_mismatch` is more than one salt in a v2 submission. The shape of the
        submission is checked before the lock is taken and before the password, since it says nothing about the
        password; `incomplete` for a missing key is decided under the lock.
        """
        submitted, reason = self._submitted_key_ciphers(data, require_version=2)
        if reason:
            return {'success': False, 'reason': reason}
        with transaction.atomic():
            self._lock_user(user, refresh=('password',))
            if not user.check_password(data['current_pass']):
                return {'success': False, 'reason': 'wrong_password'}
            reason = self._write_key_ciphers(user, submitted)
        if reason:
            return {'success': False, 'reason': reason}
        return {'success': True}

    @classmethod
    def _submitted_key_ciphers(cls, data, require_version=None):
        """
        Indexes the submitted ciphers by model and key id without touching the database. Returns
        `(submitted, None)` or `(None, reason)`.

        Every cipher must be a well-formed v1 or v2 cipher and every salt a 32-byte salt, all ciphers in one
        format (`require_version` names which, when it matters); a v2 submission must name one Argon2id parameter
        set and carry one salt, the account's backup salt; a key id may appear once per group. `wrong_format` for
        any of these, except more than one salt, which is `salt_mismatch`. An entry without a usable id (an integer
        or its decimal string, see `key_id_of`), cipher or salt is `incomplete`.
        """
        submitted = {}
        versions, parameter_sets, salts = set(), set(), set()
        for name, model in cls.KEY_GROUPS:
            by_id = {}
            for key in data.get(name, None) or []:
                try:
                    key_id, cipher, salt = key_id_of(key['id']), key['cipher'], key['salt']
                except (KeyError, TypeError, ValueError):
                    return None, 'incomplete'
                version, parameter_set = key_cipher_format(cipher)
                if version is None or not is_key_salt(salt) or key_id in by_id:
                    return None, 'wrong_format'
                versions.add(version)
                parameter_sets.add(parameter_set)
                salts.add(salt)
                by_id[key_id] = {'cipher': cipher, 'salt': salt}
            submitted[model] = by_id
        if len(versions) > 1 or (require_version is not None and versions - {require_version}):
            return None, 'wrong_format'
        if versions == {2}:
            if len(parameter_sets) > 1:
                return None, 'wrong_format'
            if len(salts) > 1:
                return None, 'salt_mismatch'
        return submitted, None

    @classmethod
    def _write_key_ciphers(cls, user, submitted):
        """
        To be called under the user's row lock. Refuses, writing nothing, unless every key the user has stored at
        this moment is in `submitted`; then replaces cipher and salt of every row. Submitted ids the user does not
        hold are ignored. Returns None or a reason.

        Rows are written with queryset updates rather than saved: the retention job deletes used PreKeys under
        their own row locks without taking the user's, so a row read here can be gone by the time it is written,
        and a save with `update_fields` on a vanished row raises. An update touching no row is the right outcome,
        a pruned PreKey needs no cipher.
        """
        rows = {model: list(model.objects.filter(user=user).values_list('pk', 'key_id')) for _, model in cls.KEY_GROUPS}
        for model, records in rows.items():
            if any(key_id not in submitted[model] for _, key_id in records):
                return 'incomplete'
        for model, records in rows.items():
            for pk, key_id in records:
                key = submitted[model][key_id]
                model.objects.filter(pk=pk).update(cipher=key['cipher'], salt=key['salt'])
        return None

    @classmethod
    def key_cipher_report(cls):
        """
        How many stored private-key ciphers are in each format, per key type, and how many accounts still hold a
        v1 row. The signal for retiring the v1 reader on the clients: `{'pre_keys': {1: n, 2: n, None: n}, ...,
        'accounts_with_v1': n}`. `None` counts rows in neither format, which should not exist.
        """
        report = {}
        accounts_with_v1 = set()
        for name, model in cls.KEY_GROUPS:
            counts = {1: 0, 2: 0, None: 0}
            for user_id, cipher in model.objects.values_list('user_id', 'cipher').iterator(chunk_size=2000):
                version = key_cipher_version(cipher)
                counts[version] += 1
                if version == 1:
                    accounts_with_v1.add(user_id)
            report[name] = counts
        report['accounts_with_v1'] = len(accounts_with_v1)
        return report
