/*
 *  Copyright © 2018-2022 Sticknet.
 *
 *  This source code is licensed under the GPLv3 license found in the
 *  LICENSE file in the root directory of this source tree.
 */

package com.stiiick.stickprotocol.store;

import android.content.Context;
import com.stiiick.stickprotocol.util.Log;

import com.stiiick.stickprotocol.database.IdentityKeyRecord;
import com.stiiick.stickprotocol.util.IdentityKeyUtil;
import com.stiiick.stickprotocol.util.Preferences;
import com.stiiick.stickprotocol.recipient.Recipient;
import com.stiiick.stickprotocol.recipient.RecipientId;
import com.stiiick.stickprotocol.util.SessionUtil;
import com.stiiick.stickprotocol.database.IdentityDatabase;
import com.stiiick.stickprotocol.database.IdentityDatabase.VerifiedStatus;
import com.stiiick.stickprotocol.database.DatabaseFactory;

import org.whispersystems.libsignal.IdentityKey;
import org.whispersystems.libsignal.IdentityKeyPair;
import org.whispersystems.libsignal.SignalProtocolAddress;
import org.whispersystems.libsignal.state.IdentityKeyStore;
import org.whispersystems.libsignal.state.SignedPreKeyRecord;
import org.whispersystems.libsignal.util.guava.Optional;

import java.util.List;
import java.util.concurrent.TimeUnit;

public class MyIdentityKeyStore implements IdentityKeyStore {

    private static final int TIMESTAMP_THRESHOLD_SECONDS = 5;


    private static final Object LOCK = new Object();
    private final Context context;
    /** When set, the identity key this store serves instead of the active one; see {@link #getIdentityKeyPair()}. */
    private final Integer identityKeyId;

    public MyIdentityKeyStore(Context context) {
        this(context, null);
    }

    /**
     * A store bound to the identity key {@code identityKeyId}: what a pairwise decryption of a message that was
     * encrypted to an older identity key of this account needs. Nothing global changes, so a rotation or another
     * decryption running at the same time is unaffected; before 1.4.0 the active key was swapped process-wide
     * for the duration of the call. `null` binds to the active key.
     */
    public MyIdentityKeyStore(Context context, Integer identityKeyId) {
        this.context = context;
        this.identityKeyId = identityKeyId;
    }




    @Override
    public IdentityKeyPair getIdentityKeyPair() {
        if (identityKeyId == null) return IdentityKeyUtil.getIdentityKeyPair(context);
        IdentityKeyPair bound = IdentityKeyUtil.getIdentityKeyPair(context, identityKeyId);
        if (bound == null) throw new IllegalStateException("identity key " + identityKeyId + " is not stored");
        return bound;
    }


    @Override
    public IdentityKey getIdentity(SignalProtocolAddress address) {
        if (DatabaseFactory.getRecipientDatabase(context).containsPhoneOrUuid(address.getName())) {
            RecipientId recipientId = Recipient.external(context, address.getName()).getId();
            Optional<IdentityDatabase.IdentityRecord> record      = DatabaseFactory.getIdentityDatabase(context).getIdentity(recipientId);

            if (record.isPresent()) {
                return record.get().getIdentityKey();
            } else {
                return null;
            }
        } else {
            Log.w("TRIED", "Tried to get identity for " + address.getName() + ", but no matching recipient existed!");
            return null;
        }
    }

    @Override
    public int getLocalRegistrationId() {
        return Preferences.getLocalRegistrationId(context);
    }


    /**
     * Trust on first use. The first key a contact presents is pinned as the root and the key in use. A later
     * message under another key does not replace it: the key is recorded as pending, for the handlers to check
     * against the contact's identity key chain (`StickProtocol.trustIdentity`), which either accepts it as a
     * rotation or reports an identity change. Decryption itself is not refused here (see isTrustedIdentity): the
     * identity mode decides what the app does with a change.
     */
    public boolean saveIdentity(SignalProtocolAddress address, IdentityKey identityKey, boolean nonBlockingApproval) {
        synchronized (LOCK) {
            IdentityDatabase         identityDatabase = DatabaseFactory.getIdentityDatabase(context);
            Recipient                recipient        = Recipient.external(context, address.getName());
            Optional<IdentityDatabase.IdentityRecord> identityRecord   = identityDatabase.getIdentity(recipient.getId());

            if (!identityRecord.isPresent()) {
                Log.d("NEW", "Saving new identity...");
                identityDatabase.pinIdentity(recipient.getId(), identityKey, identityKey, null, VerifiedStatus.DEFAULT);
                return false;
            }
            IdentityDatabase.IdentityRecord record = identityRecord.get();
            if (record.getIdentityKey().equals(identityKey)) return true;
            if (record.getPendingKey() == null || !record.getPendingKey().equals(identityKey)) {
                identityDatabase.setPendingKey(recipient.getId(), identityKey);
            }
            return true;
        }
    }

    @Override
    public boolean saveIdentity(SignalProtocolAddress address, IdentityKey identityKey) {
        return saveIdentity(address, identityKey, false);
    }

    /**
     * Always true: trust is decided by the handlers against the identity key chain, with the identity mode the
     * server serves (`warn` at release). Refusing here would make libsignal throw inside a decryption, before the
     * chain could be fetched; the key is recorded by saveIdentity instead and checked right after.
     */
    @Override
    public boolean isTrustedIdentity(SignalProtocolAddress address, IdentityKey identityKey, Direction direction) {
        return true;
    }

    public List<IdentityKeyRecord> loadIdentityKeys() {
        synchronized (LOCK) {
            return DatabaseFactory.getIdentityKeyDatabase(context).getAllIdentityKeys();
        }
    }

}
