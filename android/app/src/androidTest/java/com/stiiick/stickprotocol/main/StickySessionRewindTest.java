package com.stiiick.stickprotocol.main;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import androidx.test.ext.junit.runners.AndroidJUnit4;

import com.stiiick.stickprotocol.util.Base64;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.whispersystems.libsignal.ecc.Curve;
import org.whispersystems.libsignal.groups.state.SenderKeyRecord;

@RunWith(AndroidJUnit4.class)
public class StickySessionRewindTest {

    @Test
    public void localChainWinsWhenAtOrBeyondTheServerStep() {
        SenderKeyRecord empty = new SenderKeyRecord();
        assertFalse(StickProtocol.localChainIsAtOrBeyond(empty, 7, 0));

        SenderKeyRecord record = new SenderKeyRecord();
        record.setSenderKeyState(7, 10, new byte[32], Curve.generateKeyPair());
        assertTrue("server behind the device: keep local", StickProtocol.localChainIsAtOrBeyond(record, 7, 5));
        assertTrue("server equal: keep local", StickProtocol.localChainIsAtOrBeyond(record, 7, 10));
        assertFalse("server ahead: reset and ratchet", StickProtocol.localChainIsAtOrBeyond(record, 7, 11));
        assertFalse("another chain id: reset and ratchet", StickProtocol.localChainIsAtOrBeyond(record, 8, 5));
    }

    @Test
    public void stickyKeyMaterialIsCheckedByDecodedLengthNotCharacterCount() throws Exception {
        byte[] chain = new byte[32], priv = new byte[32], pub = new byte[33];
        new java.security.SecureRandom().nextBytes(chain);
        new java.security.SecureRandom().nextBytes(priv);
        new java.security.SecureRandom().nextBytes(pub);
        String good = Base64.encodeBytes(chain) + Base64.encodeBytes(priv) + Base64.encodeBytes(pub);
        byte[][] parts = StickProtocol.parseStickyKeyMaterial(good);
        org.junit.Assert.assertArrayEquals(chain, parts[0]);
        org.junit.Assert.assertArrayEquals(pub, parts[2]);

        // 31 bytes also encode to 44 characters.
        String shortChain = Base64.encodeBytes(java.util.Arrays.copyOf(chain, 31)) + Base64.encodeBytes(priv) + Base64.encodeBytes(pub);
        org.junit.Assert.assertEquals(132, shortChain.length());
        try {
            StickProtocol.parseStickyKeyMaterial(shortChain);
            org.junit.Assert.fail("accepted a 31-byte chain key");
        } catch (org.whispersystems.libsignal.InvalidKeyException expected) {
            // right
        }
        try {
            StickProtocol.parseStickyKeyMaterial(good.substring(1));
            org.junit.Assert.fail("accepted 131 characters");
        } catch (org.whispersystems.libsignal.InvalidKeyException expected) {
            // right
        }
    }
}
