package com.stiiick.stickprotocol.main;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import androidx.test.ext.junit.runners.AndroidJUnit4;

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
}
