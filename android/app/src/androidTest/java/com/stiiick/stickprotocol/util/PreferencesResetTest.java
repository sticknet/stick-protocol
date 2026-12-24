package com.stiiick.stickprotocol.util;

import static org.junit.Assert.assertEquals;

import android.content.Context;

import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;

import org.junit.Test;
import org.junit.runner.RunWith;

@RunWith(AndroidJUnit4.class)
public class PreferencesResetTest {

    @Test
    public void resetLeavesTimestampsReadableAsLongs() {
        Context context = InstrumentationRegistry.getInstrumentation().getTargetContext();
        Preferences.setActiveIdentityKeyTimestamp(context, 1_700_000_000_000L);
        Preferences.setActiveSignedPreKeyTimestamp(context, 1_700_000_000_000L);
        Preferences.setActiveIdentityKeyId(context, 3);
        Preferences.setLocalRegistrationId(context, 42);

        Preferences.resetPreferences(context);

        // The old reset wrote these back with putInt, and getLong then threw ClassCastException.
        assertEquals(0L, Preferences.getActiveIdentityKeyTimestamp(context));
        assertEquals(0L, Preferences.getActiveSignedPreKeyTimestamp(context));
        assertEquals(-1, Preferences.getActiveIdentityKeyId(context));
        assertEquals(0, Preferences.getLocalRegistrationId(context));
    }
}
