/*
 *  Copyright © 2018-2026 Sticknet.
 *
 *  This source code is licensed under the GPLv3 license found in the
 *  LICENSE file in the root directory of this source tree.
 */

package com.stiiick.stickprotocol.util;

import android.content.Context;
import android.content.pm.ApplicationInfo;

import androidx.annotation.NonNull;

/**
 * The library's only logging path. Silent unless {@link #configure(Context)} finds the integrating app debuggable,
 * so a release build writes nothing to logcat: this library handles key material, and an exception message or a
 * stack trace can carry it.
 */
public class Log {

    private static volatile boolean enabled = false;

    /** Enables logging when the integrating app is a debuggable build. Called by the StickProtocol constructor. */
    public static void configure(@NonNull Context context) {
        enabled = (context.getApplicationInfo().flags & ApplicationInfo.FLAG_DEBUGGABLE) != 0;
    }

    public static void setEnabled(boolean value) {
        enabled = value;
    }

    public static boolean isEnabled() {
        return enabled;
    }

    public static void v(String tag, String message) { if (enabled) android.util.Log.v(tag, message); }
    public static void d(String tag, String message) { if (enabled) android.util.Log.d(tag, message); }
    public static void i(String tag, String message) { if (enabled) android.util.Log.i(tag, message); }
    public static void w(String tag, String message) { if (enabled) android.util.Log.w(tag, message); }
    public static void e(String tag, String message) { if (enabled) android.util.Log.e(tag, message); }

    public static void d(String tag, String message, Throwable t) { if (enabled) android.util.Log.d(tag, message, t); }
    public static void i(String tag, String message, Throwable t) { if (enabled) android.util.Log.i(tag, message, t); }
    public static void w(String tag, String message, Throwable t) { if (enabled) android.util.Log.w(tag, message, t); }
    public static void e(String tag, String message, Throwable t) { if (enabled) android.util.Log.e(tag, message, t); }

    public static void i(String tag, Throwable t) { i(tag, null, t); }
    public static void e(String tag, Throwable t) { e(tag, null, t); }
}
