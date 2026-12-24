/*
 *  Copyright © 2018-2022 Sticknet.
 *
 *  This source code is licensed under the GPLv3 license found in the
 *  LICENSE file in the root directory of this source tree.
 */

package com.stiiick.stickprotocol.cipherstream;


import com.stiiick.stickprotocol.util.Util;

import java.io.FilterInputStream;
import java.io.IOException;
import java.util.Arrays;
import java.io.InputStream;

public class PaddingInputStream extends FilterInputStream {

    private long paddingRemaining;

    public PaddingInputStream(InputStream inputStream, long plaintextLength) {
        super(inputStream);
        this.paddingRemaining = getPaddedSize(plaintextLength) - plaintextLength;
    }

    @Override
    public int read() throws IOException {
        int result = super.read();
        if (result != -1) return result;

        if (paddingRemaining > 0) {
            paddingRemaining--;
            return 0x00;
        }

        return -1;
    }

    @Override
    public int read(byte[] buffer, int offset, int length) throws IOException {
        int result = super.read(buffer, offset, length);
        if (result != -1) return result;

        if (paddingRemaining > 0) {
            length = Math.min(length, Util.toIntExact(paddingRemaining));
            // The single-byte read pads with zeros; this path returned the caller's buffer untouched, so the
            // padding was whatever the buffer held before, the plaintext bytes read just before it.
            Arrays.fill(buffer, offset, offset + length, (byte) 0);
            paddingRemaining -= length;
            return length;
        }

        return -1;
    }

    @Override
    public int read(byte[] buffer) throws IOException {
        return read(buffer, 0, buffer.length);
    }

    @Override
    public int available() throws IOException {
        return super.available() + Util.toIntExact(paddingRemaining);
    }

    public static long getPaddedSize(long size) {
        return (int) Math.max(541, Math.floor(Math.pow(1.05, Math.ceil(Math.log(size) / Math.log(1.05)))));
    }
}

