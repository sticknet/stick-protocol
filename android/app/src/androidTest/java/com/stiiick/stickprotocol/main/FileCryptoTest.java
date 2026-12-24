package com.stiiick.stickprotocol.main;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import android.content.Context;

import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;

import com.stiiick.stickprotocol.cipherstream.PaddingInputStream;

import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;

import java.io.File;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.file.Files;
import java.security.SecureRandom;
import java.util.HashMap;

@RunWith(AndroidJUnit4.class)
public class FileCryptoTest {

    private Context context;
    private StickProtocol stickProtocol;

    @Before
    public void setUp() {
        context = InstrumentationRegistry.getInstrumentation().getTargetContext();
        stickProtocol = new StickProtocol(context, "org.sticknet.test");
    }

    private File randomFile(int size) throws IOException {
        byte[] bytes = new byte[size];
        new SecureRandom().nextBytes(bytes);
        File file = File.createTempFile("plain", ".bin", context.getCacheDir());
        Files.write(file.toPath(), bytes);
        return file;
    }

    private static String stripScheme(String uri) {
        return uri.startsWith("file://") ? uri.substring("file://".length()) : uri;
    }

    @Test
    public void encryptedFileHasPaddingPlusCryptoOverheadAndDecryptsToTheExactSize() throws Exception {
        int size = 100_000;
        File plain = randomFile(size);
        byte[] expected = Files.readAllBytes(plain.toPath());

        HashMap<String, String> result = stickProtocol.encryptBlob(plain.getPath());
        assertNotNull(result);
        File encrypted = new File(stripScheme(result.get("uri")));
        // IV, the padded plaintext rounded up to a whole AES block (PKCS5 adds 1 to 16 bytes), then the 32-byte MAC.
        long paddedSize = PaddingInputStream.getPaddedSize(size);
        assertEquals(16 + ((paddedSize / 16) + 1) * 16 + 32, encrypted.length());
        assertEquals(132, result.get("secret").length());

        File exact = new File(context.getCacheDir(), "exact.bin");
        assertEquals("file://" + exact.getPath(), stickProtocol.decryptBlob(encrypted.getPath(), result.get("secret"), exact.getPath(), size));
        assertArrayEquals(expected, Files.readAllBytes(exact.toPath()));

        // Without the size the padding stays, as every caller before this change received it.
        File padded = new File(context.getCacheDir(), "padded.bin");
        assertNotNull(stickProtocol.decryptBlob(encrypted.getPath(), result.get("secret"), padded.getPath()));
        assertEquals(PaddingInputStream.getPaddedSize(size), padded.length());
        byte[] paddedBytes = Files.readAllBytes(padded.toPath());
        for (int i = 0; i < size; i++) assertEquals(expected[i], paddedBytes[i]);
        for (int i = size; i < paddedBytes.length; i++) assertEquals(0, paddedBytes[i]);
    }

    @Test
    public void largeFileRoundTrips() throws Exception {
        int size = 8 * 1024 * 1024 + 123;
        File plain = randomFile(size);
        HashMap<String, String> result = stickProtocol.encryptBlob(plain.getPath());
        File out = new File(context.getCacheDir(), "large.bin");
        assertNotNull(stickProtocol.decryptBlob(stripScheme(result.get("uri")), result.get("secret"), out.getPath(), size));
        assertEquals(size, out.length());
        assertArrayEquals(Files.readAllBytes(plain.toPath()), Files.readAllBytes(out.toPath()));
    }

    @Test
    public void tamperedCiphertextAndMalformedSecretAreRefused() throws Exception {
        File plain = randomFile(5000);
        HashMap<String, String> result = stickProtocol.encryptBlob(plain.getPath());
        File encrypted = new File(stripScheme(result.get("uri")));
        File out = new File(context.getCacheDir(), "tampered.bin");

        assertNull(stickProtocol.decryptBlob(encrypted.getPath(), "short", out.getPath(), 5000));
        assertNull(stickProtocol.decryptBlob(encrypted.getPath(), result.get("secret") + "x", out.getPath(), 5000));

        try (RandomAccessFile raf = new RandomAccessFile(encrypted, "rw")) {
            raf.seek(100);
            int b = raf.read();
            raf.seek(100);
            raf.write(b ^ 0x01);
        }
        assertNull(stickProtocol.decryptBlob(encrypted.getPath(), result.get("secret"), out.getPath(), 5000));
        assertFalse("no partial plaintext is left behind", out.exists());

        // A refused decryption never touches whatever already sits at the output path.
        Files.write(out.toPath(), new byte[]{9, 9, 9});
        assertNull(stickProtocol.decryptBlob(encrypted.getPath(), result.get("secret"), out.getPath(), 5000));
        assertArrayEquals(new byte[]{9, 9, 9}, Files.readAllBytes(out.toPath()));
        assertTrue(out.delete());
    }

    @Test
    public void emptyAndTinyFilesRoundTrip() throws Exception {
        for (int size : new int[]{1, 17, 541}) {
            File plain = randomFile(size);
            HashMap<String, String> result = stickProtocol.encryptBlob(plain.getPath());
            File out = new File(context.getCacheDir(), "tiny" + size + ".bin");
            assertNotNull(stickProtocol.decryptBlob(stripScheme(result.get("uri")), result.get("secret"), out.getPath(), size));
            assertArrayEquals(Files.readAllBytes(plain.toPath()), Files.readAllBytes(out.toPath()));
            assertTrue(out.delete());
        }
    }

    @Test
    public void decryptionInPlaceAndADirectoryAtTheOutputPath() throws Exception {
        File plain = randomFile(3000);
        byte[] expected = Files.readAllBytes(plain.toPath());
        HashMap<String, String> result = stickProtocol.encryptBlob(plain.getPath());
        File encrypted = new File(stripScheme(result.get("uri")));

        // Output path equal to the input path: the ciphertext must not be truncated while it is being read.
        assertNotNull(stickProtocol.decryptBlob(encrypted.getPath(), result.get("secret"), encrypted.getPath(), 3000));
        assertArrayEquals(expected, Files.readAllBytes(encrypted.toPath()));

        // A directory at the output path cannot be replaced, and must not be deleted either.
        HashMap<String, String> again = stickProtocol.encryptBlob(plain.getPath());
        File directory = new File(context.getCacheDir(), "out-dir");
        assertTrue(directory.mkdir() || directory.isDirectory());
        assertNull(stickProtocol.decryptBlob(stripScheme(again.get("uri")), again.get("secret"), directory.getPath(), 3000));
        assertTrue(directory.isDirectory());
        assertEquals("no staging file left behind", 0, directory.getParentFile().listFiles((d, n) -> n.contains(".decrypting-")).length);
    }

    @Test
    public void secretWithTheRightCharacterCountButWrongByteLengthsIsRefused() throws Exception {
        File plain = randomFile(100);
        HashMap<String, String> result = stickProtocol.encryptBlob(plain.getPath());
        // 66 bytes also encode to 88 characters; the decoded lengths tell them apart.
        byte[] key66 = new byte[66];
        new SecureRandom().nextBytes(key66);
        String digest = result.get("secret").substring(88);
        String wrong = com.stiiick.stickprotocol.util.Base64.encodeBytes(key66) + digest;
        assertEquals(132, wrong.length());
        assertNull(StickProtocol.parseFileSecret(wrong));
        assertNotNull(StickProtocol.parseFileSecret(result.get("secret")));
        assertNull(stickProtocol.decryptBlob(stripScheme(result.get("uri")), wrong, new File(context.getCacheDir(), "w.bin").getPath(), 100));
    }
}
