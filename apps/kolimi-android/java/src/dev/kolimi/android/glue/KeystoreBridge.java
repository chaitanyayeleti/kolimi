package dev.kolimi.android.glue;

import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;
import java.security.KeyStore;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/** Android Keystore AES-256-GCM bridge for Rust's SecretStore. */
public final class KeystoreBridge {
    private static final String PROVIDER = "AndroidKeyStore";
    private static final int GCM_TAG_BITS = 128;

    private KeystoreBridge() {}

    private static SecretKey keyFor(String alias, boolean create) throws Exception {
        KeyStore keyStore = KeyStore.getInstance(PROVIDER);
        keyStore.load(null);
        if (!keyStore.containsAlias(alias)) {
            if (!create) {
                return null;
            }
            KeyGenerator generator =
                    KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, PROVIDER);
            generator.init(
                    new KeyGenParameterSpec.Builder(
                                    alias,
                                    KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                            .setKeySize(256)
                            .build());
            generator.generateKey();
        }
        return (SecretKey) keyStore.getKey(alias, null);
    }

    public static String encrypt(String alias, String plaintextBase64) throws Exception {
        SecretKey key = keyFor(alias, true);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key);
        byte[] plain = Base64.decode(plaintextBase64, Base64.NO_WRAP);
        byte[] ciphertext = cipher.doFinal(plain);
        byte[] iv = cipher.getIV();
        byte[] blob = new byte[iv.length + ciphertext.length];
        System.arraycopy(iv, 0, blob, 0, iv.length);
        System.arraycopy(ciphertext, 0, blob, iv.length, ciphertext.length);
        return Base64.encodeToString(blob, Base64.NO_WRAP);
    }

    public static String decrypt(String alias, String blobBase64) throws Exception {
        SecretKey key = keyFor(alias, false);
        if (key == null) {
            throw new IllegalStateException("keystore alias missing: " + alias);
        }
        byte[] blob = Base64.decode(blobBase64, Base64.NO_WRAP);
        if (blob.length < 13) {
            throw new IllegalArgumentException("keystore blob too short");
        }
        byte[] iv = new byte[12];
        System.arraycopy(blob, 0, iv, 0, iv.length);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(GCM_TAG_BITS, iv));
        byte[] plain = cipher.doFinal(blob, iv.length, blob.length - iv.length);
        return Base64.encodeToString(plain, Base64.NO_WRAP);
    }

    public static void deleteKey(String alias) throws Exception {
        KeyStore keyStore = KeyStore.getInstance(PROVIDER);
        keyStore.load(null);
        if (keyStore.containsAlias(alias)) {
            keyStore.deleteEntry(alias);
        }
    }
}
