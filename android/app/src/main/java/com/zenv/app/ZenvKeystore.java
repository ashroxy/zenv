// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 ashroxy
package com.zenv.app;

import android.content.Context;
import android.content.pm.PackageManager;
import android.os.Build;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * Hardware-backed Android Keystore wrapper for the local device root key.
 * Requests StrongBox when supported by the device, falling back to TEE Keystore.
 */
public final class ZenvKeystore {
    private static final String KEY_ALIAS = "zenv_device_root_v2";
    private static final String ANDROID_KEYSTORE = "AndroidKeyStore";
    private static final String CIPHER_ALGO = "AES/GCM/NoPadding";
    private static final int GCM_TAG_BITS = 128;

    private ZenvKeystore() {}

    public static SecretKey getOrCreateDeviceKey(Context context) throws GeneralSecurityException {
        try {
            KeyStore ks = KeyStore.getInstance(ANDROID_KEYSTORE);
            ks.load(null);
            if (ks.containsAlias(KEY_ALIAS)) {
                return (SecretKey) ks.getKey(KEY_ALIAS, null);
            }
        } catch (GeneralSecurityException | java.io.IOException e) {
            throw new GeneralSecurityException("Failed to inspect AndroidKeyStore", e);
        }

        KeyGenerator keyGen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE);
        KeyGenParameterSpec.Builder builder = new KeyGenParameterSpec.Builder(
                KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT
        )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256);

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P
                && context.getPackageManager().hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)) {
            builder.setIsStrongBoxBacked(true);
        }

        keyGen.init(builder.build());
        return keyGen.generateKey();
    }

    public static byte[] sealWithDeviceKey(Context context, byte[] plaintext) throws GeneralSecurityException {
        SecretKey key = getOrCreateDeviceKey(context);
        Cipher cipher = Cipher.getInstance(CIPHER_ALGO);
        cipher.init(Cipher.ENCRYPT_MODE, key);
        byte[] iv = cipher.getIV();
        byte[] ciphertext = cipher.doFinal(plaintext);

        byte[] out = new byte[1 + iv.length + ciphertext.length];
        out[0] = (byte) iv.length;
        System.arraycopy(iv, 0, out, 1, iv.length);
        System.arraycopy(ciphertext, 0, out, 1 + iv.length, ciphertext.length);
        return out;
    }

    public static byte[] unsealWithDeviceKey(Context context, byte[] blob) throws GeneralSecurityException {
        if (blob == null || blob.length < 2) {
            throw new GeneralSecurityException("Malformed hardware-sealed blob");
        }
        int ivLen = blob[0] & 0xFF;
        if (blob.length <= 1 + ivLen) {
            throw new GeneralSecurityException("Truncated IV in hardware-sealed blob");
        }
        byte[] iv = new byte[ivLen];
        byte[] ciphertext = new byte[blob.length - 1 - ivLen];
        System.arraycopy(blob, 1, iv, 0, ivLen);
        System.arraycopy(blob, 1 + ivLen, ciphertext, 0, ciphertext.length);

        SecretKey key = getOrCreateDeviceKey(context);
        Cipher cipher = Cipher.getInstance(CIPHER_ALGO);
        cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(GCM_TAG_BITS, iv));
        return cipher.doFinal(ciphertext);
    }
}
