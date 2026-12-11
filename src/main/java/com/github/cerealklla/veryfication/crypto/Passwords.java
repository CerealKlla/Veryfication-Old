package com.github.cerealklla.veryfication.crypto;

import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.spec.KeySpec;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

/**
 * Client-side crypto helpers: random bytes, SHA-256 (key fingerprints), PBKDF2 (the remember-me
 * vault key, {@link LocalVault}) and the password rules shown before sending. Password storage and
 * checking moved to the Veryfication service (2026-12-11).
 */
public final class Passwords {

    public static final int MIN_LENGTH = 6;
    /** Keeps the RSA-encrypted blob (nonce + UTF-8 password) inside one OAEP block. */
    public static final int MAX_BYTES = 120;

    private static final SecureRandom RANDOM = new SecureRandom();

    private Passwords() {
    }

    public static byte[] randomBytes(int count) {
        byte[] bytes = new byte[count];
        RANDOM.nextBytes(bytes);
        return bytes;
    }

    public static byte[] hash(char[] password, byte[] salt, int iterations) {
        try {
            KeySpec spec = new PBEKeySpec(password, salt, iterations, 256);
            return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("PBKDF2WithHmacSHA256 unavailable", e);
        }
    }

    public static byte[] sha256(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    /** Null if acceptable, otherwise a player-facing reason. */
    public static String problemWith(String password) {
        if (password.length() < MIN_LENGTH) {
            return "Your password needs at least " + MIN_LENGTH + " characters.";
        }
        if (password.getBytes(java.nio.charset.StandardCharsets.UTF_8).length > MAX_BYTES) {
            return "That password is too long.";
        }
        return null;
    }
}
