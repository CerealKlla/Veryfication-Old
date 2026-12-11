package com.github.cerealklla.veryfication;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;

import org.junit.jupiter.api.Test;

import com.github.cerealklla.veryfication.crypto.LocalVault;
import com.github.cerealklla.veryfication.crypto.Passwords;
import com.github.cerealklla.veryfication.crypto.Rsa;

class CryptoTest {

    @Test
    void passwordRules() {
        assertNotNull(Passwords.problemWith("abc"));
        assertNull(Passwords.problemWith("abcdef"));
        assertNotNull(Passwords.problemWith("x".repeat(Passwords.MAX_BYTES + 1)));
    }

    @Test
    void rsaRoundTripNeedsTheRightNonce() throws GeneralSecurityException {
        KeyPair pair = Rsa.generate();
        byte[] nonce = Passwords.randomBytes(Rsa.NONCE_BYTES);
        byte[] secret = "x".repeat(Passwords.MAX_BYTES).getBytes(StandardCharsets.UTF_8);
        byte[] blob = Rsa.seal(Rsa.publicKey(pair.getPublic().getEncoded()), nonce, secret);
        assertArrayEquals(secret, Rsa.open(pair.getPrivate(), nonce, blob));
        assertThrows(GeneralSecurityException.class,
                () -> Rsa.open(pair.getPrivate(), Passwords.randomBytes(Rsa.NONCE_BYTES), blob));
    }

    @Test
    void rememberedLoginBlobFitsOneRsaBlock() throws GeneralSecurityException {
        KeyPair pair = Rsa.generate();
        byte[] nonce = Passwords.randomBytes(Rsa.NONCE_BYTES);
        byte[] blob = Rsa.seal(pair.getPublic(), nonce, Passwords.randomBytes(64));
        assertEquals(64, Rsa.open(pair.getPrivate(), nonce, blob).length);
    }

    @Test
    void vaultOnlyOpensWithTheSameMachineSecret() throws GeneralSecurityException {
        byte[] file = LocalVault.encrypt("hello".getBytes(StandardCharsets.UTF_8), "me|home|os");
        assertEquals("hello", new String(LocalVault.decrypt(file, "me|home|os"), StandardCharsets.UTF_8));
        assertThrows(GeneralSecurityException.class, () -> LocalVault.decrypt(file, "someone|else|os"));
    }

}
