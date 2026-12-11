package com.github.cerealklla.veryfication;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.PublicKey;
import java.util.Base64;
import java.util.Map;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;

import com.github.cerealklla.veryfication.crypto.Passwords;
import com.github.cerealklla.veryfication.crypto.Rsa;
import com.github.cerealklla.veryfication.server.PackCheckTask;
import com.github.cerealklla.veryfication.server.ServiceClient;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;

/**
 * The /server/v1 contract against a running Veryfication service, using the client's own sealing code
 * (what LoginScreen / ClientLogin send) and the relay's ServiceClient. Off unless
 * env VERYFICATION_LIVE_SERVICE_DIR=<server dir with config/veryfication-service.json>; makes and
 * then deletes the account RelayTest1.
 */
class LiveServiceTest {

    private static final B64 B = new B64();
    private static final String NAME = "RelayTest1";
    private static final String ADDRESS = "203.0.113.7";

    private record B64() {
        String e(byte[] b) {
            return Base64.getEncoder().encodeToString(b);
        }

        byte[] d(String s) {
            return Base64.getDecoder().decode(s);
        }
    }

    private ServiceClient service;

    private JsonObject post(String route, JsonObject body) throws Exception {
        return service.post(route, body).get();
    }

    private JsonObject challenge(String name) throws Exception {
        JsonObject body = new JsonObject();
        body.addProperty("name", name);
        body.addProperty("address", ADDRESS);
        return post("challenge", body);
    }

    private JsonObject password(JsonObject challenge, boolean register, String pw, byte[] token) throws Exception {
        PublicKey key = Rsa.publicKey(B.d(challenge.get("key").getAsString()));
        byte[] nonce = B.d(challenge.get("nonce").getAsString());
        JsonObject body = base("password", challenge);
        body.addProperty("register", register);
        body.addProperty("passwordBlob", B.e(Rsa.seal(key, nonce, pw.getBytes(StandardCharsets.UTF_8))));
        body.addProperty("newDeviceToken", B.e(token == null ? new byte[0] : Rsa.seal(key, nonce, token)));
        return post("verify", body);
    }

    private JsonObject remembered(JsonObject challenge, byte[] oldToken, byte[] newToken) throws Exception {
        PublicKey key = Rsa.publicKey(B.d(challenge.get("key").getAsString()));
        byte[] both = new byte[64];
        System.arraycopy(oldToken, 0, both, 0, 32);
        System.arraycopy(newToken, 0, both, 32, 32);
        JsonObject body = base("remembered", challenge);
        body.addProperty("blob", B.e(Rsa.seal(key, B.d(challenge.get("nonce").getAsString()), both)));
        return post("verify", body);
    }

    private static JsonObject base(String kind, JsonObject challenge) {
        JsonObject body = new JsonObject();
        body.addProperty("kind", kind);
        body.addProperty("name", NAME);
        body.addProperty("address", ADDRESS);
        body.addProperty("nonce", challenge.get("nonce").getAsString());
        return body;
    }

    private JsonObject admin(String command, String... args) throws Exception {
        JsonObject body = new JsonObject();
        body.addProperty("command", command);
        JsonArray array = new JsonArray();
        for (String a : args) {
            array.add(a);
        }
        body.add("args", array);
        body.addProperty("by", "LiveServiceTest");
        return post("admin", body);
    }

    @Test
    void contract() throws Exception {
        String dir = System.getenv("VERYFICATION_LIVE_SERVICE_DIR");
        Assumptions.assumeTrue(dir != null && !dir.isBlank(), "live service test not requested");
        service = ServiceClient.load(Path.of(dir));
        admin("reset", NAME); // leftovers from an earlier run

        JsonObject c1 = challenge(NAME);
        System.out.println("challenge (new name): registered=" + c1.get("registered") + " accountName=" + c1.get("accountName"));
        assertFalse(ServiceClient.bool(c1, "registered"));
        byte[] token1 = Passwords.randomBytes(32);
        JsonObject reg = password(c1, true, "relay-test-pass", token1);
        System.out.println("register: " + reg);
        assertTrue(ServiceClient.bool(reg, "ok"));
        assertTrue(ServiceClient.bool(reg, "registered"));

        JsonObject reuse = password(c1, false, "relay-test-pass", null);
        System.out.println("same nonce again: " + reuse);
        assertFalse(ServiceClient.bool(reuse, "ok"));

        JsonObject c2 = challenge(NAME);
        assertTrue(ServiceClient.bool(c2, "registered"));
        assertEquals(NAME, c2.get("accountName").getAsString());
        JsonObject wrong = password(c2, false, "not-the-password", null);
        System.out.println("wrong password: " + wrong);
        assertFalse(ServiceClient.bool(wrong, "ok"));
        assertFalse(ServiceClient.bool(wrong, "locked"));
        assertNotNull(ServiceClient.string(wrong, "error", null));

        JsonObject c3 = challenge(NAME);
        JsonObject login = password(c3, false, "relay-test-pass", null);
        System.out.println("right password: " + login);
        assertTrue(ServiceClient.bool(login, "ok"));
        assertFalse(ServiceClient.bool(login, "registered"));

        byte[] token2 = Passwords.randomBytes(32);
        JsonObject rem = remembered(challenge(NAME), token1, token2);
        System.out.println("remembered: " + rem);
        assertTrue(ServiceClient.bool(rem, "ok"));
        JsonObject remAgain = remembered(challenge(NAME), token1, Passwords.randomBytes(32));
        System.out.println("old remembered token again: " + remAgain);
        assertFalse(ServiceClient.bool(remAgain, "ok"));

        JsonObject caps = challenge("relaytest1");
        System.out.println("wrong capitalisation: " + caps);
        assertNotNull(ServiceClient.string(caps, "error", null));

        JsonObject access = new JsonObject();
        access.addProperty("name", NAME);
        access.addProperty("game", "minecraft");
        access.addProperty("address", ADDRESS);
        System.out.println("access: " + post("access", access));

        System.out.println("admin info: " + admin("info", NAME));
        System.out.println("admin access: " + admin("access", NAME));

        Map<String, String> mods = PackCheckTask.requiredMods(service.get("pack").get());
        System.out.println("pack: " + mods.size() + " required mods, e.g. " + mods.values().stream().limit(3).toList());
        assertFalse(mods.isEmpty());

        JsonObject reset = admin("reset", NAME);
        System.out.println("admin reset: " + reset);
        assertTrue(ServiceClient.bool(reset, "ok"));
        assertFalse(ServiceClient.bool(challenge(NAME), "registered"));
    }
}
