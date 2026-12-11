package com.github.cerealklla.veryfication.launchyr;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.TreeMap;

import javax.crypto.Cipher;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.sun.net.httpserver.HttpServer;

class LaunchyrGamesTest {

    @TempDir
    Path dir;

    private HttpServer github;
    private final Map<String, byte[]> assets = new LinkedHashMap<>();

    @BeforeEach
    void fakeGitHub() throws Exception {
        assets.put("v3-alpha", "alpha build".getBytes(StandardCharsets.UTF_8));
        assets.put("v2-beta", "beta build".getBytes(StandardCharsets.UTF_8));
        assets.put("v1", "released build".getBytes(StandardCharsets.UTF_8));
        github = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        String base = "http://127.0.0.1:" + github.getAddress().getPort();
        github.createContext("/", exchange -> {
            String path = exchange.getRequestURI().getPath();
            byte[] body;
            int status = 200;
            if (path.equals("/repos/me/game-builds/releases")) {
                StringBuilder json = new StringBuilder("[");
                for (var e : assets.entrySet()) {
                    json.append(json.length() > 1 ? "," : "").append("{\"tag_name\":\"").append(e.getKey())
                            .append("\",\"draft\":false,\"assets\":[{\"name\":\"game-").append(e.getKey())
                            .append("-windows.zip\",\"size\":").append(e.getValue().length).append(",\"digest\":\"sha256:")
                            .append(sha(e.getValue())).append("\",\"url\":\"").append(base).append("/asset/").append(e.getKey()).append("\"}]}");
                }
                body = json.append("]").toString().getBytes(StandardCharsets.UTF_8);
            } else if (path.startsWith("/asset/")) {
                exchange.getResponseHeaders().set("Location", base + "/signed/" + path.substring(7));
                exchange.sendResponseHeaders(302, -1);
                exchange.close();
                return;
            } else if (path.startsWith("/signed/")) {
                body = assets.get(path.substring(8));
            } else {
                status = 404;
                body = "{}".getBytes(StandardCharsets.UTF_8);
            }
            exchange.sendResponseHeaders(status, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        github.start();
    }

    @AfterEach
    void stop() {
        github.stop(0);
    }

    private LaunchyrGames games() throws Exception {
        LaunchyrGames loaded = LaunchyrGames.load(dir); // writes the default games file and makes the key
        Map<String, LaunchyrGames.Game> games = new LinkedHashMap<>();
        games.put("test", new LaunchyrGames.Game("test", "Test Game", "me/game-builds", "-windows.zip", "Game.exe", true));
        games.put("none", new LaunchyrGames.Game("none", "No Builds", "me/missing", "-windows.zip", "None.exe", false));
        return new LaunchyrGames(games, dir.resolve("early-access.json"), new TreeMap<>(),
                new GameBuilds(dir.resolve("game-cache"), null, "http://127.0.0.1:" + github.getAddress().getPort()),
                LaunchyrPack.loadOrCreateKey(dir, "game-key"));
    }

    @Test
    void levelsFromTags() {
        assertEquals(GameLevel.ALPHA, GameLevel.ofTag("v3-alpha"));
        assertEquals(GameLevel.BETA, GameLevel.ofTag("0.2.0-Beta.1"));
        assertEquals(GameLevel.RELEASED, GameLevel.ofTag("build-12"));
        assertTrue(GameLevel.sees(GameLevel.ALPHA, GameLevel.BETA));
        assertTrue(GameLevel.sees(null, GameLevel.RELEASED));
        assertTrue(!GameLevel.sees(GameLevel.BETA, GameLevel.ALPHA));
        assertTrue(!GameLevel.sees(null, GameLevel.BETA));
        assertEquals(GameLevel.DEVELOPER, GameLevel.parseAccess("Developer"));
        assertTrue(GameLevel.sees(GameLevel.DEVELOPER, GameLevel.ALPHA));
        assertEquals(GameLevel.RELEASED, GameLevel.ofTag("v4-developer"), "no build is a developer build");
    }

    @Test
    void developerGetsAlphaBuildsAndADeveloperPass() throws Exception {
        LaunchyrGames games = games();
        games.setAccess("Cyrael", "test", GameLevel.DEVELOPER);
        assertEquals("v3-alpha", games.forPlayer("Cyrael").getFirst().build().tag());
        LaunchyrGames.Play play = games.play("Cyrael", "test", new byte[LaunchyrGames.TICKET_BYTES], 1_000_000);
        JsonObject pass = JsonParser.parseString(new String(Base64.getUrlDecoder().decode(play.pass().split("\\.")[0]),
                StandardCharsets.UTF_8)).getAsJsonObject();
        assertEquals("developer", pass.get("level").getAsString());
    }

    @Test
    void eachLevelGetsItsNewestBuild() throws Exception {
        LaunchyrGames games = games();
        assertEquals("v1", games.forPlayer("Anyone").getFirst().build().tag());
        games.setAccess("Cyrael", "test", GameLevel.ALPHA);
        games.setAccess("Tester", "test", GameLevel.BETA);
        assertEquals("v3-alpha", games.forPlayer("cyrael").getFirst().build().tag());
        assertEquals("v2-beta", games.forPlayer("Tester").getFirst().build().tag());
        assertNull(games.forPlayer("Cyrael").get(1).build(), "a repo GitHub doesn't have: no build");

        assets.remove("v1");
        LaunchyrGames fresh = games(); // new lookup (the list is cached a minute per instance)
        assertNull(fresh.forPlayer("Anyone").getFirst().build(), "nothing released: coming soon");
        var e = assertThrows(LaunchyrGames.GameException.class, () -> fresh.play("Anyone", "test", new byte[32], 0));
        assertEquals("Test Game isn't out yet.", e.getMessage());
    }

    @Test
    void accessIsSavedAndRemoved() throws Exception {
        games().setAccess("Cyrael", "harvyst", GameLevel.ALPHA);
        LaunchyrGames reloaded = LaunchyrGames.load(dir);
        assertEquals(GameLevel.ALPHA, reloaded.access("CYRAEL", "harvyst"));
        reloaded.setAccess("Cyrael", "harvyst", null);
        assertNull(LaunchyrGames.load(dir).access("Cyrael", "harvyst"));
        assertEquals("[varyance, harvyst]", LaunchyrGames.load(dir).games().stream().map(LaunchyrGames.Game::id).toList().toString());
    }

    @Test
    void playGivesAnEncryptedDownloadAndASignedPass() throws Exception {
        LaunchyrGames games = games();
        games.setAccess("Cyrael", "test", GameLevel.ALPHA);
        byte[] ticket = new byte[LaunchyrGames.TICKET_BYTES];
        new java.security.SecureRandom().nextBytes(ticket);
        long now = 1_000_000;
        LaunchyrGames.Play play = games.play("Cyrael", "test", ticket, now);
        assertEquals("v3-alpha", play.build().tag());

        LaunchyrGames.Download download = games.download(LaunchyrGames.ticketId(ticket), now + 1000);
        assertNotNull(download);
        byte[] sent = download.cipher().doFinal(Files.readAllBytes(download.file()));
        assertTrue(!new String(sent, StandardCharsets.UTF_8).contains("alpha build"), "encrypted on the wire");
        byte[] got = LaunchyrGames.transferCipher(ticket, play.build().sha256(), Cipher.DECRYPT_MODE).doFinal(sent);
        assertArrayEquals(assets.get("v3-alpha"), got);
        assertNull(games.download(LaunchyrGames.ticketId(new byte[32]), now), "unknown ticket");
        assertNull(games.download(LaunchyrGames.ticketId(ticket), now + LaunchyrGames.TICKET_LIFETIME_MS), "expired");

        String[] parts = play.pass().split("\\.");
        byte[] json = Base64.getUrlDecoder().decode(parts[0]);
        Signature check = Signature.getInstance("Ed25519");
        check.initVerify(KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(games.publicKey())));
        check.update(json);
        assertTrue(check.verify(Base64.getUrlDecoder().decode(parts[1])));
        JsonObject pass = JsonParser.parseString(new String(json, StandardCharsets.UTF_8)).getAsJsonObject();
        assertEquals("Cyrael", pass.get("name").getAsString());
        assertEquals("alpha", pass.get("level").getAsString());
        assertEquals(now + LaunchyrGames.PASS_LIFETIME_MS, pass.get("expires").getAsLong());
    }

    private static String sha(byte[] bytes) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }
}
