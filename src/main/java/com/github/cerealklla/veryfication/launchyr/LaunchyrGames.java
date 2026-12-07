package com.github.cerealklla.veryfication.launchyr;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.MessageDigest;
import java.security.Signature;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.ConcurrentHashMap;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import com.github.cerealklla.veryfication.server.AccountStore;
import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonObject;
import com.google.gson.reflect.TypeToken;

/**
 * Launchyr's games beyond Minecraft, served by the account service (design 2026-12-06/07):
 * <ul>
 *   <li>{@code launchyr-games.json}: the games (id, GitHub repo, asset, program to start, whether it
 *       takes a launch pass). Written with the known games on first start.</li>
 *   <li>{@code early-access.json}: who has alpha or beta access to which game.</li>
 *   <li>{@code github-token.txt} (optional, server-only): reads private build repos.</li>
 *   <li>{@code game-key.*}: Ed25519 key that signs launch passes; games check them with the public half.</li>
 * </ul>
 * Downloads use a ticket Launchyr made itself and sent sealed: the file is fetched by the ticket's
 * SHA-256 and sent encrypted with a key derived from the ticket, so only that Launchyr can read it.
 */
public final class LaunchyrGames {

    /** A game in {@code launchyr-games.json}. */
    public record Game(String id, String title, String repo, String asset, String executable, boolean pass) {
    }

    /** Per game, for one player: their access (null = none) and the build they'd get (null = none). */
    public record View(Game game, GameLevel access, GameBuilds.Build build) {
    }

    /** What {@code play} hands Launchyr. {@code pass} is null for games that don't take one. */
    public record Play(Game game, GameBuilds.Build build, String pass) {
    }

    /** A download the player may make: the build file and the ticket that encrypts it. */
    public record Download(Path file, Cipher cipher, long size) {
    }

    /** A request that can't be met, with a player-facing message. */
    public static final class GameException extends Exception {
        public final int status;

        GameException(int status, String message) {
            super(message);
            this.status = status;
        }
    }

    public static final int TICKET_BYTES = 32;
    static final long TICKET_LIFETIME_MS = 30 * 60 * 1000;
    static final long PASS_LIFETIME_MS = 10 * 60 * 1000;
    private static final int MAX_TICKETS = 1000;
    private static final Gson GSON = new GsonBuilder().setPrettyPrinting().create();
    private static final Base64.Encoder B64URL = Base64.getUrlEncoder().withoutPadding();

    private final Map<String, Game> games;
    private final Path accessFile;
    /** account name key -> game id -> "alpha" / "beta". Guarded by {@code this}. */
    private final Map<String, Map<String, String>> access;
    private final GameBuilds builds;
    private final KeyPair key;
    private final Map<String, Ticket> tickets = new ConcurrentHashMap<>();

    /** The shape of launchyr-games.json (not a local record: Gson skips local classes). */
    private record GamesFile(List<Game> games) {
    }

    private record Ticket(byte[] secret, Path file, String sha256, long size, long expires) {
    }

    LaunchyrGames(Map<String, Game> games, Path accessFile, Map<String, Map<String, String>> access, GameBuilds builds, KeyPair key) {
        this.games = games;
        this.accessFile = accessFile;
        this.access = access;
        this.builds = builds;
        this.key = key;
    }

    /** Loads (or creates) everything under the server's {@code veryfication/} folder. */
    public static LaunchyrGames load(Path dir) throws IOException, GeneralSecurityException {
        Path gamesFile = dir.resolve("launchyr-games.json");
        if (!Files.isRegularFile(gamesFile)) {
            Files.createDirectories(dir);
            Files.writeString(gamesFile, GSON.toJson(Map.of("games", List.of(
                    new Game("varyance", "Varyance", "CerealKlla/Varyance-builds", "-windows.zip", "Varyance.exe", false),
                    new Game("last-harvest", "The Last Harvest", "CerealKlla/The-Last-Harvest-builds", "-windows.zip",
                            "TheLastHarvest.exe", true)))), StandardCharsets.UTF_8);
        }
        Map<String, Game> games = new LinkedHashMap<>();
        for (Game game : GSON.fromJson(Files.readString(gamesFile, StandardCharsets.UTF_8), GamesFile.class).games()) {
            games.put(game.id(), game);
        }
        Path accessFile = dir.resolve("early-access.json");
        Map<String, Map<String, String>> access = new TreeMap<>();
        if (Files.isRegularFile(accessFile)) {
            Map<String, Map<String, String>> read = GSON.fromJson(Files.readString(accessFile, StandardCharsets.UTF_8),
                    new TypeToken<Map<String, Map<String, String>>>() { }.getType());
            if (read != null) {
                read.forEach((name, perGame) -> access.put(name, new TreeMap<>(perGame)));
            }
        }
        Path tokenFile = dir.resolve("github-token.txt");
        String token = Files.isRegularFile(tokenFile) ? Files.readString(tokenFile, StandardCharsets.UTF_8) : null;
        return new LaunchyrGames(games, accessFile, access, new GameBuilds(dir.resolve("game-cache"), token),
                LaunchyrPack.loadOrCreateKey(dir, "game-key"));
    }

    public List<Game> games() {
        return List.copyOf(games.values());
    }

    public Game game(String id) {
        return id == null ? null : games.get(id);
    }

    /** The public half of the launch-pass key (X.509), for games to build in. */
    public byte[] publicKey() {
        return key.getPublic().getEncoded();
    }

    public synchronized GameLevel access(String name, String gameId) {
        Map<String, String> perGame = access.get(AccountStore.key(name));
        return perGame == null ? null : GameLevel.parseAccess(perGame.get(gameId));
    }

    /** Sets (or with null, removes) {@code name}'s early access to {@code gameId}, and saves. */
    public synchronized void setAccess(String name, String gameId, GameLevel level) throws IOException {
        String nameKey = AccountStore.key(name);
        if (level == null) {
            Map<String, String> perGame = access.get(nameKey);
            if (perGame != null) {
                perGame.remove(gameId);
                if (perGame.isEmpty()) {
                    access.remove(nameKey);
                }
            }
        } else {
            access.computeIfAbsent(nameKey, k -> new TreeMap<>()).put(gameId, level.id());
        }
        Path tmp = accessFile.resolveSibling(accessFile.getFileName() + ".tmp");
        Files.writeString(tmp, GSON.toJson(access), StandardCharsets.UTF_8);
        Files.move(tmp, accessFile, java.nio.file.StandardCopyOption.REPLACE_EXISTING, java.nio.file.StandardCopyOption.ATOMIC_MOVE);
    }

    /** Every game, with this player's access and the build they'd get. A game GitHub can't list shows no build. */
    public List<View> forPlayer(String name) {
        List<View> views = new ArrayList<>();
        for (Game game : games.values()) {
            GameLevel level = access(name, game.id());
            GameBuilds.Build build;
            try {
                build = builds.best(game, level);
            } catch (Exception e) {
                build = null;
            }
            views.add(new View(game, level, build));
        }
        return views;
    }

    /**
     * Play: the build this player gets, ready in the server's cache, a download ticket for it, and a
     * signed launch pass if the game takes one.
     */
    public Play play(String name, String gameId, byte[] ticket, long now) throws GameException {
        Game game = game(gameId);
        if (game == null) {
            throw new GameException(404, "Launchyr doesn't know that game.");
        }
        if (ticket == null || ticket.length != TICKET_BYTES) {
            throw new GameException(400, "Bad request.");
        }
        GameLevel level = access(name, gameId);
        GameBuilds.Build build;
        Path file;
        try {
            build = builds.best(game, level);
            if (build == null) {
                throw new GameException(404, level == null ? game.title() + " isn't out yet."
                        : "No " + game.title() + " build has been published yet.");
            }
            file = builds.file(game, build);
            pruneCache();
        } catch (IOException | InterruptedException e) {
            throw new GameException(503, "Couldn't get " + game.title() + " ready: " + e.getMessage());
        }
        if (tickets.size() >= MAX_TICKETS) {
            tickets.values().removeIf(t -> t.expires() <= now);
            if (tickets.size() >= MAX_TICKETS) {
                tickets.clear();
            }
        }
        tickets.put(ticketId(ticket), new Ticket(ticket.clone(), file, build.sha256(), build.size(), now + TICKET_LIFETIME_MS));
        return new Play(game, build, game.pass() ? pass(name, game, level, build, now) : null);
    }

    /** The download for a ticket id (hex SHA-256 of the ticket), or null if unknown or expired. */
    public Download download(String ticketId, long now) throws GeneralSecurityException {
        Ticket ticket = tickets.get(ticketId);
        if (ticket == null || ticket.expires() <= now || !Files.isRegularFile(ticket.file())) {
            return null;
        }
        return new Download(ticket.file(), transferCipher(ticket.secret(), ticket.sha256(), Cipher.ENCRYPT_MODE), ticket.size());
    }

    /** Hex SHA-256 of the ticket: what Launchyr asks for the file by. */
    public static String ticketId(byte[] ticket) {
        return HexFormat.of().formatHex(sha256(ticket));
    }

    /**
     * AES-128-CTR, key = first 16 bytes of SHA-256("launchyr-game-file" + ticket), IV = first 16 bytes
     * of the file's SHA-256. Must match Launchyr's {@code GameDownload}.
     */
    public static Cipher transferCipher(byte[] ticket, String fileSha256, int mode) throws GeneralSecurityException {
        byte[] label = "launchyr-game-file".getBytes(StandardCharsets.US_ASCII);
        byte[] material = new byte[label.length + ticket.length];
        System.arraycopy(label, 0, material, 0, label.length);
        System.arraycopy(ticket, 0, material, label.length, ticket.length);
        byte[] keyBytes = java.util.Arrays.copyOf(sha256(material), 16);
        byte[] iv = java.util.Arrays.copyOf(HexFormat.of().parseHex(fileSha256), 16);
        Cipher cipher = Cipher.getInstance("AES/CTR/NoPadding");
        cipher.init(mode, new SecretKeySpec(keyBytes, "AES"), new IvParameterSpec(iv));
        return cipher;
    }

    /**
     * The launch pass: base64url(JSON) + "." + base64url(Ed25519 signature of the JSON bytes).
     * JSON: {format: 1, name, game, level: alpha|beta|released, build, issued, expires} (ms since 1970).
     */
    String pass(String name, Game game, GameLevel access, GameBuilds.Build build, long now) {
        JsonObject json = new JsonObject();
        json.addProperty("format", 1);
        json.addProperty("name", name);
        json.addProperty("game", game.id());
        json.addProperty("level", (access == null ? GameLevel.RELEASED : access).id());
        json.addProperty("build", build.tag());
        json.addProperty("issued", now);
        json.addProperty("expires", now + PASS_LIFETIME_MS);
        byte[] bytes = json.toString().getBytes(StandardCharsets.UTF_8);
        try {
            Signature sign = Signature.getInstance("Ed25519");
            sign.initSign(key.getPrivate());
            sign.update(bytes);
            return B64URL.encodeToString(bytes) + "." + B64URL.encodeToString(sign.sign());
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Keeps only the builds someone could still be given (each game's newest per level). */
    private void pruneCache() {
        Set<String> keep = new HashSet<>();
        for (Game game : games.values()) {
            for (GameLevel level : new GameLevel[] {GameLevel.ALPHA, GameLevel.BETA, null}) {
                try {
                    GameBuilds.Build b = builds.best(game, level);
                    if (b != null) {
                        keep.add(b.sha256());
                    }
                } catch (Exception e) {
                    return; // can't tell what's current: keep everything
                }
            }
        }
        tickets.values().forEach(t -> keep.add(t.sha256()));
        builds.prune(keep);
    }

    private static byte[] sha256(byte[] bytes) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(bytes);
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
