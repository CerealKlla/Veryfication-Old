package com.github.cerealklla.veryfication.launchyr;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import java.util.stream.Stream;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;

/**
 * The pack Launchyr installs for players, so they need no AutoModpack (and never see its consent
 * screen). Built once at server start (a deploy always restarts the server, so the pack list matches
 * the files on disk) and signed with this server's own Ed25519 pack key
 * ({@code veryfication/pack-key.pub|.key}, made on first start). Launchyr refuses a list not signed by
 * the key it trusts for this server.
 *
 * <p>Which files: the same as AutoModpack's {@code from-server} rules in {@code automodpack/server.conf}
 * (2026-12-03): {@code mods/*.jar} (except AutoModpack itself), {@code kubejs/**} except
 * {@code kubejs/server_scripts/**}, {@code emotes/*}; minus hidden files and {@code .tmp/.disabled/.bak}.
 * Keep the two in step while AutoModpack still serves Prism players.
 *
 * <pre>
 * manifest = {"format":1, "minecraft":"26.1.2", "neoforge":"26.1.2.109", "created":"...", "transferKey": b64,
 *             "files":[{"path":"mods/x.jar", "sha256":"...", "size":123}]}
 * </pre>
 */
public final class LaunchyrPack {

    public static final int FORMAT = 1;

    private final byte[] manifest;
    private final byte[] signature;
    private final byte[] publicKey;
    private final Map<String, Path> bySha256;
    private final byte[] transferKey;

    private LaunchyrPack(byte[] manifest, byte[] signature, byte[] publicKey, Map<String, Path> bySha256, byte[] transferKey) {
        this.transferKey = transferKey;
        this.manifest = manifest;
        this.signature = signature;
        this.publicKey = publicKey;
        this.bySha256 = bySha256;
    }

    /** The exact manifest bytes the signature covers. */
    public byte[] manifest() {
        return manifest.clone();
    }

    public byte[] signature() {
        return signature.clone();
    }

    /** X.509-encoded Ed25519 public key. */
    public byte[] publicKey() {
        return publicKey.clone();
    }

    /** The pack file with this SHA-256 (lower-case hex), or null: only listed files are ever served. */
    public Path file(String sha256) {
        return bySha256.get(sha256.toLowerCase(Locale.ROOT));
    }

    /**
     * Scrambles (or unscrambles: CTR is symmetric) a pack file for the trip to Launchyr: AES-128-CTR with
     * this start's random {@code transferKey} (in the signed list) and the first 16 bytes of the file's
     * SHA-256 as counter start. Not for secrecy -- the key is public -- but so nothing on the way can
     * recognise the files: plain-HTTP jar downloads through the server's router were cut ~100 KB short
     * every time (2026-12-03), while scrambled bytes pass. Launchyr still checks the unscrambled SHA-256.
     */
    public javax.crypto.Cipher transferCipher(String sha256) throws GeneralSecurityException {
        javax.crypto.Cipher cipher = javax.crypto.Cipher.getInstance("AES/CTR/NoPadding");
        byte[] iv = java.util.Arrays.copyOf(HexFormat.of().parseHex(sha256), 16);
        cipher.init(javax.crypto.Cipher.ENCRYPT_MODE, new javax.crypto.spec.SecretKeySpec(transferKey, "AES"),
                new javax.crypto.spec.IvParameterSpec(iv));
        return cipher;
    }

    /**
     * The pack's mod jars, SHA-256 -> file name: what the join check ({@code PackCheckTask}) requires a
     * client to be running.
     */
    public Map<String, String> requiredMods() {
        Map<String, String> mods = new TreeMap<>();
        bySha256.forEach((sha, path) -> {
            if (path.getParent() != null && path.getParent().getFileName().toString().equals("mods")
                    && path.getFileName().toString().toLowerCase(Locale.ROOT).endsWith(".jar")) {
                mods.put(sha, path.getFileName().toString());
            }
        });
        return mods;
    }

    public int size() {
        return bySha256.size();
    }

    /** Lists the pack under {@code serverDir} and signs it with the key in {@code keyDir}. */
    public static LaunchyrPack build(Path serverDir, Path keyDir, String minecraftVersion, String neoForgeVersion)
            throws IOException, GeneralSecurityException {
        KeyPair key = loadOrCreateKey(keyDir);
        JsonArray files = new JsonArray();
        Map<String, Path> bySha256 = new TreeMap<>();
        for (Path file : packFiles(serverDir)) {
            String relative = serverDir.relativize(file).toString().replace('\\', '/');
            String sha256 = sha256(file);
            JsonObject entry = new JsonObject();
            entry.addProperty("path", relative);
            entry.addProperty("sha256", sha256);
            entry.addProperty("size", Files.size(file));
            files.add(entry);
            bySha256.put(sha256, file);
        }
        JsonObject json = new JsonObject();
        json.addProperty("format", FORMAT);
        json.addProperty("minecraft", minecraftVersion);
        json.addProperty("neoforge", neoForgeVersion);
        json.addProperty("created", Instant.now().toString());
        byte[] transferKey = new byte[16];
        new java.security.SecureRandom().nextBytes(transferKey);
        json.addProperty("transferKey", java.util.Base64.getEncoder().encodeToString(transferKey));
        json.add("files", files);
        byte[] manifest = json.toString().getBytes(StandardCharsets.UTF_8);
        Signature sign = Signature.getInstance("Ed25519");
        sign.initSign(key.getPrivate());
        sign.update(manifest);
        return new LaunchyrPack(manifest, sign.sign(), key.getPublic().getEncoded(), Map.copyOf(bySha256), transferKey);
    }

    /** The files to ship, sorted by path. */
    static List<Path> packFiles(Path serverDir) throws IOException {
        List<Path> out = new ArrayList<>();
        Path mods = serverDir.resolve("mods");
        if (Files.isDirectory(mods)) {
            try (Stream<Path> list = Files.list(mods)) {
                list.filter(Files::isRegularFile)
                        .filter(p -> p.getFileName().toString().toLowerCase(Locale.ROOT).endsWith(".jar"))
                        .filter(p -> !p.getFileName().toString().toLowerCase(Locale.ROOT).startsWith("automodpack"))
                        .forEach(out::add);
            }
        }
        Path kubejs = serverDir.resolve("kubejs");
        if (Files.isDirectory(kubejs)) {
            try (Stream<Path> walk = Files.walk(kubejs)) {
                walk.filter(Files::isRegularFile)
                        .filter(p -> !serverDir.relativize(p).toString().replace('\\', '/').startsWith("kubejs/server_scripts/"))
                        .forEach(out::add);
            }
        }
        Path emotes = serverDir.resolve("emotes");
        if (Files.isDirectory(emotes)) {
            try (Stream<Path> list = Files.list(emotes)) {
                list.filter(Files::isRegularFile).forEach(out::add);
            }
        }
        return out.stream()
                .filter(p -> included(serverDir.relativize(p).toString().replace('\\', '/')))
                .sorted()
                .toList();
    }

    /** AutoModpack's {@code exclude}: hidden files/folders and tmp/disabled/bak files. */
    static boolean included(String relative) {
        for (String part : relative.split("/")) {
            if (part.startsWith(".")) {
                return false;
            }
        }
        String lower = relative.toLowerCase(Locale.ROOT);
        return !(lower.endsWith(".tmp") || lower.endsWith(".disabled") || lower.endsWith(".bak"));
    }

    static KeyPair loadOrCreateKey(Path dir) throws IOException, GeneralSecurityException {
        return loadOrCreateKey(dir, "pack-key");
    }

    /** An Ed25519 key kept as {@code <name>.pub} + {@code <name>.key} in {@code dir}; made on first use. */
    static KeyPair loadOrCreateKey(Path dir, String name) throws IOException, GeneralSecurityException {
        Path pub = dir.resolve(name + ".pub");
        Path priv = dir.resolve(name + ".key");
        KeyFactory factory = KeyFactory.getInstance("Ed25519");
        if (Files.exists(pub) && Files.exists(priv)) {
            return new KeyPair(factory.generatePublic(new java.security.spec.X509EncodedKeySpec(Files.readAllBytes(pub))),
                    factory.generatePrivate(new PKCS8EncodedKeySpec(Files.readAllBytes(priv))));
        }
        Files.createDirectories(dir);
        KeyPair pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        PrivateKey key = pair.getPrivate();
        Files.write(priv, key.getEncoded());
        Files.write(pub, pair.getPublic().getEncoded());
        return pair;
    }

    private static String sha256(Path file) throws IOException {
        try (InputStream in = Files.newInputStream(file)) {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] buffer = new byte[1 << 16];
            int read;
            while ((read = in.read(buffer)) > 0) {
                digest.update(buffer, 0, read);
            }
            return HexFormat.of().formatHex(digest.digest());
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }
}
