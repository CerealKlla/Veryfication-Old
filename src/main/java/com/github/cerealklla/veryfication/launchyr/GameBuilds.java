package com.github.cerealklla.veryfication.launchyr;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

/**
 * A game's builds on GitHub Releases, looked up with the server's own token (so the repo can be
 * private; the token never leaves the server). Each build is downloaded once into the server's cache,
 * checked against the SHA-256 GitHub records, and served from there.
 */
public final class GameBuilds {

    /** One published build: tag, its level, the matching asset and GitHub's API url for it. */
    public record Build(String tag, GameLevel level, String asset, long size, String sha256, String apiUrl) {
    }

    private static final long LIST_CACHE_MS = 60_000;

    private final Path cacheDir;
    private final String token;
    private final String apiBase;
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(15))
            .followRedirects(HttpClient.Redirect.NEVER).build();
    private final Map<String, Listed> listed = new ConcurrentHashMap<>();

    private record Listed(long at, List<Build> builds) {
    }

    public GameBuilds(Path cacheDir, String token) {
        this(cacheDir, token, "https://api.github.com");
    }

    GameBuilds(Path cacheDir, String token, String apiBase) {
        this.cacheDir = cacheDir;
        this.token = token == null || token.isBlank() ? null : token.strip();
        this.apiBase = apiBase;
    }

    /** The newest build a player with {@code access} (null = none) may have, or null. */
    public Build best(LaunchyrGames.Game game, GameLevel access) throws IOException, InterruptedException {
        for (Build build : list(game)) {
            if (GameLevel.sees(access, build.level())) {
                return build;
            }
        }
        return null;
    }

    /** Newest first; drafts and builds without the asset or a checksum are skipped. Kept a minute. */
    List<Build> list(LaunchyrGames.Game game) throws IOException, InterruptedException {
        Listed cached = listed.get(game.id());
        long now = System.currentTimeMillis();
        if (cached != null && now - cached.at() < LIST_CACHE_MS) {
            return cached.builds();
        }
        HttpResponse<String> response = http.send(request(apiBase + "/repos/" + game.repo() + "/releases?per_page=50")
                .header("Accept", "application/vnd.github+json").build(), HttpResponse.BodyHandlers.ofString());
        List<Build> builds;
        if (response.statusCode() == 404) {
            builds = List.of(); // no repo yet (or no access): no builds
        } else if (response.statusCode() != 200) {
            throw new IOException("GitHub answered " + response.statusCode() + " for " + game.repo());
        } else {
            builds = parse(response.body(), game.asset());
        }
        listed.put(game.id(), new Listed(now, builds));
        return builds;
    }

    static List<Build> parse(String json, String assetSuffix) {
        List<Build> builds = new ArrayList<>();
        JsonArray releases = JsonParser.parseString(json).getAsJsonArray();
        for (JsonElement element : releases) {
            JsonObject release = element.getAsJsonObject();
            if (release.has("draft") && release.get("draft").getAsBoolean()) {
                continue;
            }
            String tag = release.get("tag_name").getAsString();
            for (JsonElement a : release.getAsJsonArray("assets")) {
                JsonObject asset = a.getAsJsonObject();
                String name = asset.get("name").getAsString();
                String digest = asset.has("digest") && !asset.get("digest").isJsonNull() ? asset.get("digest").getAsString() : "";
                if (name.endsWith(assetSuffix) && digest.startsWith("sha256:")) {
                    builds.add(new Build(tag, GameLevel.ofTag(tag), name, asset.get("size").getAsLong(),
                            digest.substring("sha256:".length()).toLowerCase(java.util.Locale.ROOT), asset.get("url").getAsString()));
                    break;
                }
            }
        }
        return builds;
    }

    /** The build's file in the cache, downloading it from GitHub first if needed. */
    public synchronized Path file(LaunchyrGames.Game game, Build build) throws IOException, InterruptedException {
        Path file = cacheDir.resolve(build.sha256() + ".bin");
        if (Files.isRegularFile(file)) {
            return file;
        }
        Files.createDirectories(cacheDir);
        // GitHub answers the asset url with a redirect to a signed download address, which must be
        // fetched without our token.
        HttpResponse<Void> redirect = http.send(request(build.apiUrl()).header("Accept", "application/octet-stream").build(),
                HttpResponse.BodyHandlers.discarding());
        String location = redirect.headers().firstValue("Location").orElse(null);
        if (redirect.statusCode() / 100 != 3 || location == null) {
            throw new IOException("GitHub answered " + redirect.statusCode() + " for " + build.asset());
        }
        Path part = cacheDir.resolve(build.sha256() + ".part");
        HttpResponse<InputStream> download = http.send(HttpRequest.newBuilder(URI.create(location)).timeout(Duration.ofMinutes(10)).build(),
                HttpResponse.BodyHandlers.ofInputStream());
        if (download.statusCode() != 200) {
            throw new IOException("Downloading " + build.asset() + " failed (" + download.statusCode() + ")");
        }
        try (InputStream in = download.body()) {
            Files.copy(in, part, StandardCopyOption.REPLACE_EXISTING);
        }
        if (!build.sha256().equals(sha256(part))) {
            Files.deleteIfExists(part);
            throw new IOException(build.asset() + " doesn't match its published checksum.");
        }
        Files.move(part, file, StandardCopyOption.REPLACE_EXISTING);
        return file;
    }

    /** Deletes cached builds that aren't in {@code keep} (SHA-256s). */
    public synchronized void prune(Set<String> keep) {
        try (var files = Files.list(cacheDir)) {
            for (Path f : files.toList()) {
                String name = f.getFileName().toString();
                if (!keep.contains(name.substring(0, name.indexOf('.')))) {
                    Files.deleteIfExists(f);
                }
            }
        } catch (IOException e) {
            // nothing cached yet, or a file in use: next time
        }
    }

    private HttpRequest.Builder request(String url) {
        HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create(url)).timeout(Duration.ofSeconds(30))
                .header("User-Agent", "Veryfication").header("X-GitHub-Api-Version", "2022-11-28");
        if (token != null) {
            builder.header("Authorization", "Bearer " + token);
        }
        return builder;
    }

    static String sha256(Path file) throws IOException {
        try (InputStream in = Files.newInputStream(file)) {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] buffer = new byte[1 << 16];
            int n;
            while ((n = in.read(buffer)) > 0) {
                digest.update(buffer, 0, n);
            }
            return HexFormat.of().formatHex(digest.digest());
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
