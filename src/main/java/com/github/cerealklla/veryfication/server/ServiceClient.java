package com.github.cerealklla.veryfication.server;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.concurrent.CompletableFuture;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

/**
 * Calls the Veryfication service's game-server API ({@code /server/v1/}, design: the service's
 * context/design-document.md "Game-server API"). Every call carries {@code Authorization: Bearer
 * <secret>} and gives up after {@link #TIMEOUT}. Anything but a 2xx JSON answer completes the future
 * exceptionally with {@link Unavailable}; callers then refuse the join, never let a player in unchecked.
 *
 * <p>Config: {@code <server>/config/veryfication-service.json}, {@code {"serviceUrl", "secret"}},
 * written by the service's setup (the service keeps only the secret's hash).
 */
public final class ServiceClient {

    public static final Duration TIMEOUT = Duration.ofSeconds(10);
    public static final String UNAVAILABLE = "The login service is unavailable, try again shortly.";
    public static final String CONFIG = "config/veryfication-service.json";
    public static final String DEFAULT_URL = "http://127.0.0.1:25569";

    /** The service didn't answer usably (down, timeout, bad secret, 4xx/5xx, not JSON). */
    public static final class Unavailable extends RuntimeException {
        public Unavailable(String message, Throwable cause) {
            super(message, cause);
        }
    }

    private final String base;
    private final String secret;
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();

    public ServiceClient(String serviceUrl, String secret) {
        String url = serviceUrl == null || serviceUrl.isBlank() ? DEFAULT_URL : serviceUrl.trim();
        this.base = (url.endsWith("/") ? url.substring(0, url.length() - 1) : url) + "/server/v1/";
        this.secret = secret;
    }

    /** Reads the config file; throws if it's missing or has no secret. */
    public static ServiceClient load(Path serverDir) throws IOException {
        Path file = serverDir.resolve(CONFIG);
        JsonObject json = JsonParser.parseString(Files.readString(file, StandardCharsets.UTF_8)).getAsJsonObject();
        String secret = json.has("secret") ? json.get("secret").getAsString() : "";
        if (secret.isBlank()) {
            throw new IOException(file + " has no secret");
        }
        return new ServiceClient(json.has("serviceUrl") ? json.get("serviceUrl").getAsString() : null, secret);
    }

    public CompletableFuture<JsonObject> post(String route, JsonObject body) {
        return send(route, HttpRequest.newBuilder(URI.create(base + route))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(body.toString(), StandardCharsets.UTF_8)));
    }

    public CompletableFuture<JsonObject> get(String route) {
        return send(route, HttpRequest.newBuilder(URI.create(base + route)).GET());
    }

    private CompletableFuture<JsonObject> send(String route, HttpRequest.Builder request) {
        HttpRequest built = request.timeout(TIMEOUT).header("Authorization", "Bearer " + secret).build();
        return http.sendAsync(built, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8))
                .handle((response, error) -> {
                    if (error != null) {
                        throw new Unavailable(route + ": " + error, error);
                    }
                    if (response.statusCode() / 100 != 2) {
                        throw new Unavailable(route + ": HTTP " + response.statusCode(), null);
                    }
                    try {
                        return JsonParser.parseString(response.body()).getAsJsonObject();
                    } catch (RuntimeException e) {
                        throw new Unavailable(route + ": not a JSON object", e);
                    }
                });
    }

    // ---- small JSON helpers shared by the callers --------------------------------------------

    public static String string(JsonObject json, String key, String fallback) {
        return json.has(key) && json.get(key).isJsonPrimitive() ? json.get(key).getAsString() : fallback;
    }

    public static boolean bool(JsonObject json, String key) {
        return json.has(key) && json.get(key).isJsonPrimitive() && json.get(key).getAsBoolean();
    }
}
