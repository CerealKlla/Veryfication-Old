package com.github.cerealklla.veryfication.server;

import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.util.Base64;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;

import org.slf4j.Logger;

import com.github.cerealklla.veryfication.VeryficationMod;
import com.github.cerealklla.veryfication.net.ChallengePayload;
import com.github.cerealklla.veryfication.net.CredentialsPayload;
import com.github.cerealklla.veryfication.net.PassLoginPayload;
import com.github.cerealklla.veryfication.net.RememberedLoginPayload;
import com.google.gson.JsonObject;
import com.mojang.logging.LogUtils;

import net.minecraft.network.chat.Component;
import net.minecraft.network.protocol.common.custom.CustomPacketPayload;
import net.minecraft.network.protocol.configuration.ServerConfigurationPacketListener;
import net.minecraft.resources.Identifier;
import net.minecraft.server.MinecraftServer;
import net.minecraft.server.network.ConfigurationTask;
import net.minecraft.server.players.NameAndId;
import net.neoforged.neoforge.network.configuration.ICustomConfigurationTask;
import net.neoforged.neoforge.network.handling.IPayloadContext;

/**
 * One player's login, run as a configuration task: the connection waits in the configuration phase
 * (the player is not in the world yet) until this finishes. Since 2026-12-11 it is a relay to the
 * Veryfication service ({@code /server/v1/}): the service hands out the RSA key and nonce
 * ({@code challenge}), opens and checks what the client sealed ({@code verify}, which the server here
 * cannot read), counts failures and locks, and decides access ({@code access}). This class only
 * forwards, shows the service's messages, and keeps the 2-minute timeout.
 *
 * <p>Payload handlers run on the server thread; service calls are async and hop back with
 * {@code server.execute}. If the service can't be reached the join is refused, never let through.
 */
public final class LoginTask implements ICustomConfigurationTask {

    public static final ConfigurationTask.Type TYPE =
            new ConfigurationTask.Type(Identifier.fromNamespaceAndPath(VeryficationMod.MODID, "login"));
    public static final long TIMEOUT_SECONDS = 120;
    public static final String GAME = "minecraft";

    private static final Logger LOGGER = LogUtils.getLogger();
    private static final Base64.Encoder B64 = Base64.getEncoder();
    private static final Base64.Decoder B64D = Base64.getDecoder();
    private static final Map<ServerConfigurationPacketListener, LoginTask> ACTIVE = new ConcurrentHashMap<>();

    private final ServerConfigurationPacketListener listener;
    private Consumer<CustomPacketPayload> sender;
    private MinecraftServer server;
    private ServiceClient service;
    private String name;
    private String address;
    private byte[] nonce;
    private boolean busy;
    private boolean done;
    private ScheduledFuture<?> timeout;

    public LoginTask(ServerConfigurationPacketListener listener) {
        this.listener = listener;
    }

    @Override
    public ConfigurationTask.Type type() {
        return TYPE;
    }

    @Override
    public void run(Consumer<CustomPacketPayload> sender) {
        this.sender = sender;
        this.server = VeryficationServer.server();
        this.service = VeryficationServer.service();
        if (server == null || service == null) {
            LOGGER.error("Veryfication: refused a join, the service isn't configured ({}).", ServiceClient.CONFIG);
            listener.disconnect(Component.literal(ServiceClient.UNAVAILABLE));
            return;
        }
        this.name = ((net.minecraft.server.network.ServerCommonPacketListenerImpl) listener).getOwner().name();
        this.address = ipOf(listener.getConnection().getRemoteAddress());
        if (!listener.hasChannel(ChallengePayload.TYPE)) {
            listener.disconnect(Component.literal("This server needs the Veryfication mod to log in. "
                    + "Press Play in Launchyr to update your mods and try again."));
            return;
        }
        ACTIVE.put(listener, this);
        timeout = VeryficationServer.TIMERS.schedule(() -> server.execute(this::timedOut), TIMEOUT_SECONDS, TimeUnit.SECONDS);
        challenge("", true);
    }

    // ---- payload entry points (server thread) --------------------------------------------------

    public static void handleCredentials(CredentialsPayload payload, IPayloadContext context) {
        LoginTask task = ACTIVE.get(context.listener());
        if (task != null) {
            task.onCredentials(payload);
        }
    }

    public static void handleRemembered(RememberedLoginPayload payload, IPayloadContext context) {
        LoginTask task = ACTIVE.get(context.listener());
        if (task != null) {
            task.onSealed("remembered", payload.blob());
        }
    }

    public static void handlePass(PassLoginPayload payload, IPayloadContext context) {
        LoginTask task = ACTIVE.get(context.listener());
        if (task != null) {
            task.onSealed("pass", payload.blob());
        }
    }

    private void onCredentials(CredentialsPayload payload) {
        JsonObject body = verifyBody("password");
        if (body == null) {
            return;
        }
        body.addProperty("register", payload.register());
        body.addProperty("passwordBlob", B64.encodeToString(payload.passwordBlob()));
        body.addProperty("newDeviceToken", B64.encodeToString(payload.newDeviceToken()));
        verify(body);
    }

    /** A remembered-device token (64 bytes once opened: old token, new token) or a Launchyr pass. */
    private void onSealed(String kind, byte[] blob) {
        JsonObject body = verifyBody(kind);
        if (body == null) {
            return;
        }
        body.addProperty("blob", B64.encodeToString(blob));
        verify(body);
    }

    /** Null (ignore the payload) unless a challenge is waiting for its answer; uses up the nonce. */
    private JsonObject verifyBody(String kind) {
        if (busy || done || nonce == null) {
            return null;
        }
        JsonObject body = new JsonObject();
        body.addProperty("kind", kind);
        body.addProperty("name", name);
        body.addProperty("address", address);
        body.addProperty("nonce", B64.encodeToString(nonce));
        nonce = null;
        return body;
    }

    // ---- service calls -------------------------------------------------------------------------

    /** Asks the service for a fresh key + nonce and shows the login screen with {@code message}. */
    private void challenge(String message, boolean allowRemembered) {
        JsonObject body = new JsonObject();
        body.addProperty("name", name);
        body.addProperty("address", address);
        call(service.post("challenge", body), out -> {
            String error = ServiceClient.string(out, "error", null);
            if (error != null) {
                finish(error);
                return;
            }
            nonce = B64D.decode(ServiceClient.string(out, "nonce", ""));
            byte[] key = B64D.decode(ServiceClient.string(out, "key", ""));
            sender.accept(new ChallengePayload(key, nonce, ServiceClient.string(out, "accountName", name),
                    ServiceClient.bool(out, "registered"), false, "", message, allowRemembered));
        });
    }

    private void verify(JsonObject body) {
        String kind = body.get("kind").getAsString();
        call(service.post("verify", body), out -> {
            if (ServiceClient.bool(out, "ok")) {
                LOGGER.info("Veryfication: {} {}", name, ServiceClient.bool(out, "registered") ? "registered"
                        : kind.equals("password") ? "logged in with password"
                        : kind.equals("pass") ? "logged in through Launchyr" : "logged in (remembered device)");
                checkAccess();
                return;
            }
            String error = ServiceClient.string(out, "error", "That login didn't work. Try again.");
            if (ServiceClient.bool(out, "locked")) {
                LOGGER.warn("Veryfication: too many failed logins for {} from {} -- locked", name, address);
                finish(error);
                return;
            }
            challenge(error, false);
        });
    }

    /**
     * After the login, so every whitelist request comes from a real account (user's choice,
     * 2026-12-02). Operators are let in without asking, as the old whitelist gate did.
     */
    private void checkAccess() {
        if (server.getPlayerList().isOp(NameAndId.createOffline(name))) {
            finish(null);
            return;
        }
        JsonObject body = new JsonObject();
        body.addProperty("name", name);
        body.addProperty("game", GAME);
        body.addProperty("address", address);
        call(service.post("access", body), out -> {
            String result = ServiceClient.string(out, "result", "");
            if (result.equals("allowed")) {
                finish(null);
                return;
            }
            LOGGER.info("Veryfication: {} not let in, access {}", name, result);
            finish(ServiceClient.string(out, "message", "You're not on this server's whitelist."));
        });
    }

    /** Runs {@code then} on the server thread if this login is still going; unavailable -> refuse. */
    private void call(CompletableFuture<JsonObject> request, Consumer<JsonObject> then) {
        busy = true;
        request.whenComplete((out, error) -> server.execute(() -> {
            busy = false;
            if (done || !listener.getConnection().isConnected()) {
                return;
            }
            if (error != null) {
                LOGGER.error("Veryfication: service call failed for {}: {}", name, error.toString());
                finish(ServiceClient.UNAVAILABLE);
                return;
            }
            try {
                then.accept(out);
            } catch (RuntimeException e) {
                LOGGER.error("Veryfication: unusable service answer for {}: {}", name, out, e);
                finish(ServiceClient.UNAVAILABLE);
            }
        }));
    }

    // ---- outcomes ------------------------------------------------------------------------------

    /** Ends the task: in if {@code refusal} is null, otherwise disconnected with it. */
    private void finish(String refusal) {
        done = true;
        cleanup();
        if (refusal == null) {
            listener.finishCurrentTask(TYPE);
        } else {
            listener.disconnect(Component.literal(refusal));
        }
    }

    private void timedOut() {
        if (done) {
            return;
        }
        finish("You didn't log in within " + TIMEOUT_SECONDS / 60 + " minutes.");
    }

    private void cleanup() {
        ACTIVE.remove(listener);
        if (timeout != null) {
            timeout.cancel(false);
        }
    }

    static String ipOf(SocketAddress address) {
        return address instanceof InetSocketAddress inet && inet.getAddress() != null
                ? inet.getAddress().getHostAddress() : String.valueOf(address);
    }
}
