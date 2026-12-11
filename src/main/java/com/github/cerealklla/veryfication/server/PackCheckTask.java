package com.github.cerealklla.veryfication.server;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Collection;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;

import org.slf4j.Logger;

import com.github.cerealklla.veryfication.VeryficationMod;
import com.github.cerealklla.veryfication.net.PackCheckRequestPayload;
import com.github.cerealklla.veryfication.net.PackHashesPayload;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.mojang.logging.LogUtils;

import net.minecraft.network.chat.Component;
import net.minecraft.network.protocol.common.custom.CustomPacketPayload;
import net.minecraft.network.protocol.configuration.ServerConfigurationPacketListener;
import net.minecraft.resources.Identifier;
import net.minecraft.server.MinecraftServer;
import net.minecraft.server.network.ConfigurationTask;
import net.neoforged.neoforge.network.configuration.ICustomConfigurationTask;
import net.neoforged.neoforge.network.handling.IPayloadContext;


/**
 * Join-time pack check, before the login: the client reports the SHA-256 of every mod file it loaded,
 * and is turned away if any mod jar of this server's pack isn't among them -- an outdated or
 * incomplete pack. Mods the client has on top (e.g. client-only extras) are fine. The required mods
 * are the {@code mods/*.jar} entries of the signed pack manifest, fetched from the Veryfication
 * service ({@code GET /server/v1/pack}, the same manifest Launchyr installs from) on each join; if
 * the service can't be reached the join is refused. Runs on any dedicated server with the service
 * configured; {@code -Dveryfication.packCheck=false} turns it off (e.g. for a dev client built from source).
 */
public final class PackCheckTask implements ICustomConfigurationTask {

    public static final ConfigurationTask.Type TYPE =
            new ConfigurationTask.Type(Identifier.fromNamespaceAndPath(VeryficationMod.MODID, "pack_check"));
    private static final long TIMEOUT_SECONDS = 30;
    private static final Logger LOGGER = LogUtils.getLogger();
    private static final Map<ServerConfigurationPacketListener, PackCheckTask> ACTIVE = new java.util.concurrent.ConcurrentHashMap<>();

    static final String OUTDATED = "Your Kyngdoms mods are out of date or incomplete (%s). "
            + "Press Play in Launchyr to update them.";

    private final ServerConfigurationPacketListener listener;
    private final MinecraftServer server;
    private final ServiceClient service;
    private Map<String, String> required;
    private ScheduledFuture<?> timeout;

    public PackCheckTask(ServerConfigurationPacketListener listener, MinecraftServer server, ServiceClient service) {
        this.listener = listener;
        this.server = server;
        this.service = service;
    }

    public static boolean enabled() {
        return !"false".equalsIgnoreCase(System.getProperty("veryfication.packCheck"));
    }

    @Override
    public ConfigurationTask.Type type() {
        return TYPE;
    }

    @Override
    public void run(Consumer<CustomPacketPayload> sender) {
        if (!listener.hasChannel(PackCheckRequestPayload.TYPE)) {
            listener.disconnect(Component.literal(String.format(OUTDATED, "Veryfication is missing")));
            return;
        }
        ACTIVE.put(listener, this);
        timeout = VeryficationServer.TIMERS.schedule(() -> server.execute(() -> {
            if (ACTIVE.remove(listener) == this) {
                listener.disconnect(Component.literal("Your game didn't answer the server's mod check. Try joining again."));
            }
        }), TIMEOUT_SECONDS, TimeUnit.SECONDS);
        service.get("pack").whenComplete((out, error) -> server.execute(() -> {
            if (ACTIVE.get(listener) != this || !listener.getConnection().isConnected()) {
                return;
            }
            try {
                if (error != null) {
                    throw new IllegalStateException(error.toString(), error);
                }
                required = requiredMods(out);
            } catch (RuntimeException e) {
                LOGGER.error("Veryfication: couldn't get the pack list from the service: {}", e.toString());
                ACTIVE.remove(listener);
                cancelTimeout();
                listener.disconnect(Component.literal(ServiceClient.UNAVAILABLE));
                return;
            }
            sender.accept(new PackCheckRequestPayload());
        }));
    }

    /**
     * Required mods (SHA-256 -> file name) from a {@code pack} answer {@code {manifest, signature, key}}:
     * the base64 manifest's {@code files} whose path is {@code mods/<name>.jar}.
     */
    public static Map<String, String> requiredMods(JsonObject packAnswer) {
        String manifest = new String(Base64.getDecoder().decode(packAnswer.get("manifest").getAsString()), StandardCharsets.UTF_8);
        Map<String, String> mods = new TreeMap<>();
        for (JsonElement element : JsonParser.parseString(manifest).getAsJsonObject().getAsJsonArray("files")) {
            JsonObject file = element.getAsJsonObject();
            String path = file.get("path").getAsString();
            if (path.startsWith("mods/") && path.indexOf('/', 5) < 0 && path.toLowerCase(Locale.ROOT).endsWith(".jar")) {
                mods.put(file.get("sha256").getAsString().toLowerCase(Locale.ROOT), path.substring(5));
            }
        }
        return mods;
    }

    private void cancelTimeout() {
        if (timeout != null) {
            timeout.cancel(false);
        }
    }

    /** Server thread. */
    public static void handleHashes(PackHashesPayload payload, IPayloadContext context) {
        PackCheckTask task = ACTIVE.remove(context.listener());
        if (task != null) {
            task.onHashes(payload.sha256s());
        }
    }

    private void onHashes(List<String> sha256s) {
        cancelTimeout();
        List<String> missing = missing(required, sha256s);
        if (!missing.isEmpty()) {
            String name = ((net.minecraft.server.network.ServerCommonPacketListenerImpl) listener).getOwner().name();
            LOGGER.info("Turned away {}: pack out of date, missing or different: {}", name, missing);
            String shown = String.join(", ", missing.subList(0, Math.min(3, missing.size())))
                    + (missing.size() > 3 ? " and " + (missing.size() - 3) + " more" : "");
            listener.disconnect(Component.literal(String.format(OUTDATED, shown)));
            return;
        }
        listener.finishCurrentTask(TYPE);
    }

    /** File names of required mods whose exact file (by SHA-256) the client doesn't have, sorted. */
    public static List<String> missing(Map<String, String> required, Collection<String> clientSha256s) {
        Set<String> have = new HashSet<>();
        for (String sha : clientSha256s) {
            have.add(sha.toLowerCase(Locale.ROOT));
        }
        return required.entrySet().stream()
                .filter(e -> !have.contains(e.getKey()))
                .map(Map.Entry::getValue)
                .sorted()
                .toList();
    }
}
