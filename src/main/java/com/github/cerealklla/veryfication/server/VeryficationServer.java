package com.github.cerealklla.veryfication.server;

import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;

import org.slf4j.Logger;

import com.mojang.logging.LogUtils;

import net.minecraft.server.MinecraftServer;

/**
 * The mod's server-side state. Since 2026-12-11 the mod keeps no account data: it relays logins, the
 * pack list, access checks and admin commands to the Veryfication service ({@link ServiceClient}).
 *
 * <p>On a dedicated server the service config is read at start. The in-game login is only on when
 * the server runs with {@code online-mode=false}; if the config can't be read then, every join is
 * refused (failing open would let anyone in under any name).
 */
public final class VeryficationServer {

    private static final Logger LOGGER = LogUtils.getLogger();

    /** One daemon thread for the per-connection timeouts (a single scheduled run each). */
    public static final ScheduledExecutorService TIMERS = Executors.newSingleThreadScheduledExecutor(r -> {
        Thread thread = new Thread(r, "Veryfication timer");
        thread.setDaemon(true);
        return thread;
    });

    private static volatile MinecraftServer startedFor;
    private static volatile MinecraftServer server;
    private static volatile ServiceClient service;
    private static volatile boolean loginActive;

    private VeryficationServer() {
    }

    public static boolean shouldBeActive(MinecraftServer server) {
        return server.isDedicatedServer() && !server.usesAuthentication();
    }

    /**
     * Starts (once per server). Called at server start and again from the first incoming
     * connection, because ServerStartingEvent can land after the server already accepts
     * connections (seen on the Dev Server, 2026-12-02); a player let through in that gap without a
     * login would defeat the mod.
     */
    public static synchronized void ensureStarted(MinecraftServer minecraftServer) {
        if (startedFor == minecraftServer) {
            return;
        }
        startedFor = minecraftServer;
        server = minecraftServer;
        service = null;
        loginActive = false;
        if (!minecraftServer.isDedicatedServer()) {
            return;
        }
        try {
            service = ServiceClient.load(minecraftServer.getServerDirectory());
        } catch (Exception e) {
            LOGGER.error("Veryfication couldn't read {} ({}){}", ServiceClient.CONFIG, e.toString(),
                    shouldBeActive(minecraftServer) ? " -- all logins will be refused until it's fixed." : ".");
        }
        if (!shouldBeActive(minecraftServer)) {
            LOGGER.info("Veryfication in-game login inactive: the server uses Mojang authentication (online-mode=true).");
            return;
        }
        loginActive = true;
        LOGGER.info("Veryfication active (online-mode=false): logins relayed to the Veryfication service{}.",
                service == null ? " (NOT CONFIGURED)" : "");
    }

    public static synchronized void stop() {
        startedFor = null;
        server = null;
        service = null;
        loginActive = false;
    }

    /** The running server, or null. */
    public static MinecraftServer server() {
        return server;
    }

    /** The service client, or null if not a dedicated server or the config couldn't be read. */
    public static ServiceClient service() {
        return service;
    }

    /** True when joins must log in (dedicated, online-mode=false), whether or not the service is configured. */
    public static boolean loginActive() {
        return loginActive;
    }
}
